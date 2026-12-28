#!/usr/bin/env python3
"""Run the idle procedure from AGENTS.md against a release controller.

Samples a cold controller, runs worker start/call/retire cycles in the same
process, then samples again. Development tool only; the controller does not
need Python. Results are host-specific, so keep them under /evidence/.
"""

import argparse
import json
import os
import pathlib
import platform
import socket
import subprocess
import sys
import tempfile
import threading
import time

LIMITS = {"size": 10 * 2**20, "rss": 20 * 2**20, "cpu": 0.5}


def output(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def output_or(default, *command):
    """For facts about the build, which the measuring host may not know."""
    try:
        return output(*command)
    except (OSError, subprocess.CalledProcessError):
        return default


def host_cpu():
    ticks = [int(n) for n in pathlib.Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
    return sum(ticks), ticks[3] + ticks[4]


def rss(pid):
    pages = int(pathlib.Path(f"/proc/{pid}/statm").read_text().split()[1])
    return pages * os.sysconf("SC_PAGE_SIZE")


def cpu_seconds(pid):
    fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def sample(pid, settle, seconds):
    time.sleep(settle)
    total, idle = host_cpu()
    began, cpu = time.monotonic(), cpu_seconds(pid)
    peak = rss(pid)
    for n in range(1, seconds + 1):
        time.sleep(max(0, began + n - time.monotonic()))
        peak = max(peak, rss(pid))
    percent = 100 * (cpu_seconds(pid) - cpu) / (time.monotonic() - began)
    total, idle = (now - then for now, then in zip(host_cpu(), (total, idle)))
    return {
        "host_cpu_busy_percent": round(100 * (1 - idle / max(total, 1)), 1),
        "peak_rss_bytes": peak,
        "cpu_percent_of_one_core": round(percent, 4),
        "within_budget": peak < LIMITS["rss"] and percent < LIMITS["cpu"],
    }


class FakeGoogle:
    """The fake_google example, with one made-up login per workspace."""

    def __init__(self, binary, root, workspaces):
        self.root = root / "google"
        self.root.mkdir()
        for ws in workspaces:
            login = {
                "type": "authorized_user", "client_id": "test-client",
                "client_secret": "test-secret", "refresh_token": f"refresh-{ws}",
            }
            path = self.root / f"{ws}.json"
            path.write_text(json.dumps(login))
            path.chmod(0o600)
        self.process = subprocess.Popen([binary, str(self.root)], stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while not (self.root / "port").exists():
            if self.process.poll() is not None or time.monotonic() > deadline:
                self.process.kill()
                sys.exit("the fake Google did not start")
            time.sleep(0.05)
        port = (self.root / "port").read_text()
        self.settings = f"[google]\ntest_server = '127.0.0.1:{port}'\ntest_ca = '{self.root}/ca.pem'\n"

    def provider(self, ws):
        return f"provider = 'google'\ncredentials = '{self.root}/{ws}.json'\n"

    def data_requests(self):
        path = self.root / "requests"
        return sum(" www.googleapis.com/" in r for r in path.read_text().splitlines()) if path.exists() else 0

    def stop(self):
        self.process.kill()
        self.process.wait()


class Echo:
    """Where native workers' connections lead: a server that sends data back."""

    def __init__(self, root, workspaces):
        self.root = root
        self.count = 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self.accept, daemon=True).start()
        (root / "ca.pem").write_text("unused by the synthetic worker")
        for ws in workspaces:
            login = {
                "type": "native_extension", "generation": "idle",
                "scopes": ["https://www.googleapis.com/auth/calendar.readonly"],
                "files": {"key": "a2V5", "token": "dG9rZW4="},
            }
            path = root / f"{ws}.json"
            path.write_text(json.dumps(login))
            path.chmod(0o600)
        port = self.listener.getsockname()[1]
        self.settings = f"[google]\ntest_server = '127.0.0.1:{port}'\ntest_ca = '{root}/ca.pem'\n"

    def accept(self):
        while True:
            stream = self.listener.accept()[0]
            self.count += 1
            threading.Thread(target=self.echo, args=(stream,), daemon=True).start()

    def echo(self, stream):
        with stream:
            try:
                while data := stream.recv(65536):
                    stream.sendall(data)
            except OSError:
                pass

    def provider(self, ws):
        return f"provider = 'native'\ncredentials = '{self.root}/{ws}.json'\n"

    def data_requests(self):
        return self.count

    def stop(self):
        pass


class Client:
    def __init__(self, runtime, ws, timeout=60):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(timeout)
        self.socket.connect(str(runtime / "controller.sock"))
        self.socket.sendall((json.dumps({"workspace": ws}) + "\n").encode())
        self.reader = self.socket.makefile("r")
        self.request("initialize", {"protocolVersion": "2025-11-25"})

    def request(self, method, params):
        message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        self.socket.sendall((json.dumps(message) + "\n").encode())
        reply = json.loads(self.reader.readline())
        if "result" not in reply:
            sys.exit(f"{method} failed: {reply}")
        return reply["result"]

    def close(self):
        try:
            self.reader.close()
        finally:
            self.socket.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default="target/release/workspaces-mcp")
    p.add_argument("--podman", default="podman")
    p.add_argument("--runtime", default="krun")
    p.add_argument("--image", required=True, help="synthetic worker image")
    p.add_argument("--commit", help="commit of the binary, if this is not a Git checkout")
    p.add_argument("--toolchain", help="compiler of the binary, if it was built elsewhere")
    p.add_argument("--fake-google", help="fake_google binary; provider requests then use TLS")
    p.add_argument("--native", action="store_true", help="use native mode, with relayed connections and saved logins")
    p.add_argument("--cycles", type=int, default=100)
    p.add_argument("--settle", type=int, default=30)
    p.add_argument("--seconds", type=int, default=180)
    p.add_argument("--instance", help="explicit controller instance name")
    a = p.parse_args()

    root = pathlib.Path(tempfile.mkdtemp(prefix="wsmcp-idle-"))
    instance = a.instance or f"idle-{os.getpid()}"
    config = root / "workspaces.toml"
    text = f"instance = '{instance}'\nruntime_dir = '{root}/run'\n"
    text += f"[limits]\nidle_timeout_ms = 100\n[podman]\npath = '{a.podman}'\nruntime = '{a.runtime}'\n"
    google = None
    if a.native:
        google = Echo(root, ("alpha", "beta"))
    elif a.fake_google:
        google = FakeGoogle(a.fake_google, root, ("alpha", "beta"))
    text += google.settings if google else ""
    for ws in ("alpha", "beta"):
        provider = google.provider(ws) if google else "provider = 'synthetic'\n"
        text += (
            f"[[workspace]]\nid = '{ws}'\nenabled = true\nadapter = 'mock'\nadapter_version = '1'\n"
            f"image = '{a.image}'\n{provider}operations = ['calendar.events.list']\n"
        )
    config.write_text(text)
    config.chmod(0o600)

    def workers():
        listing = output(
            a.podman, "ps", "--all", "--format={{.Names}}",
            f"--filter=label=io.workspaces-mcp.instance={instance}",
        )
        return len(listing.splitlines())

    log = open(root / "log", "w")
    controller = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=log)
    try:
        deadline = time.monotonic() + 30
        while "ready" not in (root / "log").read_text():
            if controller.poll() is not None or time.monotonic() > deadline:
                sys.exit("controller did not start:\n" + (root / "log").read_text())
            time.sleep(0.05)
        import datetime, hashlib, re as _re
        size = os.path.getsize(a.binary)
        exe_sha256 = hashlib.sha256(pathlib.Path(a.binary).read_bytes()).hexdigest()
        workload = "native-mock-relay" if a.native else ("managed-mock-tls" if a.fake_google else "synthetic-mock")
        report = {
            "commit": a.commit or output_or("unknown", "git", "rev-parse", "HEAD"),
            "uncommitted_changes": None if a.commit else bool(output_or("", "git", "status", "--porcelain")),
            "toolchain": a.toolchain or output_or("unknown", "rustc", "--version"),
            "platform": platform.platform(),
            "kernel": platform.release(),
            "machine": platform.machine(),
            "podman": a.podman,
            "runtime": a.runtime,
            "image": a.image,
            "workload": workload,
            "instance": instance,
            "settle_seconds": a.settle,
            "sample_seconds": a.seconds,
            "executable_path": str(pathlib.Path(a.binary).resolve()),
            "executable_bytes": size,
            "executable_sha256": exe_sha256,
            "executable_within_budget": size < LIMITS["size"],
            "cold": sample(controller.pid, a.settle, a.seconds),
        }
        clients = [Client(root / "run", ws) for ws in ("alpha", "beta")]
        discovery_started_ns = time.time_ns()
        for client in clients:
            client.request("tools/list", {})
        discovery_finished_ns = time.time_ns()
        report["discovery_started_ns"] = discovery_started_ns
        report["discovery_finished_ns"] = discovery_finished_ns
        report["discovery_finished_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        report["workers_started_during_discovery"] = (root / "log").read_text().count(" started (")
        report["workers_after_discovery"] = workers()
        first_call = []
        calls = [("calendar_list_events", {}, {"status": 200})]
        if a.native:
            calls = [
                ("mock_scenario", {"scenario": "relay_echo", "size": 100_000}, {"echoed": 100_000}),
                ("mock_scenario", {"scenario": "renew", "token": "bmV3"}, {"saved": True}),
            ]
        for _ in range(a.cycles):
            for client in clients:
                began = time.monotonic()
                for tool, arguments, answer in calls:
                    result = client.request("tools/call", {"name": tool, "arguments": arguments})
                    if result["structuredContent"] | answer != result["structuredContent"]:
                        sys.exit(f"call failed: {result}")
                first_call.append(time.monotonic() - began)
            deadline = time.monotonic() + 60
            while workers():
                if time.monotonic() > deadline:
                    sys.exit("workers did not retire")
                time.sleep(0.02)
        log_text = (root / "log").read_text()
        start_ms = [int(m) for m in _re.findall(r" started \((\d+) ms\)", log_text)]
        started = len(start_ms)
        for client in clients:
            client.close()
        report["cycles"] = a.cycles
        report["workers_started"] = started
        report["worker_start_ms_max"] = max(start_ms) if start_ms else None
        report["provider_connections"] = google.data_requests() if google else 0
        report["cold_call_ms_max"] = round(1000 * max(first_call), 1)
        report["after_cycles"] = sample(controller.pid, a.settle, a.seconds)
        report["workers_after_retirement"] = workers()

        shutdown_began = time.monotonic()
        controller.terminate()
        try:
            controller.wait(60)
        except subprocess.TimeoutExpired:
            controller.kill()
            controller.wait(10)
        report["controller_exit_code"] = controller.returncode
        report["shutdown_duration_ms"] = round((time.monotonic() - shutdown_began) * 1000, 1)

        cleanup_began = time.monotonic()
        log.close()
        if google:
            google.stop()
            google = None
        report["workers_after_shutdown"] = workers()
        report["cleanup_duration_ms"] = round((time.monotonic() - cleanup_began) * 1000, 1)

        print(json.dumps(report, indent=2))
        passed = (
            report["executable_within_budget"]
            and report["cold"]["within_budget"]
            and report["after_cycles"]["within_budget"]
            and report["workers_started_during_discovery"] == 0
            and report["workers_after_discovery"] == 0
            and report["workers_after_retirement"] == 0
            and report["workers_after_shutdown"] == 0
            and report["controller_exit_code"] == 0
            and started >= 2 * a.cycles
            and (not (a.native or a.fake_google) or report["provider_connections"] >= 2 * a.cycles)
        )
        sys.exit(0 if passed else "budget or lifecycle check failed")
    finally:
        if controller.poll() is None:
            controller.terminate()
            try:
                controller.wait(60)
            except subprocess.TimeoutExpired:
                controller.kill()
                controller.wait(10)
        if not log.closed:
            log.close()
        if google:
            google.stop()


if __name__ == "__main__":
    main()
