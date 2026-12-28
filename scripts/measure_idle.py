#!/usr/bin/env python3
"""Run the idle procedure from AGENTS.md against a release controller.

Samples a cold controller, runs worker start/call/retire cycles in the same
process, then samples again. Development tool only; the controller does not
need Python. Results are host-specific, so keep them under /evidence/.
"""

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import platform
import re as _re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

LIMITS = {"size": 10 * 2**20, "rss": 20 * 2**20, "cpu": 0.5}


class ClientError(RuntimeError):
    """Raised by Client when raise_on_error=True and a protocol or transport error occurs."""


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


def memory_total_bytes():
    try:
        for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def rss(pid):
    pages = int(pathlib.Path(f"/proc/{pid}/statm").read_text().split()[1])
    return pages * os.sysconf("SC_PAGE_SIZE")


def cpu_seconds(pid):
    fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def sample(pid, settle, seconds):
    time.sleep(settle)
    total_began, idle_began = host_cpu()
    window_started_ns = time.time_ns()
    began, cpu_began = time.monotonic(), cpu_seconds(pid)
    samples = []
    for n in range(1, seconds + 1):
        time.sleep(max(0, began + n - time.monotonic()))
        samples.append(rss(pid))
    elapsed = time.monotonic() - began
    cpu_delta = cpu_seconds(pid) - cpu_began
    window_finished_ns = time.time_ns()
    total_now, idle_now = host_cpu()
    total_delta = total_now - total_began
    idle_delta = idle_now - idle_began
    peak = max(samples) if samples else rss(pid)
    percent = (100 * cpu_delta / elapsed) if elapsed > 0 else 0.0
    busy = 100 * (1 - idle_delta / max(total_delta, 1))
    return {
        "window_started_ns": window_started_ns,
        "window_finished_ns": window_finished_ns,
        "sample_count": len(samples),
        "elapsed_seconds": round(elapsed, 4),
        "cpu_delta_seconds": round(cpu_delta, 6),
        "host_cpu_busy_percent": round(busy, 1),
        "peak_rss_bytes": peak,
        "cpu_percent_of_one_core": round(percent, 4),
        "within_budget": peak < LIMITS["rss"] and percent < LIMITS["cpu"],
    }


def _make_scratch(base, prefix):
    if base is not None:
        base_path = pathlib.Path(base)
        base_path.mkdir(parents=True, exist_ok=True)
        os.chmod(base_path, 0o700)
        root = pathlib.Path(tempfile.mkdtemp(prefix=prefix, dir=str(base_path)))
    else:
        root = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    os.chmod(root, 0o700)
    return root


def _remove_scratch(root):
    if root is None:
        return True
    try:
        if root.exists():
            shutil.rmtree(root)
    except OSError:
        return False
    return not root.exists()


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
        if self.process.poll() is None:
            self.process.kill()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass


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
            try:
                stream = self.listener.accept()[0]
            except OSError:
                return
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
        try:
            self.listener.close()
        except OSError:
            pass


class Client:
    def __init__(self, runtime, ws, timeout=60, raise_on_error=False):
        self.raise_on_error = raise_on_error
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(timeout)
        self.socket.connect(str(runtime / "controller.sock"))
        self.socket.sendall((json.dumps({"workspace": ws}) + "\n").encode())
        self.reader = self.socket.makefile("r")
        self.request("initialize", {"protocolVersion": "2025-11-25"})

    def request(self, method, params, req_id=1):
        message = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        self.socket.sendall((json.dumps(message) + "\n").encode())
        raw = self.reader.readline()
        if raw == "":
            msg = f"{method} failed: EOF"
            if self.raise_on_error:
                raise EOFError(msg)
            sys.exit(msg)
        reply = json.loads(raw)
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or reply.get("id") != req_id or "result" not in reply or "error" in reply:
            msg = f"{method} failed: {reply}"
            if self.raise_on_error:
                raise ClientError(msg)
            sys.exit(msg)
        return reply["result"]

    def shutdown_socket(self):
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.socket.close()
        except OSError:
            pass

    def close(self):
        try:
            self.reader.close()
        except OSError:
            pass
        try:
            self.socket.close()
        except OSError:
            pass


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
    p.add_argument("--scratch-dir", help="private parent directory for temporary workspace state")
    a = p.parse_args()

    root = _make_scratch(a.scratch_dir, "wsmcp-idle-")
    instance = a.instance or f"idle-{os.getpid()}"
    config = root / "workspaces.toml"
    text = f"instance = '{instance}'\nruntime_dir = '{root}/run'\n"
    text += f"[limits]\nidle_timeout_ms = 100\n[podman]\npath = '{a.podman}'\nruntime = '{a.runtime}'\n"
    google = None
    controller = None
    log = None
    clients = []

    def _on_signal(signum, _frame):
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    def workers():
        listing = output(
            a.podman, "ps", "--all", "--format={{.Names}}",
            f"--filter=label=io.workspaces-mcp.instance={instance}",
        )
        return len(listing.splitlines())

    def stop_resources():
        nonlocal google, log
        for c in list(clients):
            c.close()
        clients.clear()
        if controller is not None and controller.poll() is None:
            controller.terminate()
            try:
                controller.wait(60)
            except subprocess.TimeoutExpired:
                controller.kill()
                controller.wait(10)
        if log is not None and not log.closed:
            log.close()
        if google is not None:
            google.stop()
            google = None

    try:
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

        log = open(root / "log", "w")
        controller = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=log)
        deadline = time.monotonic() + 30
        while "ready" not in (root / "log").read_text():
            if controller.poll() is not None or time.monotonic() > deadline:
                sys.exit("controller did not start:\n" + (root / "log").read_text())
            time.sleep(0.05)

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
            "logical_cpus": os.cpu_count() or 0,
            "memory_total_bytes": memory_total_bytes(),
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
        clients.extend(Client(root / "run", ws) for ws in ("alpha", "beta"))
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
        cycles_completed = 0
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
            cycles_completed += 1
        log_text = (root / "log").read_text()
        start_ms = [int(m) for m in _re.findall(r" started \((\d+) ms\)", log_text)]
        started = len(start_ms)
        by_ws = {"alpha": 0, "beta": 0}
        ws_pat = _re.compile(rf"worker wsmcp-{_re.escape(instance)}-(alpha|beta)-[0-9a-f]+ started \(\d+ ms\)")
        for m in ws_pat.finditer(log_text):
            by_ws[m.group(1)] += 1
        for client in list(clients):
            client.close()
        clients.clear()
        report["cycles"] = a.cycles
        report["cycles_completed"] = cycles_completed
        report["workers_started"] = started
        report["workers_started_by_workspace"] = by_ws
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
        scratch_cleaned = _remove_scratch(root)
        report["scratch_cleaned"] = scratch_cleaned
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
            and report["cycles_completed"] == a.cycles
            and started >= 2 * a.cycles
            and by_ws["alpha"] >= a.cycles
            and by_ws["beta"] >= a.cycles
            and by_ws["alpha"] + by_ws["beta"] == started
            and scratch_cleaned
            and (not (a.native or a.fake_google) or report["provider_connections"] >= 2 * a.cycles)
        )
        sys.exit(0 if passed else "budget or lifecycle check failed")
    finally:
        stop_resources()
        _remove_scratch(root)


if __name__ == "__main__":
    main()
