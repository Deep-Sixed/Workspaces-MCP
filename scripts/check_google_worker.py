#!/usr/bin/env python3
"""Run the Google Workspace worker image behind the controller.

Provider data is synthetic and no real credentials are involved. With
--fake-google the controller also signs in and makes its requests over TLS. Two
workspaces run at once, and one of them may not use Gmail. Reports time to the first tool
response and the peak memory of each worker.
"""

import argparse
import json
import os
import pathlib
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from measure_idle import (
    Client,
    FakeGoogle,
    _make_scratch,
    _remove_scratch,
    _scratch_exists,
    _scratch_open_write,
    _scratch_read_text,
    _scratch_unlink,
    _scratch_write_text,
    output,
    output_or,
)

VERSION = "0.0.8-089927e"
CALENDAR = [
    "calendar.calendarList.list", "calendar.events.get", "calendar.events.list", "calendar.freebusy.query",
]
GMAIL = ["gmail.labels.list", "gmail.messages.get", "gmail.messages.list"]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default="target/release/workspaces-mcp")
    p.add_argument("--podman", default="podman")
    p.add_argument("--runtime", default="krun")
    p.add_argument("--memory", type=int, default=512, help="worker memory limit in MiB")
    p.add_argument("--image", default=f"localhost/workspaces-mcp-google:{VERSION}")
    p.add_argument("--fake-google", help="fake_google binary, built from examples/")
    p.add_argument("--instance", help="explicit controller instance name")
    p.add_argument("--scratch-dir", help="private parent directory for temporary workspace state")
    a = p.parse_args()

    root = _make_scratch(a.scratch_dir, "wsmcp-google-")
    instance = a.instance or f"google-{os.getpid()}"
    config = root / "workspaces.toml"
    google = None
    controller = None
    alpha = beta = None

    def _on_signal(signum, _frame):
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    def workers():
        return output(
            a.podman, "ps", "--all", "--format={{.Names}}",
            f"--filter=label=io.workspaces-mcp.instance={instance}",
        ).splitlines()

    def peak_memory(name):
        """High-water mark of the process that Podman runs as the container."""
        pid = output_or("", a.podman, "inspect", "--format={{.State.Pid}}", name)
        try:
            status = pathlib.Path(f"/proc/{int(pid)}/status").read_text()
        except (OSError, ValueError):
            return None
        return next(int(s.split()[1]) * 1024 for s in status.splitlines() if s.startswith("VmHWM"))

    def tool(client, name, **arguments):
        result = client.request("tools/call", {"name": name, "arguments": arguments})
        return result["content"][0]["text"]

    day = {"timeMin": "2030-01-01T09:00:00Z", "timeMax": "2030-01-01T18:00:00Z"}

    def calendar(ws):
        client = Client(root / "run", ws)
        began = time.monotonic()
        listed = tool(client, "calendar_list")
        first = round((time.monotonic() - began) * 1000)
        own = f"{ws}@example.test"
        event = f"{ws}-event-1"
        good = (
            json.loads(listed)[0]["id"] == own
            and json.loads(tool(client, "calendar_listEvents", calendarId=own, **day))[0]["id"] == event
            and json.loads(tool(client, "calendar_getEvent", eventId=event))["id"] == event
            and json.loads(tool(client, "calendar_findFreeTime", attendees=["me"], duration=30, **day))["start"]
            .startswith("2030-01-01T10:00:00")
        )
        began = time.monotonic()
        tool(client, "calendar_list")
        return client, good, first, round((time.monotonic() - began) * 1000)

    checks = {}
    report = {
        "checks": checks,
        "worker_memory_limit_mib": a.memory,
        "peak_worker_memory_scope": "podman_state_pid_vmhwm_not_complete_microvm_cgroup_rss",
    }
    log_text = ""
    try:
        text = f"instance = '{instance}'\nruntime_dir = '{root}/run'\n"
        text += f"[limits]\nworker_memory_mib = {a.memory}\n"
        text += f"[podman]\npath = '{a.podman}'\nruntime = '{a.runtime}'\n"
        google = FakeGoogle(a.fake_google, root, ("alpha", "beta")) if a.fake_google else None
        text += google.settings if google else ""
        for ws, operations in (("alpha", CALENDAR + GMAIL), ("beta", CALENDAR)):
            provider = google.provider(ws) if google else "provider = 'synthetic'\n"
            text += (
                f"[[workspace]]\nid = '{ws}'\nenabled = true\nadapter = 'google-workspace'\n"
                f"adapter_version = '{VERSION}'\nimage = '{a.image}'\n{provider}operations = {json.dumps(operations)}\n"
            )
        _scratch_write_text(root, "workspaces.toml", text, mode=0o600)

        with _scratch_open_write(root, "log", append=False, mode=0o600) as sink:
            controller = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=sink)
        deadline = time.monotonic() + 60
        while "ready" not in _scratch_read_text(root, "log"):
            if controller.poll() is not None or time.monotonic() > deadline:
                sys.exit("controller did not start:\n" + _scratch_read_text(root, "log"))
            time.sleep(0.05)
        with ThreadPoolExecutor() as pool:
            (alpha, a_good, *a_ms), (beta, b_good, *b_ms) = pool.map(calendar, ("alpha", "beta"))
        checks["parallel_calendars_keep_their_own_data"] = a_good and b_good
        report["first_response_ms"] = [a_ms[0], b_ms[0]]
        report["next_response_ms"] = [a_ms[1], b_ms[1]]
        found = json.loads(tool(alpha, "gmail_search", query="is:unread"))["messages"][0]["id"]
        checks["gmail_works_where_allowed"] = (
            found == "alpha-message-1"
            and "Synthetic message for alpha" in tool(alpha, "gmail_get", messageId=found)
            and "alpha-label-1" in tool(alpha, "gmail_listLabels")
        )
        shown = [t["name"] for t in beta.request("tools/list", {})["tools"]]
        call = {"name": "gmail_search", "arguments": {}}
        beta.socket.sendall(
            (json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": call}) + "\n").encode()
        )
        checks["gmail_is_refused_elsewhere"] = (
            len(shown) == 4
            and all(n.startswith("calendar_") for n in shown)
            and json.loads(beta.reader.readline())["error"]["code"] == -32602
        )
        if google:
            _scratch_write_text(root, "google/status", "404", mode=0o600)
            failed = tool(alpha, "calendar_listEvents", calendarId="missing@example.test")
            _scratch_unlink(root, "google/status")
            _scratch_unlink(root, "google/beta.json")
            signed_out = tool(beta, "calendar_list")
            report["error_texts"] = [failed, signed_out]
            checks["provider_errors_reach_the_client"] = (
                "fake failure for alpha" in failed and "no usable Google login" in signed_out
            )
            checks["one_request_per_provider_error"] = (
                _scratch_read_text(root, "google/requests").count("missing%40example.test") == 1
            )
        names = workers()
        checks["one_worker_each"] = len(names) == 2
        report["peak_worker_memory_bytes"] = [peak_memory(n) for n in names]
        alpha.close()
        beta.close()
        alpha = beta = None
        controller.terminate()
        checks["clean_shutdown"] = (
            controller.wait(90) == 0 and workers() == [] and _scratch_read_text(root, "log").count("(cooperative") == 2
        )
        log_text = _scratch_read_text(root, "log")
        if google:
            google.stop()
            google = None
        checks["scratch_cleaned"] = _remove_scratch(root)
    finally:
        for c in (alpha, beta):
            if c is not None:
                c.close()
        if controller is not None and controller.poll() is None:
            controller.terminate()
            try:
                controller.wait(90)
            except subprocess.TimeoutExpired:
                controller.kill()
                controller.wait(10)
        if google is not None:
            google.stop()
        if not log_text:
            try:
                if _scratch_exists(root, "log"):
                    log_text = _scratch_read_text(root, "log")
            except OSError:
                pass
        _remove_scratch(root)
    print(json.dumps(report, indent=2))
    sys.exit(0 if all(checks.values()) else "some checks failed:\n" + log_text)


if __name__ == "__main__":
    main()
