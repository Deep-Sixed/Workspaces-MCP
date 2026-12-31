#!/usr/bin/env python3
"""Check worker isolation and crash cleanup on a host with Podman and krun.

Uses the synthetic worker image and no credentials. The Rust tests cover policy
and routing with a stand-in podman; these checks need real microVMs.
"""

import argparse
import json
import os
import pathlib
import select
import signal
import subprocess
import sys
import time

from measure_idle import (
    Client,
    _make_scratch,
    _remove_scratch,
    _scratch_open_write,
    _scratch_read_text,
    _scratch_write_text,
    output,
)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default="target/release/workspaces-mcp")
    p.add_argument("--podman", default="podman")
    p.add_argument("--runtime", default="krun")
    p.add_argument("--image", required=True)
    p.add_argument("--instance", help="explicit controller instance name")
    p.add_argument("--scratch-dir", help="private parent directory for temporary workspace state")
    a = p.parse_args()

    root = _make_scratch(a.scratch_dir, "wsmcp-check-")
    instance = a.instance or f"check-{os.getpid()}"
    config = root / "workspaces.toml"
    controller = None
    clients = []

    def _on_signal(signum, _frame):
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    def workers():
        return output(
            a.podman, "ps", "--all", "--format={{.Names}}",
            f"--filter=label=io.workspaces-mcp.instance={instance}",
        ).splitlines()

    def start():
        with _scratch_open_write(root, "log", append=False, mode=0o600) as sink:
            process = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=sink)
        deadline = time.monotonic() + 60
        while "ready" not in _scratch_read_text(root, "log"):
            if process.poll() is not None or time.monotonic() > deadline:
                process.kill()
                sys.exit("controller did not start:\n" + _scratch_read_text(root, "log"))
            time.sleep(0.05)
        return process

    def scenario(client, name, req_id=1, **extra):
        args = {"scenario": name}
        args.update(extra)
        result = client.request(
            "tools/call", {"name": "mock_scenario", "arguments": args}, req_id=req_id
        )
        return result["structuredContent"]

    checks = {}
    try:
        text = f"instance = '{instance}'\nruntime_dir = '{root}/run'\n"
        text += f"[podman]\npath = '{a.podman}'\nruntime = '{a.runtime}'\n"
        for ws in ("alpha", "beta"):
            text += (
                f"[[workspace]]\nid = '{ws}'\nenabled = true\nadapter = 'mock'\nadapter_version = '1'\n"
                f"image = '{a.image}'\nprovider = 'synthetic'\noperations = ['calendar.events.list']\n"
            )
        _scratch_write_text(root, "workspaces.toml", text, mode=0o600)

        controller = start()
        alpha, beta = (Client(root / "run", ws, timeout=30, raise_on_error=True) for ws in ("alpha", "beta"))
        clients.extend((alpha, beta))
        host = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        ids = {host, scenario(alpha, "boot_id")["boot_id"], scenario(beta, "boot_id")["boot_id"]}
        checks["separate_guest_kernels"] = len(ids) == 3 and "" not in ids

        probe_file = "iso-probe.txt"
        a_write = scenario(alpha, "scratch_write", file=probe_file, value="alpha-secret-token")
        b_seen = scenario(beta, "scratch_read", file=probe_file)
        b_write = scenario(beta, "scratch_write", file=probe_file, value="beta-secret-token")
        a_read = scenario(alpha, "scratch_read", file=probe_file)
        checks["isolated_scratch_space"] = (
            a_write.get("written") is True
            and b_seen.get("exists") is False
            and b_write.get("written") is True
            and a_read.get("exists") is True
            and a_read.get("value") == "alpha-secret-token"
            and not pathlib.Path("/tmp", probe_file).exists()
        )
        checks["no_direct_network"] = scenario(alpha, "network")["reached"] == []

        beta_before = [n for n in workers() if f"-{instance}-beta-" in n]
        cancel_msg = {
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {"name": "mock_scenario", "arguments": {"scenario": "hang"}},
        }
        beta.socket.sendall((json.dumps(cancel_msg) + "\n").encode())
        time.sleep(0.5)
        cancel_note = {
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 77},
        }
        beta.socket.sendall((json.dumps(cancel_note) + "\n").encode())
        deadline = time.monotonic() + 20
        beta_gone = False
        if len(beta_before) == 1:
            while time.monotonic() < deadline:
                if beta_before[0] not in workers():
                    beta_gone = True
                    break
                time.sleep(0.05)
        silent_cancel = select.select([beta.socket], [], [], 0.2)[0] == []
        fresh_ok = silent_cancel and scenario(beta, "sleep", req_id=78)["slept"] is True
        beta_after = [n for n in workers() if f"-{instance}-beta-" in n]
        checks["cancellation_tears_down_worker"] = (
            len(beta_before) == 1
            and beta_gone
            and silent_cancel
            and fresh_ok
            and bool(beta_after)
            and beta_before[0] not in beta_after
        )

        call = {"name": "mock_scenario", "arguments": {"scenario": "hang"}}
        message = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call}
        alpha.socket.sendall((json.dumps(message) + "\n").encode())
        time.sleep(1)
        controller.kill()
        controller.wait(30)
        time.sleep(1)
        left = workers()
        # Without a leftover the restart would have nothing to prove.
        checks["stalled_worker_outlives_crash"] = len(left) >= 1
        for c in list(clients):
            c.close()
        clients.clear()
        controller = start()
        checks["restart_removes_leftovers"] = workers() == []
        again = Client(root / "run", "alpha")
        clients.append(again)
        checks["works_after_restart"] = scenario(again, "sleep")["slept"] is True
        again.close()
        clients.clear()
        controller.terminate()
        checks["clean_shutdown"] = controller.wait(90) == 0 and workers() == []
        checks["scratch_cleaned"] = _remove_scratch(root)
    finally:
        for c in list(clients):
            c.close()
        if controller is not None and controller.poll() is None:
            controller.terminate()
            try:
                controller.wait(90)
            except subprocess.TimeoutExpired:
                controller.kill()
                controller.wait(10)
        _remove_scratch(root)
    print(json.dumps(checks, indent=2))
    sys.exit(0 if all(checks.values()) else "some checks failed")


if __name__ == "__main__":
    main()
