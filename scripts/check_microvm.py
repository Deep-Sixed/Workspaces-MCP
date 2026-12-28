#!/usr/bin/env python3
"""Check worker isolation and crash cleanup on a host with Podman and krun.

Uses the synthetic worker image and no credentials. The Rust tests cover policy
and routing with a stand-in podman; these checks need real microVMs.
"""

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

from measure_idle import Client, output


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default="target/release/workspaces-mcp")
    p.add_argument("--podman", default="podman")
    p.add_argument("--runtime", default="krun")
    p.add_argument("--image", required=True)
    p.add_argument("--instance", help="explicit controller instance name")
    a = p.parse_args()

    root = pathlib.Path(tempfile.mkdtemp(prefix="wsmcp-check-"))
    instance = a.instance or f"check-{os.getpid()}"
    config = root / "workspaces.toml"
    text = f"instance = '{instance}'\nruntime_dir = '{root}/run'\n"
    text += f"[podman]\npath = '{a.podman}'\nruntime = '{a.runtime}'\n"
    for ws in ("alpha", "beta"):
        text += (
            f"[[workspace]]\nid = '{ws}'\nenabled = true\nadapter = 'mock'\nadapter_version = '1'\n"
            f"image = '{a.image}'\nprovider = 'synthetic'\noperations = ['calendar.events.list']\n"
        )
    config.write_text(text)
    config.chmod(0o600)
    log = root / "log"

    def workers():
        return output(
            a.podman, "ps", "--all", "--format={{.Names}}",
            f"--filter=label=io.workspaces-mcp.instance={instance}",
        ).splitlines()

    def start():
        with open(log, "w") as sink:
            process = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=sink)
        deadline = time.monotonic() + 60
        while "ready" not in log.read_text():
            if process.poll() is not None or time.monotonic() > deadline:
                process.kill()
                sys.exit("controller did not start:\n" + log.read_text())
            time.sleep(0.05)
        return process

    def scenario(client, name):
        result = client.request(
            "tools/call", {"name": "mock_scenario", "arguments": {"scenario": name}}
        )
        return result["structuredContent"]

    checks = {}
    controller = start()
    try:
        alpha, beta = (Client(root / "run", ws) for ws in ("alpha", "beta"))
        host = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        ids = {host, scenario(alpha, "boot_id")["boot_id"], scenario(beta, "boot_id")["boot_id"]}
        checks["separate_guest_kernels"] = len(ids) == 3 and "" not in ids
        checks["no_direct_network"] = scenario(alpha, "network")["reached"] == []

        call = {"name": "mock_scenario", "arguments": {"scenario": "hang"}}
        message = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call}
        alpha.socket.sendall((json.dumps(message) + "\n").encode())
        time.sleep(1)
        controller.kill()
        controller.wait()
        time.sleep(1)
        left = workers()
        # Without a leftover the restart would have nothing to prove.
        checks["stalled_worker_outlives_crash"] = len(left) >= 1
        controller = start()
        checks["restart_removes_leftovers"] = workers() == []
        again = Client(root / "run", "alpha")
        checks["works_after_restart"] = scenario(again, "sleep")["slept"] is True
        controller.terminate()
        checks["clean_shutdown"] = controller.wait(90) == 0 and workers() == []
    finally:
        if controller.poll() is None:
            controller.terminate()
            controller.wait(90)
    print(json.dumps(checks, indent=2))
    sys.exit(0 if all(checks.values()) else "some checks failed")


if __name__ == "__main__":
    main()
