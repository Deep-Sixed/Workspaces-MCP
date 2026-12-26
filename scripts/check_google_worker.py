#!/usr/bin/env python3
"""Run the Google Workspace worker image behind the controller.

Provider data is synthetic and no real credentials are involved. With
--fake-google the controller also signs in and makes its requests over TLS, and
a third workspace signs in with the Gemini extension's flow. Two workspaces run
at once, and one of them may not use Gmail. Reports time to the first tool
response and the peak memory of each worker.
"""

import argparse
import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from measure_idle import Client, FakeGoogle, output, output_or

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
    a = p.parse_args()

    root = pathlib.Path(tempfile.mkdtemp(prefix="wsmcp-google-"))
    instance = f"google-{os.getpid()}"
    config = root / "workspaces.toml"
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
    if google:
        text += (
            f"[[workspace]]\nid = 'gamma'\nenabled = true\nadapter = 'google-workspace'\n"
            f"adapter_version = '{VERSION}'\nimage = '{a.image}'\nprovider = 'google'\n"
            f"login = 'gemini-extension'\ncredentials = '{google.root}/gamma.json'\n"
            f"operations = {json.dumps(CALENDAR)}\n"
        )
    config.write_text(text)
    config.chmod(0o600)
    log = root / "log"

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
        client = Client(root / "run" / f"{ws}.sock")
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

    def extension_login():
        """Sign in while playing the browser and the extension's token service."""
        login = subprocess.Popen(
            [a.binary, "login", "gamma", "--config", str(config)], stdout=subprocess.PIPE, text=True
        )
        url = next((line.strip() for line in login.stdout if line.startswith("https://")), "")
        asked = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        if not asked:
            return False
        state = json.loads(base64.b64decode(asked["state"]))
        tokens = {
            "access_token": "access-gamma-0", "refresh_token": "extension-gamma",
            "scope": asked["scope"], "state": state["csrf"],
        }
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        direct.open(state["uri"] + "?" + urllib.parse.urlencode(tokens), timeout=10).read()
        said = login.stdout.read()
        return login.wait(10) == 0 and "signed in as gamma@example.test" in said and workers() == []

    checks = {}
    report = {"checks": checks, "worker_memory_limit_mib": a.memory}
    with open(log, "w") as sink:
        controller = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=sink)
    try:
        deadline = time.monotonic() + 60
        while "ready" not in log.read_text():
            if controller.poll() is not None or time.monotonic() > deadline:
                sys.exit("controller did not start:\n" + log.read_text())
            time.sleep(0.05)
        if google:
            began = time.monotonic()
            checks["extension_sign_in"] = extension_login()
            report["extension_sign_in_ms"] = round((time.monotonic() - began) * 1000)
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
            (google.root / "status").write_text("404")
            failed = tool(alpha, "calendar_listEvents", calendarId="missing@example.test")
            (google.root / "status").unlink()
            (google.root / "beta.json").unlink()
            signed_out = tool(beta, "calendar_list")
            report["error_texts"] = [failed, signed_out]
            checks["provider_errors_reach_the_client"] = (
                "fake failure for alpha" in failed and "no usable Google login" in signed_out
            )
            checks["one_request_per_provider_error"] = (
                (google.root / "requests").read_text().count("missing%40example.test") == 1
            )
        if google:
            gamma = Client(root / "run" / "gamma.sock")
            listed = tool(gamma, "calendar_list")
            checks["extension_account_is_used"] = json.loads(listed)[0]["id"] == "gamma@example.test"
        names = workers()
        checks["one_worker_each"] = len(names) == (3 if google else 2)
        report["peak_worker_memory_bytes"] = [peak_memory(n) for n in names]
        controller.terminate()
        checks["clean_shutdown"] = (
            controller.wait(90) == 0 and workers() == [] and log.read_text().count("(cooperative") == len(names)
        )
    finally:
        if controller.poll() is None:
            controller.terminate()
            controller.wait(90)
        if google:
            google.stop()
    print(json.dumps(report, indent=2))
    sys.exit(0 if all(checks.values()) else "some checks failed:\n" + log.read_text())


if __name__ == "__main__":
    main()
