#!/usr/bin/env python3
"""Check native mode with several made-up accounts and a fake Google.

Every workspace signs in with one command and then runs the real Google
Workspace server in its own worker. The workers and the controller only ever
talk to the fake server on this machine. Covers concurrent use, renewal,
restarts, a crash, an outage, revocation and cleanup.
"""

import argparse
import base64
import json
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from typing import NamedTuple

from check_google_worker import VERSION
from measure_idle import Client, FakeGoogle, output, output_or, rss

# Renewed tokens are due again after three seconds by the guest's clock, which
# runs up to two seconds behind on krun.
DUE = 6
SCOPES = {"calendar": "https://www.googleapis.com/auth/calendar.readonly",
          "gmail": "https://www.googleapis.com/auth/gmail.readonly"}
DAY = {"timeMin": "2030-01-01T09:00:00Z", "timeMax": "2030-01-01T18:00:00Z"}


class CallOutcome(NamedTuple):
    kind: str  # "ok", "app_error", "protocol_error", "malformed", "eof", "reset", "timeout", "os_error", "exception"
    text: str


def classify_line(line):
    """Classify one JSON-RPC response line without conflating errors, malformed data, or tool output."""
    if line == "":
        return CallOutcome("eof", "")
    try:
        reply = json.loads(line)
    except json.JSONDecodeError:
        return CallOutcome("malformed", line)
    if not isinstance(reply, dict):
        return CallOutcome("malformed", line)
    if "result" in reply and "error" not in reply:
        result = reply["result"]
        if not isinstance(result, dict):
            return CallOutcome("malformed", line)
        content = result.get("content")
        if not isinstance(content, list) or not content or not isinstance(content[0], dict):
            return CallOutcome("malformed", line)
        text = content[0].get("text")
        if not isinstance(text, str):
            return CallOutcome("malformed", line)
        if result.get("isError") is True:
            return CallOutcome("app_error", text)
        return CallOutcome("ok", text)
    if "error" in reply and "result" not in reply:
        error = reply["error"]
        if (
            isinstance(error, dict)
            and isinstance(error.get("code"), int)
            and not isinstance(error.get("code"), bool)
            and isinstance(error.get("message"), str)
        ):
            return CallOutcome("protocol_error", error["message"])
        return CallOutcome("malformed", line)
    return CallOutcome("malformed", line)


def classify_socket_exception(exc):
    """Classify socket/transport errors while keeping timeouts distinct from OSError disconnects."""
    detail = f"{type(exc).__name__}: {exc}"
    if isinstance(exc, (TimeoutError, FuturesTimeoutError, socket.timeout)):
        return CallOutcome("timeout", detail)
    if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
        return CallOutcome("reset", detail)
    if isinstance(exc, EOFError):
        return CallOutcome("eof", detail)
    if isinstance(exc, OSError):
        return CallOutcome("os_error", detail)
    return CallOutcome("exception", detail)


def foreign_leaks(ws, all_accounts, text):
    others = [n for n in all_accounts if n != ws]
    return [
        o for o in others
        if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(o)}(?![A-Za-z0-9_])", text)
    ]


def matches_positive_identity(ws, all_accounts, expected, outcome):
    """Accept an expected identity match ONLY on a successful tool response with no foreign leaks."""
    if outcome.kind != "ok":
        return False, []
    leaked = foreign_leaks(ws, all_accounts, outcome.text)
    exact_present = bool(re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(expected)}(?![A-Za-z0-9_.-])", outcome.text))
    return exact_present and not leaked, leaked


def is_permitted_crash_outcome(outcome):
    """Only explicit EOF or connection reset/broken pipe count as controller-SIGKILL disconnects."""
    return outcome.kind in ("eof", "reset")


def sign_in(binary, config, ws, scopes):
    """Run the login command and play the browser and the extension's service."""
    began = time.monotonic()
    login = subprocess.Popen(
        [binary, "login", ws, "--config", str(config)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    url = next((line for line in login.stdout if line.startswith("https://")), "")
    offered = time.monotonic() - began
    asked = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url.strip()).query))
    if not asked:
        login.kill()
        return False, "no address", 0
    state = json.loads(base64.b64decode(asked["state"]))
    back = urllib.parse.urlsplit(state["uri"])
    query = urllib.parse.urlencode({
        "access_token": f"access-{ws}-0", "refresh_token": f"native-{ws}", "scope": asked["scope"],
        "token_type": "Bearer", "expiry_date": int(time.time() * 1000) + 3600_000, "state": state["csrf"],
    })
    with socket.create_connection((back.hostname, back.port), 10) as browser:
        browser.sendall(f"GET {back.path}?{query} HTTP/1.1\r\nhost: x\r\n\r\n".encode())
        browser.recv(1000)
    text = login.stdout.read()
    good = (
        login.wait(60) == 0
        and set(asked["scope"].split()) == set(scopes)
        and f"{ws}@example.test" in text
        and f"native-{ws}" not in text
    )
    return good, text, round(offered * 1000)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default="target/release/workspaces-mcp")
    p.add_argument("--podman", default="podman")
    p.add_argument("--runtime", default="krun")
    p.add_argument("--memory", type=int, default=512, help="worker memory limit in MiB")
    p.add_argument("--image", default=f"localhost/workspaces-mcp-google:{VERSION}")
    p.add_argument("--fake-google", default="target/release/examples/fake_google")
    p.add_argument("--accounts", type=int, default=2)
    p.add_argument("--instance", help="explicit controller instance name")
    a = p.parse_args()

    root = pathlib.Path(tempfile.mkdtemp(prefix="wsmcp-native-"))
    google = FakeGoogle(a.fake_google, root, ())
    names = [f"account-{n + 1}" for n in range(a.accounts)]
    first, second = names[:2]
    instance = a.instance or f"native-{os.getpid()}"
    config = root / "workspaces.toml"
    log = root / "log"
    accounts = root / "accounts"
    # One more, which is added while the others run.
    extra = f"account-{a.accounts + 1}"
    services = {ws: ["calendar"] + (["gmail"] if n % 2 == 0 else []) for n, ws in enumerate([*names, extra])}
    scopes = {ws: [SCOPES[s] for s in services[ws]] for ws in services}

    def command(*args):
        return output(a.binary, *args, "--config", str(config))

    def configure(idle_ms=60_000):
        text = f"instance = '{instance}'\nruntime_dir = '{root}/run'\n[limits]\nworker_memory_mib = {a.memory}\n"
        text += f"max_workers = {a.accounts + 1}\nidle_timeout_ms = {idle_ms}\n"
        text += f"[podman]\npath = '{a.podman}'\nruntime = '{a.runtime}'\n{google.settings}"
        text += f"[accounts]\ndirectory = '{accounts}'\nprovider = 'native'\nimage = '{a.image}'\n"
        text += f"adapter = 'google-workspace'\nadapter_version = '{VERSION}'\n"
        config.write_text(text)
        config.chmod(0o600)

    def workers():
        return output(
            a.podman, "ps", "--all", "--format={{.Names}}",
            f"--filter=label=io.workspaces-mcp.instance={instance}",
        ).splitlines()

    def wait_for(check, seconds=30):
        deadline = time.monotonic() + seconds
        while not check():
            if time.monotonic() > deadline:
                return False
            time.sleep(0.05)
        return True

    def serve():
        before = log.read_text().count("workspaces-mcp: ready") if log.exists() else 0
        with open(log, "a") as sink:
            process = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=sink)
        if not wait_for(lambda: log.read_text().count("workspaces-mcp: ready") > before, 60):
            process.kill()
            sys.exit("controller did not start:\n" + log.read_text())
        return process

    def call_detailed(ws, name, timeout=60, **arguments):
        """Perform one tool call and return a distinct CallOutcome."""
        client = None
        try:
            client = Client(root / "run", ws, timeout=timeout)
            message = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
            client.socket.sendall((json.dumps(message) + "\n").encode())
            line = client.reader.readline()
            return classify_line(line)
        except Exception as exc:
            return classify_socket_exception(exc)
        finally:
            if client is not None:
                client.close()

    def refusal(ws):
        """What a client is told that asks for a workspace that does not exist."""
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(15)
            client.connect(str(root / "run" / "controller.sock"))
            client.sendall((json.dumps({"workspace": ws}) + "\n").encode())
            with client.makefile("r") as reader:
                return reader.readline()

    failures = []

    def sanitize(text):
        return re.sub(r"(?:access|native)-[A-Za-z0-9_.-]+", "<redacted>", text)[:240]

    def works(ws):
        outcome = call_detailed(ws, "calendar_list")
        matched, leaked = matches_positive_identity(ws, services, f"{ws}@example.test", outcome)
        if matched:
            return True
        failures.append({
            "ws": ws,
            "tool": "calendar_list",
            "kind": outcome.kind,
            "response": sanitize(outcome.text),
            "leaked": leaked,
        })
        return False

    def everything(ws):
        """Overlapping calls, which must all see this account and no other."""
        own, event = f"{ws}@example.test", f"{ws}-event-1"
        cases = [
            ("calendar_list", {}, own, True),
            ("calendar_listEvents", {"calendarId": own, **DAY}, event, True),
            ("calendar_getEvent", {"eventId": event}, event, True),
            ("calendar_findFreeTime", {"attendees": ["me"], "duration": 30, **DAY}, "2030-01-01T10:00:00.000Z", True),
        ]
        if len(scopes[ws]) > 1:
            cases.append(("gmail_search", {"query": "is:unread"}, f"{ws}-message-1", True))
            cases.append(("gmail_listLabels", {}, f"{ws}-label-1", True))
        else:
            cases.append(("gmail_search", {"query": "is:unread"}, "unknown or unauthorized tool", False))
        with ThreadPoolExecutor(4) as calls:
            futures = [(c, calls.submit(call_detailed, ws, c[0], **c[1])) for c in cases]
            outcomes = []
            for c, fut in futures:
                try:
                    outcomes.append((c, fut.result()))
                except Exception as exc:
                    outcomes.append((c, classify_socket_exception(exc)))
        ok = True
        for c, outcome in outcomes:
            tool_name, _, expected, expect_ok = c
            if expect_ok:
                matched, leaked = matches_positive_identity(ws, services, expected, outcome)
                if not matched:
                    ok = False
                    failures.append({
                        "ws": ws,
                        "tool": tool_name,
                        "kind": outcome.kind,
                        "response": sanitize(outcome.text),
                        "leaked": leaked,
                    })
            else:
                leaked = foreign_leaks(ws, services, outcome.text)
                if outcome.kind != "protocol_error" or expected not in outcome.text or leaked:
                    ok = False
                    failures.append({
                        "ws": ws,
                        "tool": tool_name,
                        "kind": outcome.kind,
                        "response": sanitize(outcome.text),
                        "leaked": leaked,
                    })
        return ok

    def renewals(ws):
        path = google.root / "requests"
        return path.read_text().splitlines().count(f"renew native-{ws}") if path.exists() else 0

    def token(ws):
        return json.loads((accounts / f"{ws}.json").read_text())["files"]["token"]

    def peak_memory(name):
        pid = output_or("", a.podman, "inspect", "--format={{.State.Pid}}", name)
        try:
            status = pathlib.Path(f"/proc/{int(pid)}/status").read_text()
        except (OSError, ValueError):
            return None
        return next(int(s.split()[1]) * 1024 for s in status.splitlines() if s.startswith("VmHWM"))

    checks = {}
    report = {"accounts": a.accounts, "checks": checks, "worker_memory_limit_mib": a.memory}
    for ws in services:
        (google.root / f"scope-{ws}").write_text(" ".join(scopes[ws]))
    configure()
    for ws in names:
        command("add", ws, "--services", ",".join(services[ws]))
    controller = None
    try:
        with ThreadPoolExecutor(a.accounts) as pool:
            def each(run, among=names):
                futures = [(ws, pool.submit(run, ws)) for ws in among]
                results = []
                for ws, fut in futures:
                    try:
                        results.append(bool(fut.result()))
                    except Exception as exc:
                        failures.append({"ws": ws, "tool": run.__name__, "kind": "exception", "response": sanitize(f"{type(exc).__name__}: {exc}")})
                        results.append(False)
                return all(results)

            # Renewed tokens are soon due again.
            (google.root / "short").touch()
            signed = list(pool.map(lambda ws: sign_in(a.binary, config, ws, scopes[ws]), names))
            checks["one_command_signs_in"] = all(s[0] for s in signed) and workers() == []
            if not checks["one_command_signs_in"]:
                sys.exit(f"sign-in failed: {signed}")
            report["sign_in_address_ms"] = [s[2] for s in signed]
            modes = {(accounts / f"{ws}.json").stat().st_mode & 0o777 for ws in names}
            stored = {ws: (accounts / f"{ws}.json").read_text() for ws in names}
            checks["logins_are_private_and_encrypted"] = (
                modes == {0o600}
                and len(set(stored.values())) == a.accounts
                and not any(f"native-{ws}".encode() in base64.b64decode(token(ws)) for ws in names)
            )

            time.sleep(DUE)
            controller = serve()
            before = {ws: (renewals(ws), token(ws)) for ws in names}
            began = time.monotonic()
            checks["first_calls_work_at_once"] = each(works)
            report["all_first_responses_ms"] = round((time.monotonic() - began) * 1000)
            checks["logins_renew_themselves"] = all(
                renewals(ws) > before[ws][0] and token(ws) != before[ws][1] for ws in names
            )
            checks["overlapping_calls_keep_their_own_data"] = each(everything)
            running = workers()
            checks["one_worker_each"] = len(running) == a.accounts
            report["peak_worker_memory_bytes"] = [peak_memory(n) for n in running]
            report["controller_rss_bytes_with_all_active"] = rss(controller.pid)

            refresh_attempt = call_detailed(first, "auth_refreshToken")
            checks["sign_in_tools_are_not_offered"] = (
                refresh_attempt.kind == "protocol_error" and "unknown or unauthorized tool" in refresh_attempt.text
            )
            command("set", second, "--enabled", "no")
            second_stopped = wait_for(lambda: len(workers()) == a.accounts - 1)
            disabled_reply = call_detailed(second, "calendar_list")
            disabled_ok = (
                second_stopped
                and disabled_reply.kind == "protocol_error"
                and "not authorized" in disabled_reply.text
                and works(first)
            )
            command("set", second, "--enabled", "yes")
            checks["a_disabled_workspace_stops_alone"] = disabled_ok and each(works)

            # A new account joins and leaves while the others keep their workers.
            before = set(workers())
            command("add", extra, "--services", ",".join(services[extra]))
            joined = sign_in(a.binary, config, extra, scopes[extra])
            checks["an_account_can_join_while_others_run"] = (
                joined[0] and everything(extra) and each(everything) and before < set(workers())
            )
            command("remove", extra)
            extra_refusal = classify_line(refusal(extra))
            checks["an_account_can_leave_while_others_run"] = (
                wait_for(lambda: set(workers()) == before)
                and extra_refusal.kind == "protocol_error"
                and "not authorized" in extra_refusal.text
                and not list(accounts.glob(f"{extra}.*"))
                and each(works)
            )

            # A clean restart. The new workers start from the stored logins.
            controller.send_signal(signal.SIGTERM)
            checks["clean_shutdown"] = controller.wait(90) == 0 and workers() == []
            controller = serve()
            checks["logins_survive_a_controller_restart"] = each(works)

            # An outage of the extension's service must not cost anyone the login.
            (google.root / "down").touch()
            time.sleep(DUE)
            outage = call_detailed(first, "calendar_list")
            (google.root / "down").unlink()
            checks["an_outage_keeps_the_login"] = (
                outage.kind == "protocol_error" and "could not be renewed right now" in outage.text and works(first)
            )

            # A crash, with calls in progress. Hold both API requests at
            # fake_google until both have arrived and remain outstanding, then
            # kill the controller and verify strictly permitted disconnect outcomes.
            hold_flag = google.root / "hold"
            arrived_files = [google.root / f"arrived-{ws}" for ws in names[:2]]
            for marker in arrived_files:
                marker.unlink(missing_ok=True)
            hold_flag.touch()
            busy = [(ws, pool.submit(call_detailed, ws, "calendar_list", 12)) for ws in names[:2]]
            in_flight = wait_for(lambda: all(m.exists() for m in arrived_files), 15)
            still_outstanding = in_flight and all(not fut.done() for _, fut in busy)
            controller.kill()
            controller.wait(30)
            hold_flag.unlink(missing_ok=True)
            crash_outcomes_ok = still_outstanding
            if not still_outstanding:
                failures.append({
                    "ws": ",".join(names[:2]),
                    "tool": "crash_in_flight",
                    "kind": "sync_failure",
                    "response": f"in_flight={in_flight} still_outstanding={still_outstanding}",
                })
            for ws, fut in busy:
                try:
                    outcome = fut.result(timeout=15)
                except FuturesTimeoutError as exc:
                    fut.cancel()
                    outcome = classify_socket_exception(exc)
                except Exception as exc:
                    outcome = classify_socket_exception(exc)
                if not is_permitted_crash_outcome(outcome):
                    crash_outcomes_ok = False
                    failures.append({
                        "ws": ws,
                        "tool": "crash_in_flight",
                        "kind": outcome.kind,
                        "response": sanitize(outcome.text),
                    })
            for marker in arrived_files:
                marker.unlink(missing_ok=True)
            controller = serve()
            checks["a_crash_leaves_no_workers"] = crash_outcomes_ok and workers() == []
            checks["logins_survive_a_crash"] = each(works)

            # Google refuses one account from now on.
            (google.root / f"revoked-{first}").touch()
            time.sleep(DUE)
            refused, later = call_detailed(first, "calendar_list"), call_detailed(first, "calendar_list")
            report["revoked_texts"] = [refused.text, later.text]
            others = names[1:]
            checks["a_revoked_account_stops_alone"] = (
                all(o.kind == "protocol_error" and "run the login command" in o.text for o in (refused, later))
                and each(works, others)
                and wait_for(lambda: len(workers()) == a.accounts - 1)
            )
            (google.root / f"revoked-{first}").unlink()
            again = sign_in(a.binary, config, first, scopes[first])
            checks["signing_in_again_restores_it"] = again[0] and each(works)

            # One workspace always on, the others on demand.
            controller.send_signal(signal.SIGTERM)
            controller.wait(90)
            configure(idle_ms=2000)
            command("set", first, "--always-on", "yes")
            controller = serve()

            def only_first():
                running = workers()
                return len(running) == 1 and f"-{first}-" in running[0]

            starts = log.read_text().count(" started (")
            began = wait_for(lambda: log.read_text().count(" started (") > starts, 60)
            kept = workers()
            checks["an_always_on_worker_starts_by_itself"] = began and only_first()
            checks["only_the_others_retire"] = each(works) and wait_for(only_first) and workers() == kept
            output(a.podman, "rm", "--force", "--time=0", kept[0])
            checks["an_always_on_worker_comes_back"] = (
                wait_for(lambda: only_first() and workers() != kept, 60) and works(first)
            )

            controller.send_signal(signal.SIGTERM)
            controller.wait(90)
            checks["nothing_is_left_running"] = workers() == []
        text = log.read_text()
        kept = [json.loads((accounts / f"{ws}.json").read_text())["files"] for ws in names]
        checks["logs_have_no_account_data"] = not re.search("access-|native-account|example.test", text) and not any(
            value in text for files in kept for value in files.values()
        )
        asked = (google.root / "requests").read_text().splitlines()
        hosts = {line.split()[1].split("/")[0] for line in asked if line.startswith(("GET ", "POST "))}
        checks["only_expected_hosts"] = hosts == {"www.googleapis.com", "gmail.googleapis.com"}
        checks["no_anonymous_requests"] = not any(line.endswith(" nobody") for line in asked)
    finally:
        if controller and controller.poll() is None:
            controller.terminate()
            controller.wait(90)
        google.stop()
    if failures:
        report["failures"] = failures
    print(json.dumps(report, indent=2))
    sys.exit(0 if all(checks.values()) and not failures else "some checks failed:\n" + log.read_text())


if __name__ == "__main__":
    main()
