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
import select
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from typing import NamedTuple

from check_google_worker import VERSION
from measure_idle import (
    Client,
    FakeGoogle,
    _make_scratch,
    _remove_scratch,
    _scratch_exists,
    _scratch_open_write,
    _scratch_read_text,
    _scratch_touch,
    _scratch_unlink,
    _scratch_write_text,
    output,
    output_or,
    rss,
)

# Renewed tokens are due again after three seconds by the guest's clock, which
# runs up to two seconds behind on krun.
DUE = 6
SCOPES = {"calendar": "https://www.googleapis.com/auth/calendar.readonly",
          "gmail": "https://www.googleapis.com/auth/gmail.readonly"}
DAY = {"timeMin": "2030-01-01T09:00:00Z", "timeMax": "2030-01-01T18:00:00Z"}
ALLOWED_RPC_KEYS = {"jsonrpc", "id", "result", "error"}


class CallOutcome(NamedTuple):
    kind: str  # "ok", "app_error", "protocol_error", "malformed", "eof", "reset", "timeout", "os_error", "exception"
    text: str
    texts: tuple = ()
    error_code: object = None


def _valid_rpc_id(value):
    return value is None or isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


def classify_line(line, expected_id=None):
    """Classify one JSON-RPC response line strictly without conflating errors, malformed data, or tool output."""
    if line == "":
        return CallOutcome("eof", "")
    try:
        reply = json.loads(line)
    except json.JSONDecodeError:
        return CallOutcome("malformed", line)
    if not isinstance(reply, dict):
        return CallOutcome("malformed", line)
    if not (set(reply.keys()) <= ALLOWED_RPC_KEYS):
        return CallOutcome("malformed", line)
    if reply.get("jsonrpc") != "2.0" or "id" not in reply:
        return CallOutcome("malformed", line)
    rid = reply["id"]
    if expected_id is not None:
        if type(rid) is not type(expected_id) or rid != expected_id:
            return CallOutcome("malformed", line)
    elif not _valid_rpc_id(rid):
        return CallOutcome("malformed", line)
    has_result = "result" in reply
    has_error = "error" in reply
    if has_result == has_error:
        return CallOutcome("malformed", line)
    if has_result:
        result = reply["result"]
        if not isinstance(result, dict):
            return CallOutcome("malformed", line)
        is_error = result.get("isError", False)
        if not isinstance(is_error, bool):
            return CallOutcome("malformed", line)
        content = result.get("content")
        if not isinstance(content, list) or not content:
            return CallOutcome("malformed", line)
        texts = []
        for item in content:
            if not isinstance(item, dict) or not isinstance(item.get("text"), str):
                return CallOutcome("malformed", line)
            texts.append(item["text"])
        return CallOutcome("app_error" if is_error else "ok", texts[0], texts=tuple(texts))
    error = reply["error"]
    if (
        isinstance(error, dict)
        and isinstance(error.get("code"), int)
        and not isinstance(error.get("code"), bool)
        and isinstance(error.get("message"), str)
    ):
        return CallOutcome("protocol_error", error["message"], error_code=error["code"])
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


def _check_tool_payload(tool_name, text, expected):
    try:
        data = json.loads(text)
    except ValueError:
        return False
    if tool_name in ("calendar_list", "calendar_listEvents"):
        return isinstance(data, list) and bool(data) and all(isinstance(x, dict) and x.get("id") == expected for x in data)
    if tool_name == "calendar_getEvent":
        return isinstance(data, dict) and data.get("id") == expected
    if tool_name == "calendar_findFreeTime":
        return isinstance(data, dict) and isinstance(data.get("start"), str) and data["start"].startswith(expected)
    if tool_name == "gmail_search":
        msgs = data.get("messages") if isinstance(data, dict) else None
        return isinstance(msgs, list) and bool(msgs) and all(isinstance(x, dict) and x.get("id") == expected for x in msgs)
    if tool_name == "gmail_listLabels":
        if isinstance(data, list):
            return bool(data) and all(isinstance(x, dict) and x.get("id") == expected for x in data)
        if isinstance(data, dict) and isinstance(data.get("labels"), list):
            return bool(data["labels"]) and all(isinstance(x, dict) and x.get("id") == expected for x in data["labels"])
        return False
    return False


def matches_positive_identity(ws, all_accounts, expected, outcome, tool_name=None):
    """Accept an expected identity match ONLY on a successful tool response with zero foreign leaks in any item."""
    if outcome.kind != "ok":
        return False, []
    all_texts = outcome.texts if outcome.texts else (outcome.text,)
    leaked = []
    for item_text in all_texts:
        for other in foreign_leaks(ws, all_accounts, item_text):
            if other not in leaked:
                leaked.append(other)
    if leaked:
        return False, leaked
    if tool_name is not None:
        return _check_tool_payload(tool_name, outcome.text, expected), []
    exact_present = bool(re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(expected)}(?![A-Za-z0-9_.-])", outcome.text))
    return exact_present, []


def is_permitted_crash_outcome(outcome):
    """Only explicit EOF or connection reset/broken pipe count as controller-SIGKILL disconnects."""
    return outcome.kind in ("eof", "reset")


def _kill_and_reap(proc):
    if proc.poll() is None:
        proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def sign_in(binary, config, ws, scopes, timeout=60):
    """Run the login command with bounded pipe reads and play the browser and extension service."""
    began = time.monotonic()
    deadline = began + timeout
    login = subprocess.Popen(
        [binary, "login", ws, "--config", str(config)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0,
    )
    fd = login.stdout.fileno()
    buf = b""
    url = ""
    chunks = []
    try:
        while not url:
            rem = deadline - time.monotonic()
            if rem <= 0:
                _kill_and_reap(login)
                return False, "login timed out waiting for auth URL", 0
            ready, _, _ = select.select([fd], [], [], min(rem, 1.0))
            if not ready:
                if login.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            buf += chunk
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                decoded = raw_line.decode("utf-8", errors="replace")
                if decoded.startswith("https://"):
                    url = decoded
                    break
        offered = time.monotonic() - began
        asked = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url.strip()).query)) if url else {}
        if not asked:
            _kill_and_reap(login)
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
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                _kill_and_reap(login)
                return False, "login timed out waiting for exit", round(offered * 1000)
            ready, _, _ = select.select([fd], [], [], min(rem, 1.0))
            if not ready:
                if login.poll() is not None:
                    continue
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
        rem = max(0.1, deadline - time.monotonic())
        exit_code = login.wait(timeout=rem)
    except (subprocess.TimeoutExpired, OSError, ValueError, KeyError) as exc:
        _kill_and_reap(login)
        return False, f"login error: {type(exc).__name__}: {exc}", 0
    finally:
        if login.stdout is not None:
            login.stdout.close()
    text = b"".join(chunks).decode("utf-8", errors="replace")
    good = (
        exit_code == 0
        and set(asked["scope"].split()) == set(scopes)
        and f"{ws}@example.test" in text
        and f"native-{ws}" not in text
    )
    return good, text, round(offered * 1000)


def remove_verified_worker_by_id(podman_bin, instance, workspace, worker_name, timeout=30):
    """Remove a specific worker strictly by verified immutable 64-hex container ID."""
    if not instance or not workspace or not worker_name:
        return False, "missing instance, workspace, or worker_name for verified removal"
    ps_cmd = [
        podman_bin,
        "ps",
        "--all",
        "--quiet",
        "--no-trunc",
        f"--filter=label=io.workspaces-mcp.instance={instance}",
        f"--filter=label=io.workspaces-mcp.workspace={workspace}",
        f"--filter=label=io.workspaces-mcp.worker={worker_name}",
    ]
    try:
        ps_res = subprocess.run(ps_cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, f"podman ps failed: {type(exc).__name__}: {exc}"
    if ps_res.returncode != 0:
        return False, f"podman ps exited {ps_res.returncode}: {ps_res.stderr.strip()}"
    ids = [line.strip() for line in ps_res.stdout.splitlines() if line.strip()]
    if len(ids) != 1:
        return False, f"expected 1 container matching worker tuple, found {len(ids)}"
    cid = ids[0]
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        return False, f"refusing non-immutable container ID: {cid!r}"

    inspect_cmd = [podman_bin, "inspect", "--type", "container", "--format", "json", cid]
    try:
        ins_res = subprocess.run(inspect_cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, f"podman inspect failed: {type(exc).__name__}: {exc}"
    if ins_res.returncode != 0:
        return False, f"podman inspect exited {ins_res.returncode}: {ins_res.stderr.strip()}"
    try:
        raw = json.loads(ins_res.stdout)
    except json.JSONDecodeError as exc:
        return False, f"invalid inspect JSON: {exc}"
    if isinstance(raw, list):
        if len(raw) != 1 or not isinstance(raw[0], dict):
            return False, "inspect JSON list must contain exactly one object"
        obj = raw[0]
    elif isinstance(raw, dict):
        obj = raw
    else:
        return False, "inspect JSON must be an object or single-element list"

    if obj.get("Id") != cid:
        return False, f"inspect Id mismatch: {obj.get('Id')!r} != {cid!r}"
    inspected_name = (obj.get("Name") or "").lstrip("/") if isinstance(obj.get("Name"), str) else ""
    if inspected_name != worker_name:
        return False, f"inspect Name mismatch: {inspected_name!r} != {worker_name!r}"
    config_obj = obj.get("Config")
    labels = config_obj.get("Labels") if isinstance(config_obj, dict) else None
    if not isinstance(labels, dict):
        return False, "inspect Config.Labels missing or not an object"
    if labels.get("io.workspaces-mcp.instance") != instance:
        return False, f"inspect instance label mismatch: {labels.get('io.workspaces-mcp.instance')!r} != {instance!r}"
    if labels.get("io.workspaces-mcp.workspace") != workspace:
        return False, f"inspect workspace label mismatch: {labels.get('io.workspaces-mcp.workspace')!r} != {workspace!r}"
    if labels.get("io.workspaces-mcp.worker") != worker_name:
        return False, f"inspect worker label mismatch: {labels.get('io.workspaces-mcp.worker')!r} != {worker_name!r}"

    rm_cmd = [podman_bin, "rm", "--force", "--time=0", cid]
    try:
        rm_res = subprocess.run(rm_cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, f"podman rm {cid} failed: {type(exc).__name__}: {exc}"
    if rm_res.returncode != 0:
        return False, f"podman rm {cid} exited {rm_res.returncode}: {rm_res.stderr.strip()}"
    exists_cmd = [podman_bin, "container", "exists", cid]
    try:
        ex_res = subprocess.run(exists_cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, f"podman container exists {cid} failed: {type(exc).__name__}: {exc}"
    if ex_res.returncode == 0:
        return False, f"container {cid} still present after rm"
    if ex_res.returncode != 1:
        return False, f"podman container exists {cid} exited {ex_res.returncode}: {ex_res.stderr.strip()}"
    return True, cid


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
    p.add_argument("--scratch-dir", help="private parent directory for temporary workspace state")
    a = p.parse_args()

    root = _make_scratch(a.scratch_dir, "wsmcp-native-")
    google = None
    controller = None
    crash_clients = {}
    accounts = root / "accounts"
    config = root / "workspaces.toml"

    def _on_signal(signum, _frame):
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    names = [f"account-{n + 1}" for n in range(a.accounts)]
    first, second = names[:2]
    instance = a.instance or f"native-{os.getpid()}"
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
        _scratch_write_text(root, "workspaces.toml", text, mode=0o600)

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
        before = _scratch_read_text(root, "log").count("workspaces-mcp: ready") if _scratch_exists(root, "log") else 0
        with _scratch_open_write(root, "log", append=True, mode=0o600) as sink:
            process = subprocess.Popen([a.binary, "serve", "--config", str(config)], stderr=sink)
        if not wait_for(lambda: _scratch_read_text(root, "log").count("workspaces-mcp: ready") > before, 60):
            _kill_and_reap(process)
            sys.exit("controller did not start:\n" + _scratch_read_text(root, "log"))
        return process

    def call_detailed(ws, name, timeout=60, **arguments):
        """Perform one tool call and return a distinct CallOutcome."""
        client = None
        try:
            client = Client(root / "run", ws, timeout=timeout, raise_on_error=True)
            message = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
            client.socket.sendall((json.dumps(message) + "\n").encode())
            line = client.reader.readline()
            return classify_line(line, expected_id=2)
        except Exception as exc:
            return classify_socket_exception(exc)
        finally:
            if client is not None:
                client.close()

    def send_crash_call(client):
        try:
            message = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "calendar_list", "arguments": {}}}
            client.socket.sendall((json.dumps(message) + "\n").encode())
            line = client.reader.readline()
            return classify_line(line, expected_id=2)
        except Exception as exc:
            return classify_socket_exception(exc)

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
        matched, leaked = matches_positive_identity(ws, services, f"{ws}@example.test", outcome, tool_name="calendar_list")
        if matched:
            return True
        failures.append({
            "ws": ws,
            "tool": "calendar_list",
            "kind": outcome.kind,
            "error_code": outcome.error_code,
            "response": sanitize(outcome.text),
            "leaked": leaked,
        })
        return False

    def everything(ws):
        """Overlapping calls, which must all see this account and no other."""
        own, event = f"{ws}@example.test", f"{ws}-event-1"
        cases = [
            ("calendar_list", {}, own, True, None),
            ("calendar_listEvents", {"calendarId": own, **DAY}, event, True, None),
            ("calendar_getEvent", {"eventId": event}, event, True, None),
            ("calendar_findFreeTime", {"attendees": ["me"], "duration": 30, **DAY}, "2030-01-01T10:00:00.000Z", True, None),
        ]
        if len(scopes[ws]) > 1:
            cases.append(("gmail_search", {"query": "is:unread"}, f"{ws}-message-1", True, None))
            cases.append(("gmail_listLabels", {}, f"{ws}-label-1", True, None))
        else:
            cases.append(("gmail_search", {"query": "is:unread"}, "unknown or unauthorized tool", False, -32602))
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
            tool_name, _, expected, expect_ok, expect_code = c
            if expect_ok:
                matched, leaked = matches_positive_identity(ws, services, expected, outcome, tool_name=tool_name)
                if not matched:
                    ok = False
                    failures.append({
                        "ws": ws,
                        "tool": tool_name,
                        "kind": outcome.kind,
                        "error_code": outcome.error_code,
                        "response": sanitize(outcome.text),
                        "leaked": leaked,
                    })
            else:
                leaked = foreign_leaks(ws, services, outcome.text)
                if outcome.kind != "protocol_error" or outcome.error_code != expect_code or expected not in outcome.text or leaked:
                    ok = False
                    failures.append({
                        "ws": ws,
                        "tool": tool_name,
                        "kind": outcome.kind,
                        "error_code": outcome.error_code,
                        "response": sanitize(outcome.text),
                        "leaked": leaked,
                    })
        return ok

    def renewals(ws):
        if not _scratch_exists(root, "google/requests"):
            return 0
        return _scratch_read_text(root, "google/requests").splitlines().count(f"renew native-{ws}")

    def token(ws):
        return json.loads(_scratch_read_text(root, f"accounts/{ws}.json"))["files"]["token"]

    def peak_memory(name):
        pid = output_or("", a.podman, "inspect", "--format={{.State.Pid}}", name)
        try:
            status = pathlib.Path(f"/proc/{int(pid)}/status").read_text()
        except (OSError, ValueError):
            return None
        return next(int(s.split()[1]) * 1024 for s in status.splitlines() if s.startswith("VmHWM"))

    checks = {}
    report = {
        "accounts": a.accounts,
        "checks": checks,
        "worker_memory_limit_mib": a.memory,
        "peak_worker_memory_scope": "podman_state_pid_vmhwm_not_complete_microvm_cgroup_rss",
    }
    log_text = ""
    try:
        google = FakeGoogle(a.fake_google, root, ())
        for ws in services:
            _scratch_write_text(root, f"google/scope-{ws}", " ".join(scopes[ws]), mode=0o600)
        configure()
        for ws in names:
            command("add", ws, "--services", ",".join(services[ws]))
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
            _scratch_touch(root, "google/short", mode=0o600)
            signed = list(pool.map(lambda ws: sign_in(a.binary, config, ws, scopes[ws]), names))
            checks["one_command_signs_in"] = all(s[0] for s in signed) and workers() == []
            if not checks["one_command_signs_in"]:
                sys.exit(f"sign-in failed: {signed}")
            report["sign_in_address_ms"] = [s[2] for s in signed]
            modes = {(accounts / f"{ws}.json").stat().st_mode & 0o777 for ws in names}
            stored = {ws: _scratch_read_text(root, f"accounts/{ws}.json") for ws in names}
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
                refresh_attempt.kind == "protocol_error"
                and refresh_attempt.error_code == -32602
                and "unknown or unauthorized tool" in refresh_attempt.text
            )
            command("set", second, "--enabled", "no")
            second_stopped = wait_for(lambda: len(workers()) == a.accounts - 1)
            disabled_reply = call_detailed(second, "calendar_list")
            disabled_ok = (
                second_stopped
                and disabled_reply.kind == "protocol_error"
                and disabled_reply.error_code == -32001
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
                and extra_refusal.error_code == -32001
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
            _scratch_touch(root, "google/down", mode=0o600)
            time.sleep(DUE)
            outage = call_detailed(first, "calendar_list")
            _scratch_unlink(root, "google/down")
            checks["an_outage_keeps_the_login"] = (
                outage.kind == "protocol_error"
                and outage.error_code == -32001
                and "could not be renewed right now" in outage.text
                and works(first)
            )

            # A crash, with calls in progress. Initialize both clients before
            # holding requests, assert controller died by SIGKILL, and require
            # strictly permitted disconnect outcomes with bounded thread cleanup.
            arrived_rels = [f"google/arrived-{ws}" for ws in names[:2]]
            for rel in arrived_rels:
                _scratch_unlink(root, rel, missing_ok=True)
            for ws in names[:2]:
                crash_clients[ws] = Client(root / "run", ws, timeout=12, raise_on_error=True)
            _scratch_touch(root, "google/hold", mode=0o600)
            busy = [(ws, pool.submit(send_crash_call, crash_clients[ws])) for ws in names[:2]]
            in_flight = wait_for(lambda: all(_scratch_exists(root, rel) for rel in arrived_rels), 15)
            still_outstanding = in_flight and all(not fut.done() for _, fut in busy)
            controller.kill()
            kill_exit = controller.wait(30)
            _scratch_unlink(root, "google/hold", missing_ok=True)
            sigkill_ok = kill_exit == -signal.SIGKILL
            crash_outcomes_ok = still_outstanding and sigkill_ok
            if not crash_outcomes_ok:
                failures.append({
                    "ws": ",".join(names[:2]),
                    "tool": "crash_in_flight",
                    "kind": "sync_failure",
                    "response": f"in_flight={in_flight} still_outstanding={still_outstanding} kill_exit={kill_exit}",
                })
            for ws, fut in busy:
                try:
                    outcome = fut.result(timeout=15)
                except FuturesTimeoutError as exc:
                    crash_clients[ws].shutdown_socket()
                    outcome = classify_socket_exception(exc)
                except Exception as exc:
                    outcome = classify_socket_exception(exc)
                if not is_permitted_crash_outcome(outcome):
                    crash_outcomes_ok = False
                    failures.append({
                        "ws": ws,
                        "tool": "crash_in_flight",
                        "kind": outcome.kind,
                        "error_code": outcome.error_code,
                        "response": sanitize(outcome.text),
                    })
            for ws, cli in list(crash_clients.items()):
                cli.close()
            crash_clients.clear()
            for rel in arrived_rels:
                _scratch_unlink(root, rel, missing_ok=True)
            controller = serve()
            checks["a_crash_leaves_no_workers"] = crash_outcomes_ok and workers() == []
            checks["logins_survive_a_crash"] = each(works)

            # Google refuses one account from now on.
            _scratch_touch(root, f"google/revoked-{first}", mode=0o600)
            time.sleep(DUE)
            refused, later = call_detailed(first, "calendar_list"), call_detailed(first, "calendar_list")
            report["revoked_texts"] = [refused.text, later.text]
            others = names[1:]
            checks["a_revoked_account_stops_alone"] = (
                all(o.kind == "protocol_error" and o.error_code == -32001 and "run the login command" in o.text for o in (refused, later))
                and each(works, others)
                and wait_for(lambda: len(workers()) == a.accounts - 1)
            )
            _scratch_unlink(root, f"google/revoked-{first}")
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

            starts = _scratch_read_text(root, "log").count(" started (")
            began = wait_for(lambda: _scratch_read_text(root, "log").count(" started (") > starts, 60)
            kept = workers()
            checks["an_always_on_worker_starts_by_itself"] = began and only_first()
            checks["only_the_others_retire"] = each(works) and wait_for(only_first) and workers() == kept
            if len(kept) == 1:
                rm_ok, rm_detail = remove_verified_worker_by_id(a.podman, instance, first, kept[0])
            else:
                rm_ok, rm_detail = False, f"expected 1 always-on worker before recovery removal, found {len(kept)}"
            if not rm_ok:
                failures.append({
                    "ws": first,
                    "tool": "always_on_recovery_rm",
                    "kind": "cleanup_error",
                    "response": sanitize(rm_detail),
                })
            checks["an_always_on_worker_comes_back"] = (
                rm_ok and wait_for(lambda: only_first() and workers() != kept, 60) and works(first)
            )

            controller.send_signal(signal.SIGTERM)
            controller.wait(90)
            checks["nothing_is_left_running"] = workers() == []
        log_text = _scratch_read_text(root, "log")
        kept = [json.loads(_scratch_read_text(root, f"accounts/{ws}.json"))["files"] for ws in names]
        checks["logs_have_no_account_data"] = not re.search("access-|native-account|example.test", log_text) and not any(
            value in log_text for files in kept for value in files.values()
        )
        asked = _scratch_read_text(root, "google/requests").splitlines()
        hosts = {line.split()[1].split("/")[0] for line in asked if line.startswith(("GET ", "POST "))}
        checks["only_expected_hosts"] = hosts == {"www.googleapis.com", "gmail.googleapis.com"}
        checks["no_anonymous_requests"] = not any(line.endswith(" nobody") for line in asked)
        google.stop()
        google = None
        checks["scratch_cleaned"] = _remove_scratch(root)
    finally:
        for cli in list(crash_clients.values()):
            cli.close()
        crash_clients.clear()
        if controller and controller.poll() is None:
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
    if failures:
        report["failures"] = failures
    print(json.dumps(report, indent=2))
    sys.exit(0 if all(checks.values()) and not failures else "some checks failed:\n" + log_text)


if __name__ == "__main__":
    main()
