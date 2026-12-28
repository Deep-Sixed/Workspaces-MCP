#!/usr/bin/env python3
"""Strict qualification tracer, cleanup, report, worker, and manifest validator for P70.

Exit codes:
  0 -> PASS
  1 -> FAIL
  2 -> PARTIAL (missing mandatory measurement, schema field, or evidence)

Never uses Python `assert` statements for qualification decisions (P2-05).
"""

import datetime
import fcntl
import hashlib
import json
import math
import os
import pathlib
import shlex
import shutil
import signal
import subprocess
import sys
import time

PODMAN_VALUE_FLAGS = {
    "--runtime",
    "--root",
    "--runroot",
    "--tmpdir",
    "--storage-driver",
    "--storage-opt",
    "--log-level",
    "--events-backend",
    "--conmon",
    "--hooks-dir",
    "--runtime-flag",
    "--module",
    "--connection",
    "--url",
    "--identity",
    "--imagestore",
    "--network-cmd-path",
    "--network-config-dir",
    "--cni-config-dir",
    "--cgroup-manager",
    "--default-mounts-file",
    "--ssh",
    "-c",
    "-r",
}

EXPECTED_CMD_GATES = [
    "g1-fmt",
    "g1-clippy",
    "g1-test",
    "g1-script-tests",
    "g1-build",
    "g2-build-mock-worker",
    "g2-build-mock-image",
    "g4-build-google-image",
]

EXPECTED_EXECUTION_ORDER = [
    "g0-kvm",
    "g1-fmt",
    "g1-clippy",
    "g1-test",
    "g1-script-tests",
    "g1-build",
    "g1-binary-size",
    "g2-build-mock-worker",
    "g2-build-mock-image",
    "g0-probe",
    "g2-microvm",
    "g3-idle-synthetic",
    "g4-build-google-image",
    "g4-google-worker",
    *[f"g5-native-2-run{i}" for i in range(1, 11)],
    *[f"g6-native-6-run{i}" for i in range(1, 11)],
    "g7-idle-native-mock",
]

EXPECTED_MANIFEST_GATES = [*EXPECTED_EXECUTION_ORDER, "worker-runtime-reconciliation"]

EXPECTED_JSON_GATES = [
    ("g2-microvm", "microvm", None),
    ("g3-idle-synthetic", "resource", "synthetic-mock"),
    ("g4-google-worker", "google-worker", None),
    *[(f"g5-native-2-run{i}", "native", 2) for i in range(1, 11)],
    *[(f"g6-native-6-run{i}", "native", 6) for i in range(1, 11)],
    ("g7-idle-native-mock", "resource", "native-mock-relay"),
]

REQUIRED_PROVENANCE_KEYS = [
    "run_id",
    "commit",
    "script_path",
    "script_sha256",
    "validator_path",
    "validator_sha256",
    "rustc_verbose",
    "cargo",
    "podman",
    "uname",
    "kernel",
    "machine",
    "cargo_target_dir",
    "cargo_lock_sha256",
    "examples_containerfile_sha256",
    "google_containerfile_sha256",
    "readelf",
    "strip",
    "git",
    "python3",
    "env_controls",
]

MAX_BINARY_BYTES = 10 * 1024 * 1024
MAX_IDLE_RSS_BYTES = 20 * 1024 * 1024
MAX_IDLE_CPU_PERCENT = 0.5


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def is_valid_int(value, minimum=0):
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def is_valid_number(value, minimum=0.0):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and value >= minimum


def is_hex(value, length):
    if not isinstance(value, str) or len(value) != length:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def is_nonempty_str(value):
    return isinstance(value, str) and value.strip() != ""


def normalize_image_id(value):
    if not isinstance(value, str):
        return None
    raw = value.strip().lower()
    if raw.startswith("sha256:"):
        digest = raw[7:]
    else:
        digest = raw
    if not is_hex(digest, 64):
        return None
    return f"sha256:{digest}"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_json_result(path):
    try:
        data = json.loads(pathlib.Path(path).read_text())
    except Exception as exc:
        return None, (1, f"FAIL: invalid or unreadable JSON in {path}: {exc}")
    if not isinstance(data, dict):
        return None, (1, f"FAIL: expected JSON object in {path}, got {type(data).__name__}")
    return data, None


def load_jsonl_strict(path):
    p = pathlib.Path(path)
    if not p.exists():
        return None, (2, f"PARTIAL: missing JSONL file {path}")
    records = []
    try:
        lines = p.read_text().splitlines()
    except Exception as exc:
        return None, (1, f"FAIL: unreadable JSONL file {path}: {exc}")
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception as exc:
            return None, (1, f"FAIL: malformed JSON at {path}:{lineno}: {exc}")
        if not isinstance(obj, dict):
            return None, (1, f"FAIL: non-object JSON at {path}:{lineno}: {type(obj).__name__}")
        records.append(obj)
    return records, None


def flock_append_line(path, line):
    with open(path, "a", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def run_bounded(cmd, timeout=30):
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout, res.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else ((exc.stdout or b"").decode("utf-8", "replace"))
        err = exc.stderr if isinstance(exc.stderr, str) else ((exc.stderr or b"").decode("utf-8", "replace"))
        return 124, out, err, True
    except OSError as exc:
        return 127, "", str(exc), False


def parse_podman_global_and_subcmd(args):
    """Split Podman global options (e.g. --runtime=krun) from subcommand and subcommand args."""
    global_args = []
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            i += 1
            break
        if tok.startswith("-"):
            global_args.append(tok)
            if "=" not in tok and tok in PODMAN_VALUE_FLAGS and i + 1 < n:
                i += 1
                global_args.append(args[i])
            i += 1
            continue
        break
    if i >= n:
        return global_args, "", []
    subcmd = args[i]
    rest = list(args[i + 1:])
    if subcmd == "container" and rest and rest[0] == "run":
        return global_args, "run", rest[1:]
    return global_args, subcmd, rest


def extract_requested_name(sub_args):
    for i, tok in enumerate(sub_args):
        if tok.startswith("--name="):
            return tok.split("=", 1)[1]
        if tok == "--name" and i + 1 < len(sub_args):
            return sub_args[i + 1]
    return ""


def read_lines_set(path):
    p = pathlib.Path(path)
    if not p.exists():
        return set()
    return {line.strip() for line in p.read_text().splitlines() if line.strip()}


def parse_owned_containers(path, all_owned_instances):
    """Parse '<64-hex-cid> <instance>' entries; flag invalid/unowned entries."""
    p = pathlib.Path(path)
    valid = []
    invalid_count = 0
    if not p.exists():
        return valid, invalid_count
    for line in p.read_text().splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) != 2 or not is_hex(parts[0], 64) or parts[1] not in all_owned_instances:
            invalid_count += 1
            continue
        valid.append((parts[0], parts[1]))
    return valid, invalid_count


def parse_inspect_object(stdout_text):
    try:
        data = json.loads(stdout_text)
    except Exception:
        return None
    if isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict):
        return data[0]
    if isinstance(data, dict):
        return data
    return None


def cmd_trace_podman(args):
    real_podman = os.environ.get("WSMCP_REAL_PODMAN", "")
    registry = os.environ.get("WSMCP_WORKER_REGISTRY", "")
    owned_containers = os.environ.get("WSMCP_OWNED_CONTAINERS", "")
    allowed_file = os.environ.get("WSMCP_ALLOWED_INSTANCES", "")
    gate = os.environ.get("WSMCP_CURRENT_GATE", "unknown")
    rep = os.environ.get("WSMCP_CURRENT_REP", "1")
    if not (real_podman and registry and owned_containers and allowed_file):
        sys.stderr.write("FAIL: missing WSMCP_* tracing environment variables\n")
        return 125

    global_args, subcmd, sub_args = parse_podman_global_and_subcmd(args)
    if subcmd != "run":
        try:
            os.execvp(real_podman, [real_podman, *args])
        except OSError as exc:
            sys.stderr.write(f"FAIL: exec {real_podman} failed: {exc}\n")
            return 127

    allowed_instances = read_lines_set(allowed_file)
    req_name = extract_requested_name(sub_args)
    create_cmd = [real_podman, *global_args, "create", *sub_args]
    c_rc, c_out, c_err, c_to = run_bounded(create_cmd, timeout=30)
    cid = c_out.strip()
    if c_to or c_rc != 0 or not is_hex(cid, 64):
        flock_append_line(
            registry,
            json.dumps({
                "action": "create_failed",
                "ts_utc": utc_now(),
                "ts_ns": time.time_ns(),
                "exit_code": c_rc,
                "timed_out": c_to,
                "requested_name": req_name,
                "stderr": (c_err or c_out)[:500],
                "gate": gate,
                "repetition": str(rep),
            }) + "\n",
        )
        if c_to:
            sys.stderr.write("podman create timed out\n")
            return 124
        if c_err:
            sys.stderr.write(c_err)
        elif c_rc == 0:
            sys.stderr.write(f"podman create returned invalid container ID: {cid!r}\n")
        return c_rc if c_rc != 0 else 125

    inspect_cmd = [real_podman, *global_args, "inspect", "--type", "container", "--format", "json", cid]
    i_rc, i_out, i_err, i_to = run_bounded(inspect_cmd, timeout=15)
    obj = parse_inspect_object(i_out) if (not i_to and i_rc == 0) else None

    inspected_id = obj.get("Id") if obj else None
    raw_img = obj.get("Image") if obj else None
    norm_img = normalize_image_id(raw_img)
    oci_runtime = obj.get("OCIRuntime") if obj else None
    labels = ((obj.get("Config") or {}).get("Labels")) if (obj and isinstance(obj.get("Config"), dict)) else None
    if not isinstance(labels, dict):
        labels = {}
    instance = labels.get("io.workspaces-mcp.instance")
    workspace = labels.get("io.workspaces-mcp.workspace")
    cname = (obj.get("Name") or "").lstrip("/") if obj and isinstance(obj.get("Name"), str) else ""

    reason = None
    if i_to:
        reason = "inspect_timeout"
    elif i_rc != 0:
        reason = f"inspect_exit_{i_rc}"
    elif obj is None:
        reason = "inspect_invalid_json"
    elif inspected_id != cid:
        reason = f"id_mismatch:{inspected_id!r}"
    elif norm_img is None:
        reason = f"invalid_image_id:{raw_img!r}"
    elif not is_nonempty_str(oci_runtime):
        reason = "missing_oci_runtime"
    elif not isinstance(instance, str) or instance not in allowed_instances:
        reason = f"unowned_instance:{instance!r}"
    elif not is_nonempty_str(workspace):
        reason = "missing_workspace"

    if reason is not None:
        flock_append_line(
            registry,
            json.dumps({
                "action": "inspect_failed",
                "ts_utc": utc_now(),
                "ts_ns": time.time_ns(),
                "container_id": cid,
                "exit_code": i_rc,
                "timed_out": i_to,
                "reason": reason,
                "stderr": i_err[:500],
                "gate": gate,
                "repetition": str(rep),
            }) + "\n",
        )
        # Only remove if ownership was positively verified by inspect.
        if obj is not None and inspected_id == cid and isinstance(instance, str) and instance in allowed_instances:
            run_bounded([real_podman, *global_args, "rm", "-f", "--time=0", cid], timeout=15)
        sys.stderr.write(f"FAIL: trace-podman inspect rejected {cid}: {reason}\n")
        return 124 if i_to else 125

    flock_append_line(owned_containers, f"{cid} {instance}\n")
    flock_append_line(
        registry,
        json.dumps({
            "action": "created",
            "ts_utc": utc_now(),
            "ts_ns": time.time_ns(),
            "container_id": cid,
            "container_name": cname,
            "image_id": norm_img,
            "oci_runtime": oci_runtime,
            "instance": instance,
            "workspace": workspace,
            "gate": gate,
            "repetition": str(rep),
        }) + "\n",
    )

    try:
        os.execvp(real_podman, [real_podman, *global_args, "start", "--attach", "--interactive", cid])
    except OSError as exc:
        sys.stderr.write(f"FAIL: exec podman start failed for {cid}: {exc}\n")
        return 127


def read_proc_stat(pid):
    try:
        text = pathlib.Path(f"/proc/{pid}/stat").read_text()
        after = text.rsplit(") ", 1)[1].split()
        state = after[0]
        ppid = int(after[1])
        starttime = after[19]
        return ppid, starttime, state
    except Exception:
        return None, None, None


def read_proc_uid(pid):
    try:
        return os.stat(f"/proc/{pid}").st_uid
    except Exception:
        return None


def read_proc_environ_has_token(pid, token_bytes):
    try:
        raw = pathlib.Path(f"/proc/{pid}/environ").read_bytes()
    except Exception:
        return False
    target = b"WSMCP_QUAL_RUN_TOKEN=" + token_bytes
    return target in raw.split(b"\0")


def read_proc_cmdline(pid):
    try:
        return pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    except Exception:
        return b""


def ancestor_pids(seed_pids):
    skip = set()
    for seed in seed_pids:
        cur = seed
        while cur > 1 and cur not in skip:
            skip.add(cur)
            ppid, _, _ = read_proc_stat(cur)
            if ppid is None:
                break
            cur = ppid
    skip.add(0)
    skip.add(1)
    return skip


def _rewrite_active_procs(path, transform):
    lock_path = f"{path}.lock"
    tmp_path = f"{path}.tmp.{os.getpid()}"
    with open(lock_path, "a", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            items = []
            p = pathlib.Path(path)
            if p.exists():
                for line in p.read_text().splitlines():
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            items.append(obj)
                    except Exception:
                        continue
            updated = transform(items)
            with open(tmp_path, "w", encoding="utf-8") as out_fh:
                for item in updated:
                    out_fh.write(json.dumps(item) + "\n")
                out_fh.flush()
                os.fsync(out_fh.fileno())
            os.replace(tmp_path, path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def cmd_active_proc_add(path, pid_str, role):
    pid = int(pid_str)
    _, starttime, _ = read_proc_stat(pid)
    entry = {"pid": pid, "starttime": starttime or "", "role": role}
    _rewrite_active_procs(path, lambda items: [*items, entry])
    return 0


def cmd_active_proc_remove(path, pid_str):
    pid = int(pid_str)
    _rewrite_active_procs(path, lambda items: [it for it in items if it.get("pid") != pid])
    return 0


def cmd_proc_starttime(pid_str):
    _, starttime, _ = read_proc_stat(int(pid_str))
    if not starttime:
        return 1
    print(starttime)
    return 0


def cmd_cleanup(evidence_dir, real_podman, repo_root, worktree, run_id, run_token, runner_pid_str, events_pid_file):
    cleanup_began = time.monotonic()
    ev = pathlib.Path(evidence_dir)
    cleanup_json = ev / "cleanup-status.json"
    my_uid = os.getuid()
    token_bytes = run_token.encode("utf-8")
    runner_pid = int(runner_pid_str) if runner_pid_str.isdigit() else 0
    skip_pids = ancestor_pids([os.getpid(), runner_pid])

    cleanup_rc = 0
    inventory_status = "OK"
    removed_containers = 0
    failed_removals = 0
    ownership_mismatches = 0
    late_containers_detected = 0
    stale_or_recycled_pids = 0
    terminated_pids = 0
    remaining_pids = 0
    remaining_containers = 0
    worktree_removed = True

    # 1. Identify and stop positively verified run-owned processes (including process_group(0) descendants).
    verified_targets = {}  # pid -> expected_starttime

    def verify_registered_pid(pid, expected_start, role):
        nonlocal stale_or_recycled_pids
        if not is_valid_int(pid, 2) or pid in skip_pids:
            return
        uid = read_proc_uid(pid)
        _, cur_start, cur_state = read_proc_stat(pid)
        if cur_start is None or cur_state == "Z":
            return
        if uid != my_uid or not expected_start or cur_start != expected_start:
            stale_or_recycled_pids += 1
            return
        has_tok = read_proc_environ_has_token(pid, token_bytes)
        if has_tok or (role == "events" and b"podman" in read_proc_cmdline(pid)):
            verified_targets[pid] = cur_start
        else:
            stale_or_recycled_pids += 1

    active_file = ev / "active-procs.jsonl"
    if active_file.exists():
        for line in active_file.read_text().splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except Exception:
                stale_or_recycled_pids += 1
                continue
            if not isinstance(rec, dict):
                stale_or_recycled_pids += 1
                continue
            verify_registered_pid(rec.get("pid"), str(rec.get("starttime") or ""), str(rec.get("role") or ""))

    ev_pid_path = pathlib.Path(events_pid_file)
    if ev_pid_path.exists():
        content = ev_pid_path.read_text().strip()
        if content:
            parts = content.split()
            if len(parts) == 2 and parts[0].isdigit():
                verify_registered_pid(int(parts[0]), parts[1], "events")
            else:
                stale_or_recycled_pids += 1

    proc_root = pathlib.Path("/proc")

    def scan_token_targets():
        found = {}
        if proc_root.exists():
            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                if pid in skip_pids or pid <= 1:
                    continue
                if read_proc_uid(pid) != my_uid:
                    continue
                _, cur_start, cur_state = read_proc_stat(pid)
                if not cur_start or cur_state == "Z":
                    continue
                if read_proc_environ_has_token(pid, token_bytes):
                    found[pid] = cur_start
        return found

    # Scan /proc for any non-zombie descendant carrying our exact WSMCP_QUAL_RUN_TOKEN.
    verified_targets.update(scan_token_targets())

    def alive_with_starttime(pid, expected_start):
        uid = read_proc_uid(pid)
        _, cur_start, cur_state = read_proc_stat(pid)
        return cur_start is not None and cur_state != "Z" and uid == my_uid and cur_start == expected_start

    for pid, expected_start in list(verified_targets.items()):
        if alive_with_starttime(pid, expected_start):
            try:
                os.kill(pid, signal.SIGTERM)
                terminated_pids += 1
            except ProcessLookupError:
                pass
            except PermissionError:
                stale_or_recycled_pids += 1

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not any(alive_with_starttime(p, s) for p, s in verified_targets.items()):
            break
        time.sleep(0.05)

    # Re-scan before SIGKILL to catch children spawned during SIGTERM teardown.
    verified_targets.update(scan_token_targets())

    for pid, expected_start in list(verified_targets.items()):
        if alive_with_starttime(pid, expected_start):
            if read_proc_environ_has_token(pid, token_bytes) or b"podman" in read_proc_cmdline(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    pass

    kill_deadline = time.monotonic() + 2.0
    while time.monotonic() < kill_deadline:
        if not any(alive_with_starttime(p, s) for p, s in verified_targets.items()):
            break
        time.sleep(0.05)

    # Verify zero non-zombie processes carrying this run token remain.
    remaining_pids = len(scan_token_targets())
    if remaining_pids > 0:
        cleanup_rc = 1

    # 2. Collect strictly verified container ID candidates.
    owned_instances = read_lines_set(ev / "owned-instances.txt")
    aux_instances = read_lines_set(ev / "auxiliary-instances.txt")
    all_owned_instances = owned_instances | aux_instances

    registered_pairs, invalid_entries = parse_owned_containers(ev / "owned-containers.txt", all_owned_instances)
    if invalid_entries > 0:
        ownership_mismatches += invalid_entries
        cleanup_rc = 1

    registered_cids = {cid for cid, _ in registered_pairs}
    candidates = set(registered_cids)

    def list_instance_cids(inst):
        nonlocal inventory_status, cleanup_rc
        rc, out, _, timed_out = run_bounded(
            [real_podman, "ps", "--all", "--quiet", "--no-trunc", "--filter", f"label=io.workspaces-mcp.instance={inst}"],
            timeout=30,
        )
        if timed_out or rc != 0:
            inventory_status = "UNAVAILABLE"
            cleanup_rc = 1
            return None
        found = set()
        for line in out.splitlines():
            val = line.strip()
            if not val:
                continue
            if not is_hex(val, 64):
                inventory_status = "UNAVAILABLE"
                cleanup_rc = 1
                continue
            found.add(val)
        return found

    def remove_if_owned(cid):
        nonlocal inventory_status, cleanup_rc, ownership_mismatches, failed_removals, removed_containers
        e_rc, _, _, e_to = run_bounded([real_podman, "container", "exists", cid], timeout=15)
        if e_to or e_rc not in (0, 1):
            inventory_status = "UNAVAILABLE"
            cleanup_rc = 1
            return "error"
        if e_rc == 1:
            return "absent"
        i_rc, i_out, _, i_to = run_bounded(
            [real_podman, "inspect", "--type", "container", "--format", "json", cid],
            timeout=15,
        )
        if i_to or i_rc != 0:
            inventory_status = "UNAVAILABLE"
            cleanup_rc = 1
            return "error"
        obj = parse_inspect_object(i_out)
        if obj is None:
            inventory_status = "UNAVAILABLE"
            cleanup_rc = 1
            return "error"
        labels = ((obj.get("Config") or {}).get("Labels")) if isinstance(obj.get("Config"), dict) else None
        inst = labels.get("io.workspaces-mcp.instance") if isinstance(labels, dict) else None
        if obj.get("Id") != cid or not isinstance(inst, str) or inst not in all_owned_instances:
            ownership_mismatches += 1
            cleanup_rc = 1
            return "mismatch"
        r_rc, _, _, r_to = run_bounded([real_podman, "rm", "-f", "--time=0", cid], timeout=30)
        if r_to or r_rc != 0:
            failed_removals += 1
            cleanup_rc = 1
            return "failed"
        removed_containers += 1
        return "removed"

    for inst in sorted(all_owned_instances):
        found = list_instance_cids(inst)
        if found:
            candidates.update(found)

    for cid in sorted(candidates):
        remove_if_owned(cid)

    # 3. Two consecutive stability sweeps to catch late container creation.
    try:
        stability_sec = float(os.environ.get("WSMCP_CLEANUP_STABILITY_SEC", "1.0"))
        if not math.isfinite(stability_sec) or stability_sec < 0.0:
            stability_sec = 1.0
    except ValueError:
        stability_sec = 1.0

    def sweep_owned():
        nonlocal inventory_status, cleanup_rc
        present = set()
        for inst in sorted(all_owned_instances):
            found = list_instance_cids(inst)
            if found:
                present.update(found)
        for cid in sorted(registered_cids):
            e_rc, _, _, e_to = run_bounded([real_podman, "container", "exists", cid], timeout=15)
            if e_to or e_rc not in (0, 1):
                inventory_status = "UNAVAILABLE"
                cleanup_rc = 1
            elif e_rc == 0:
                present.add(cid)
        return present

    sweep1 = sweep_owned()
    if sweep1:
        for cid in sorted(sweep1):
            remove_if_owned(cid)
    time.sleep(stability_sec)
    sweep2 = sweep_owned()
    if sweep2:
        late_containers_detected += len(sweep2)
        cleanup_rc = 1
        for cid in sorted(sweep2):
            res = remove_if_owned(cid)
            if res != "removed" and res != "absent":
                remaining_containers += 1
        sweep3 = sweep_owned()
        remaining_containers = max(remaining_containers, len(sweep3))
    else:
        remaining_containers = 0

    if remaining_containers > 0:
        cleanup_rc = 1

    # 4. Bounded detached worktree removal.
    if worktree and os.path.isdir(worktree):
        wt_rc, _, _, wt_to = run_bounded(
            ["git", "-C", repo_root, "worktree", "remove", "--force", worktree],
            timeout=30,
        )
        if wt_to or wt_rc != 0:
            worktree_removed = False
            cleanup_rc = 1

    status = (
        "PASS"
        if (
            cleanup_rc == 0
            and inventory_status == "OK"
            and remaining_pids == 0
            and remaining_containers == 0
            and late_containers_detected == 0
            and ownership_mismatches == 0
            and failed_removals == 0
            and worktree_removed is True
        )
        else "FAIL"
    )
    doc = {
        "run_id": run_id,
        "cleanup_exit_code": cleanup_rc,
        "inventory_status": inventory_status,
        "removed_owned_containers_count": removed_containers,
        "failed_removals_count": failed_removals,
        "remaining_owned_containers_count": remaining_containers,
        "late_containers_detected_count": late_containers_detected,
        "ownership_mismatches_count": ownership_mismatches,
        "stale_or_recycled_pids_skipped": stale_or_recycled_pids,
        "terminated_owned_pids_count": terminated_pids,
        "remaining_owned_pids_count": remaining_pids,
        "worktree_removed": worktree_removed,
        "stability_seconds": stability_sec,
        "cleanup_duration_ms": round((time.monotonic() - cleanup_began) * 1000, 1),
        "status": status,
        "finished_utc": utc_now(),
    }
    cleanup_json.write_text(json.dumps(doc, indent=2) + "\n")
    return 0 if status == "PASS" else 1


def cmd_verify_elf(binary_path, out_d_path, out_l_path, out_json_path):
    """Mandatory ELF static-linking verification (residual P1-07 hardening)."""
    readelf = shutil.which("readelf")
    result = {
        "binary_path": str(binary_path),
        "binary_target": "x86_64-unknown-linux-musl",
        "binary_sha256": None,
        "readelf_path": readelf,
        "readelf_d_exit_code": None,
        "readelf_l_exit_code": None,
        "needed_count": None,
        "interp_present": None,
        "status": "FAIL",
        "error": None,
    }
    if not readelf:
        result["error"] = "readelf executable not found"
        pathlib.Path(out_json_path).write_text(json.dumps(result, indent=2) + "\n")
        print(f"FAIL: {result['error']}")
        return 1
    if not pathlib.Path(binary_path).is_file():
        result["error"] = f"binary not found: {binary_path}"
        pathlib.Path(out_json_path).write_text(json.dumps(result, indent=2) + "\n")
        print(f"FAIL: {result['error']}")
        return 1

    result["binary_sha256"] = sha256_file(binary_path)
    d_rc, d_out, d_err, d_to = run_bounded([readelf, "-d", binary_path], timeout=30)
    pathlib.Path(out_d_path).write_text(d_out + (f"\n[stderr]\n{d_err}" if d_err else ""))
    result["readelf_d_exit_code"] = d_rc
    if d_to or d_rc != 0:
        result["error"] = f"readelf -d failed (exit={d_rc}, timed_out={d_to})"
        pathlib.Path(out_json_path).write_text(json.dumps(result, indent=2) + "\n")
        print(f"FAIL: {result['error']}")
        return 1

    l_rc, l_out, l_err, l_to = run_bounded([readelf, "-l", binary_path], timeout=30)
    pathlib.Path(out_l_path).write_text(l_out + (f"\n[stderr]\n{l_err}" if l_err else ""))
    result["readelf_l_exit_code"] = l_rc
    if l_to or l_rc != 0:
        result["error"] = f"readelf -l failed (exit={l_rc}, timed_out={l_to})"
        pathlib.Path(out_json_path).write_text(json.dumps(result, indent=2) + "\n")
        print(f"FAIL: {result['error']}")
        return 1

    needed_count = sum(1 for line in d_out.splitlines() if "(NEEDED)" in line)
    interp_present = any(
        line.strip().startswith("INTERP ") or "Requesting program interpreter" in line
        for line in l_out.splitlines()
    )
    result["needed_count"] = needed_count
    result["interp_present"] = interp_present
    if needed_count != 0:
        result["error"] = f"binary has {needed_count} dynamic NEEDED entries"
    elif interp_present:
        result["error"] = "binary has a dynamic ELF INTERP program header"
    else:
        result["status"] = "PASS"
    pathlib.Path(out_json_path).write_text(json.dumps(result, indent=2) + "\n")
    if result["status"] != "PASS":
        print(f"FAIL: {result['error']}")
        return 1
    print(f"PASS: static musl ELF verified (needed_count=0, interp_present=False, sha256={result['binary_sha256']})")
    return 0


def parse_event_cid_and_attrs(ev):
    cid = ev.get("ID") or ev.get("id")
    actor = ev.get("Actor") if isinstance(ev.get("Actor"), dict) else {}
    if not cid and actor:
        cid = actor.get("ID")
    attrs = ev.get("Attributes")
    if not isinstance(attrs, dict):
        attrs = actor.get("Attributes") if isinstance(actor.get("Attributes"), dict) else {}
    return cid, attrs


def parse_event_status(ev):
    status = ev.get("Status") or ev.get("Action") or ""
    return status if isinstance(status, str) else ""


def parse_event_ts_ns(ev):
    for key in ("TimeNano", "timeNano"):
        val = ev.get(key)
        if is_valid_int(val, 1):
            return val, True
    for key in ("Time", "time"):
        val = ev.get(key)
        if is_valid_int(val, 1):
            return val * 1_000_000_000, False
        if isinstance(val, str) and val.strip():
            try:
                dt = datetime.datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
                return int(dt.timestamp() * 1_000_000_000), True
            except ValueError:
                pass
    return None, False


def cmd_wait_event(events_path, target_cid, target_status, timeout_sec_str):
    timeout_sec = float(timeout_sec_str)
    deadline = time.monotonic() + timeout_sec
    p = pathlib.Path(events_path)
    seen_create = False
    while time.monotonic() <= deadline:
        if p.exists():
            try:
                raw = p.read_text()
            except OSError:
                raw = ""
            lines = raw.splitlines(keepends=True)
            for line in lines:
                if not line.endswith("\n") or not line.strip():
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if not isinstance(ev, dict):
                    continue
                cid, _ = parse_event_cid_and_attrs(ev)
                if cid != target_cid:
                    continue
                st = parse_event_status(ev)
                if st == "create":
                    seen_create = True
                if st == target_status and (target_status != "remove" or seen_create):
                    print(f"PASS: observed {target_status} event for {target_cid}")
                    return 0
        time.sleep(0.05)
    print(f"FAIL: timed out waiting for {target_status} event for {target_cid}")
    return 1


def check_microvm(path):
    d, err = load_json_result(path)
    if err:
        return err
    expected = {
        "separate_guest_kernels",
        "no_direct_network",
        "stalled_worker_outlives_crash",
        "restart_removes_leftovers",
        "works_after_restart",
        "clean_shutdown",
    }
    missing = sorted(expected - set(d.keys()))
    extra = sorted(set(d.keys()) - expected)
    if missing:
        return 2, f"PARTIAL: missing microvm checks in {path}: {missing}"
    if extra:
        return 1, f"FAIL: unexpected microvm keys in {path}: {extra}"
    failed = {k: v for k, v in d.items() if v is not True}
    if failed:
        return 1, f"FAIL: failed microvm checks in {path}: {failed}"
    return 0, f"PASS: microvm (6/6) validated in {path}"


def check_google_worker(path):
    d, err = load_json_result(path)
    if err:
        return err
    expected_checks = {
        "parallel_calendars_keep_their_own_data",
        "gmail_works_where_allowed",
        "gmail_is_refused_elsewhere",
        "provider_errors_reach_the_client",
        "one_request_per_provider_error",
        "one_worker_each",
        "clean_shutdown",
    }
    checks = d.get("checks")
    if not isinstance(checks, dict):
        return 2, f"PARTIAL: missing checks object in {path}"
    missing = sorted(expected_checks - set(checks.keys()))
    if missing:
        return 2, f"PARTIAL: missing google-worker checks in {path}: {missing}"
    extra = sorted(set(checks.keys()) - expected_checks)
    if extra:
        return 1, f"FAIL: unexpected google-worker checks in {path}: {extra}"
    failed = {k: v for k, v in checks.items() if v is not True}
    if failed:
        return 1, f"FAIL: failed google-worker checks in {path}: {failed}"
    if not is_valid_int(d.get("worker_memory_limit_mib"), 1):
        return 2, f"PARTIAL: missing or invalid worker_memory_limit_mib in {path}"
    mem = d.get("peak_worker_memory_bytes")
    if not isinstance(mem, list) or len(mem) != 2 or any(not is_valid_int(x, 1) for x in mem):
        return 2, f"PARTIAL: missing or invalid peak_worker_memory_bytes in {path}: {mem}"
    for key in ("first_response_ms", "next_response_ms"):
        vals = d.get(key)
        if not isinstance(vals, list) or len(vals) != 2 or any(not is_valid_int(x, 0) for x in vals):
            return 2, f"PARTIAL: missing or invalid {key} in {path}: {vals}"
    return 0, f"PASS: google-worker (7/7) peak_worker_memory_bytes={mem}"


def check_native(path, expected_accounts):
    d, err = load_json_result(path)
    if err:
        return err
    expected_checks = {
        "one_command_signs_in",
        "logins_are_private_and_encrypted",
        "first_calls_work_at_once",
        "logins_renew_themselves",
        "overlapping_calls_keep_their_own_data",
        "one_worker_each",
        "sign_in_tools_are_not_offered",
        "a_disabled_workspace_stops_alone",
        "an_account_can_join_while_others_run",
        "an_account_can_leave_while_others_run",
        "clean_shutdown",
        "logins_survive_a_controller_restart",
        "an_outage_keeps_the_login",
        "a_crash_leaves_no_workers",
        "logins_survive_a_crash",
        "a_revoked_account_stops_alone",
        "signing_in_again_restores_it",
        "an_always_on_worker_starts_by_itself",
        "only_the_others_retire",
        "an_always_on_worker_comes_back",
        "nothing_is_left_running",
        "logs_have_no_account_data",
        "only_expected_hosts",
        "no_anonymous_requests",
    }
    checks = d.get("checks")
    if not isinstance(checks, dict):
        return 2, f"PARTIAL: missing checks object in {path}"
    missing = sorted(expected_checks - set(checks.keys()))
    if missing:
        return 2, f"PARTIAL: missing native checks in {path}: {missing}"
    extra = sorted(set(checks.keys()) - expected_checks)
    if extra:
        return 1, f"FAIL: unexpected native checks in {path}: {extra}"
    failed = {k: v for k, v in checks.items() if v is not True}
    failures = d.get("failures")
    if failed:
        return 1, f"FAIL: failed native checks in {path}: {failed}; failures={failures}"
    if failures:
        return 1, f"FAIL: nonempty failures despite passing checks in {path}: {failures}"
    if not is_valid_int(d.get("accounts"), 1) or d["accounts"] != expected_accounts:
        return 1, f"FAIL: accounts={d.get('accounts')} != expected {expected_accounts} in {path}"
    for key in ("worker_memory_limit_mib", "all_first_responses_ms", "controller_rss_bytes_with_all_active"):
        if not is_valid_int(d.get(key), 1):
            return 2, f"PARTIAL: missing or invalid mandatory measurement {key}={d.get(key)} in {path}"
    mem = d.get("peak_worker_memory_bytes")
    if not isinstance(mem, list) or len(mem) != expected_accounts or any(not is_valid_int(x, 1) for x in mem):
        return 2, f"PARTIAL: missing or invalid peak_worker_memory_bytes in {path}: {mem}"
    sign_in_ms = d.get("sign_in_address_ms")
    if not isinstance(sign_in_ms, list) or len(sign_in_ms) != expected_accounts or any(not is_valid_int(x, 0) for x in sign_in_ms):
        return 2, f"PARTIAL: missing or invalid sign_in_address_ms in {path}: {sign_in_ms}"
    revoked = d.get("revoked_texts")
    if (
        not isinstance(revoked, list)
        or len(revoked) != 2
        or any(not isinstance(t, str) or "run the login command" not in t for t in revoked)
    ):
        return 2, f"PARTIAL: missing or invalid revoked_texts in {path}: {revoked}"
    return (
        0,
        f"PASS: native-{expected_accounts} (24/24) "
        f"first_responses_ms={d['all_first_responses_ms']} "
        f"peak_worker_bytes_max={max(mem)} "
        f"controller_rss_active={d['controller_rss_bytes_with_all_active']}",
    )


def check_resource(
    path,
    expected_commit,
    expected_sha256,
    expected_binary_bytes,
    expected_runtime,
    expected_image,
    expected_workload,
    expected_instance,
):
    d, err = load_json_result(path)
    if err:
        return err
    required_top = [
        "commit",
        "uncommitted_changes",
        "toolchain",
        "platform",
        "kernel",
        "machine",
        "podman",
        "runtime",
        "image",
        "workload",
        "instance",
        "settle_seconds",
        "sample_seconds",
        "executable_path",
        "executable_bytes",
        "executable_sha256",
        "executable_within_budget",
        "cold",
        "after_cycles",
        "discovery_started_ns",
        "discovery_finished_ns",
        "discovery_finished_utc",
        "workers_started_during_discovery",
        "workers_after_discovery",
        "workers_after_retirement",
        "workers_after_shutdown",
        "controller_exit_code",
        "shutdown_duration_ms",
        "cleanup_duration_ms",
        "cycles",
        "workers_started",
        "worker_start_ms_max",
        "cold_call_ms_max",
        "provider_connections",
    ]
    missing = [k for k in required_top if k not in d or d[k] is None]
    if missing:
        return 2, f"PARTIAL: missing mandatory resource measurements in {path}: {missing}"

    for key in ("toolchain", "platform", "kernel", "machine", "podman", "executable_path", "discovery_finished_utc"):
        if not is_nonempty_str(d[key]):
            return 2, f"PARTIAL: empty or invalid provenance field {key}={d[key]!r} in {path}"

    if not is_hex(expected_commit, 40) or d["commit"] != expected_commit:
        return 1, f"FAIL: commit={d['commit']} != expected {expected_commit} in {path}"
    if d["uncommitted_changes"] is not False:
        return 1, f"FAIL: uncommitted_changes={d['uncommitted_changes']} must be False in {path}"
    if not is_hex(expected_sha256, 64) or d["executable_sha256"] != expected_sha256:
        return 1, f"FAIL: executable_sha256={d['executable_sha256']} != expected {expected_sha256} in {path}"
    if not is_valid_int(expected_binary_bytes, 1) or not is_valid_int(d["executable_bytes"], 1):
        return 1, f"FAIL: invalid executable_bytes={d['executable_bytes']} in {path}"
    if d["executable_bytes"] != expected_binary_bytes:
        return 1, f"FAIL: executable_bytes={d['executable_bytes']} != expected {expected_binary_bytes} in {path}"
    if d["executable_bytes"] >= MAX_BINARY_BYTES or d["executable_within_budget"] is not True:
        return 1, f"FAIL: executable_bytes={d['executable_bytes']} within_budget={d['executable_within_budget']} in {path}"
    if d["runtime"] != expected_runtime:
        return 1, f"FAIL: runtime={d['runtime']} != expected {expected_runtime} in {path}"
    exp_img = normalize_image_id(expected_image)
    got_img = normalize_image_id(d["image"])
    if exp_img is None or got_img != exp_img:
        return 1, f"FAIL: image={d['image']} != expected {expected_image} in {path}"
    if d["workload"] != expected_workload:
        return 1, f"FAIL: workload={d['workload']} != expected {expected_workload} in {path}"
    if d["instance"] != expected_instance:
        return 1, f"FAIL: instance={d['instance']} != expected {expected_instance} in {path}"
    if not is_valid_int(d["settle_seconds"], 30) or d["settle_seconds"] != 30:
        return 1, f"FAIL: settle_seconds={d['settle_seconds']} != 30 in {path}"
    if not is_valid_int(d["sample_seconds"], 180) or d["sample_seconds"] != 180:
        return 1, f"FAIL: sample_seconds={d['sample_seconds']} != 180 in {path}"
    if not is_valid_int(d["discovery_started_ns"], 1) or not is_valid_int(d["discovery_finished_ns"], d["discovery_started_ns"]):
        return 1, f"FAIL: invalid discovery timestamps in {path}"
    for zero_key in (
        "workers_started_during_discovery",
        "workers_after_discovery",
        "workers_after_retirement",
        "workers_after_shutdown",
        "controller_exit_code",
    ):
        if not is_valid_int(d[zero_key], 0) or d[zero_key] != 0:
            return 1, f"FAIL: {zero_key}={d[zero_key]} != 0 in {path}"
    for dur_key in ("shutdown_duration_ms", "cleanup_duration_ms"):
        if not is_valid_number(d[dur_key], 0.0):
            return 1, f"FAIL: invalid {dur_key}={d[dur_key]} in {path}"
    if not is_valid_int(d["cycles"], 100):
        return 1, f"FAIL: cycles={d['cycles']} < 100 in {path}"
    if not is_valid_int(d["workers_started"], 2 * d["cycles"]):
        return 1, f"FAIL: workers_started={d['workers_started']} < 2 * cycles ({2 * d['cycles']}) in {path}"
    if not is_valid_int(d["worker_start_ms_max"], 0) or not is_valid_number(d["cold_call_ms_max"], 0.0):
        return 2, f"PARTIAL: invalid startup/call timing in {path}: start={d['worker_start_ms_max']} call={d['cold_call_ms_max']}"
    if expected_workload == "synthetic-mock":
        if not is_valid_int(d["provider_connections"], 0) or d["provider_connections"] != 0:
            return 1, f"FAIL: synthetic provider_connections={d['provider_connections']} != 0 in {path}"
    elif expected_workload in ("native-mock-relay", "managed-mock-tls"):
        if not is_valid_int(d["provider_connections"], 2 * d["cycles"]):
            return 1, f"FAIL: provider_connections={d['provider_connections']} < {2 * d['cycles']} in {path}"

    for phase in ("cold", "after_cycles"):
        s = d[phase]
        if not isinstance(s, dict):
            return 2, f"PARTIAL: invalid {phase} object in {path}"
        for field in ("host_cpu_busy_percent", "peak_rss_bytes", "cpu_percent_of_one_core", "within_budget"):
            if field not in s or s[field] is None:
                return 2, f"PARTIAL: missing {phase}.{field} in {path}"
        if not is_valid_number(s["host_cpu_busy_percent"], 0.0):
            return 1, f"FAIL: invalid {phase}.host_cpu_busy_percent={s['host_cpu_busy_percent']} in {path}"
        if not is_valid_int(s["peak_rss_bytes"], 1):
            return 1, f"FAIL: invalid {phase}.peak_rss_bytes={s['peak_rss_bytes']} in {path}"
        if not is_valid_number(s["cpu_percent_of_one_core"], 0.0):
            return 1, f"FAIL: invalid {phase}.cpu_percent_of_one_core={s['cpu_percent_of_one_core']} in {path}"
        if s["peak_rss_bytes"] >= MAX_IDLE_RSS_BYTES:
            return 1, f"FAIL: {phase}.peak_rss_bytes={s['peak_rss_bytes']} >= 20 MiB in {path}"
        if s["cpu_percent_of_one_core"] >= MAX_IDLE_CPU_PERCENT:
            return 1, f"FAIL: {phase}.cpu_percent_of_one_core={s['cpu_percent_of_one_core']}% >= 0.5% in {path}"
        if s["within_budget"] is not True:
            return 1, f"FAIL: {phase}.within_budget={s['within_budget']} is not True in {path}"

    return (
        0,
        f"PASS: resource ({expected_workload}) "
        f"exe_bytes={d['executable_bytes']} "
        f"cold_rss={d['cold']['peak_rss_bytes']} "
        f"post_rss={d['after_cycles']['peak_rss_bytes']} "
        f"cold_cpu={d['cold']['cpu_percent_of_one_core']}% "
        f"post_cpu={d['after_cycles']['cpu_percent_of_one_core']}% "
        f"cycles={d['cycles']} started={d['workers_started']} "
        f"worker_start_ms_max={d['worker_start_ms_max']} cold_call_ms_max={d['cold_call_ms_max']}",
    )


def check_workers(registry_path, events_path, gate_expectations_path, evidence_dir):
    exp, err = load_json_result(gate_expectations_path)
    if err:
        return err
    expected_runtime = exp.get("expected_runtime")
    allowed_instances = set(exp.get("allowed_instances") or [])
    probe_instances = set(exp.get("probe_instances") or [])
    probe_cids = list(exp.get("probe_container_ids") or [])
    gates = exp.get("gates")
    if (
        not is_nonempty_str(expected_runtime)
        or not allowed_instances
        or not isinstance(gates, dict)
        or not gates
        or (allowed_instances & probe_instances)
    ):
        return 2, f"PARTIAL: invalid gate expectations schema in {gate_expectations_path}"

    # Index gate specifications by (gate, repetition) and enforce unique instances.
    by_gate_rep = {}
    for gate_name, spec in gates.items():
        if not isinstance(spec, dict):
            return 1, f"FAIL: invalid gate spec for {gate_name}"
        g_key = (str(spec.get("gate", "")), str(spec.get("repetition", "")))
        if not g_key[0] or not g_key[1] or g_key in by_gate_rep:
            return 1, f"FAIL: duplicate or invalid gate/rep key {g_key} for {gate_name}"
        if normalize_image_id(spec.get("image_id")) is None:
            return 1, f"FAIL: invalid pinned image_id for {gate_name}: {spec.get('image_id')!r}"
        if spec.get("instance") not in allowed_instances:
            return 1, f"FAIL: instance {spec.get('instance')!r} for {gate_name} not in allowed_instances"
        if not is_valid_int(spec.get("min_workers"), 1):
            return 1, f"FAIL: invalid min_workers for {gate_name}"
        by_gate_rep[g_key] = (gate_name, spec)

    reg_records, err = load_jsonl_strict(registry_path)
    if err:
        return err
    ev_records, err = load_jsonl_strict(events_path)
    if err:
        return err

    traced_by_cid = {}
    for idx, rec in enumerate(reg_records, 1):
        action = rec.get("action")
        if action in ("create_failed", "inspect_failed"):
            return 1, f"FAIL: worker registry recorded {action} at record {idx}: {rec}"
        if action != "created":
            return 1, f"FAIL: unexpected worker registry action {action!r} at record {idx}"
        required = ("container_id", "image_id", "oci_runtime", "instance", "workspace", "gate", "repetition", "ts_ns")
        missing = [f for f in required if rec.get(f) is None or rec.get(f) == ""]
        if missing:
            return 2, f"PARTIAL: worker record {idx} missing mandatory fields {missing}: {rec}"
        cid = rec["container_id"]
        if not is_hex(cid, 64):
            return 1, f"FAIL: invalid container_id {cid!r} in worker record {idx}"
        if cid in traced_by_cid:
            return 1, f"FAIL: duplicate container_id {cid} in worker registry"
        img = normalize_image_id(rec["image_id"])
        if img is None:
            return 1, f"FAIL: invalid image_id {rec['image_id']!r} in worker record {idx}"
        if rec["oci_runtime"] != expected_runtime:
            return 1, f"FAIL: worker {cid} ran under {rec['oci_runtime']!r} != required {expected_runtime!r}"
        inst = rec["instance"]
        if inst in probe_instances:
            return 1, f"FAIL: probe instance {inst!r} contaminated qualification worker registry"
        if inst not in allowed_instances:
            return 1, f"FAIL: worker {cid} instance {inst!r} not in run-owned registry"
        if not is_nonempty_str(rec["workspace"]):
            return 1, f"FAIL: worker {cid} has empty workspace label"
        if not is_valid_int(rec["ts_ns"], 1):
            return 1, f"FAIL: worker {cid} has invalid ts_ns={rec['ts_ns']!r}"
        g_key = (str(rec["gate"]), str(rec["repetition"]))
        if g_key not in by_gate_rep:
            return 1, f"FAIL: worker {cid} has invalid gate/repetition {g_key}"
        gate_name, spec = by_gate_rep[g_key]
        if inst != spec["instance"]:
            return 1, f"FAIL: worker {cid} instance {inst!r} != expected {spec['instance']!r} for {gate_name}"
        if img != normalize_image_id(spec["image_id"]):
            return 1, f"FAIL: worker {cid} image {img} != pinned {spec['image_id']} for {gate_name}"
        traced_by_cid[cid] = {**rec, "image_id": img, "gate_name": gate_name}

    if not traced_by_cid:
        return 2, f"PARTIAL: no worker creation records captured in {registry_path}"

    traced_cids = set(traced_by_cid.keys())
    probe_cid_set = set(probe_cids)

    # Reconcile every event strictly by immutable 64-hex container ID.
    qual_events = {}  # cid -> set of statuses
    qual_create_ts = {}  # cid -> (ts_ns, is_exact_ns)
    qual_event_inst = {}
    qual_event_img = {}
    probe_events = {}  # cid -> set of statuses

    for ev in ev_records:
        ev_type = ev.get("Type")
        if is_nonempty_str(ev_type) and ev_type != "container":
            continue
        cid, attrs = parse_event_cid_and_attrs(ev)
        inst = attrs.get("io.workspaces-mcp.instance")
        status = parse_event_status(ev)
        is_probe_ev = inst in probe_instances or (inst is None and cid in probe_cid_set)
        if is_probe_ev:
            if is_hex(cid, 64) and status:
                probe_events.setdefault(cid, set()).add(status)
            continue
        is_qual_ev = inst in allowed_instances or (inst is None and cid in traced_cids)
        if not is_qual_ev:
            continue
        if not is_hex(cid, 64):
            return 1, f"FAIL: qualification event missing valid 64-hex container ID: {ev}"
        if not status:
            return 1, f"FAIL: qualification event missing Status/Action for {cid}: {ev}"
        qual_events.setdefault(cid, set()).add(status)
        if inst is not None:
            if cid in qual_event_inst and qual_event_inst[cid] != inst:
                return 1, f"FAIL: conflicting instance labels for {cid} in events"
            qual_event_inst[cid] = inst
        if status == "create":
            ts_ns, exact = parse_event_ts_ns(ev)
            if ts_ns is not None:
                qual_create_ts[cid] = (ts_ns, exact)
            ev_img = normalize_image_id(ev.get("Image") or "")
            if ev_img is not None:
                qual_event_img[cid] = ev_img

    for pcid in probe_cids:
        pst = probe_events.get(pcid, set())
        if "create" not in pst or "remove" not in pst:
            return 1, f"FAIL: observer missing create/remove barrier events for probe container {pcid}: {sorted(pst)}"

    all_event_cids = set(qual_events.keys())
    event_created_cids = {cid for cid, st in qual_events.items() if "create" in st}

    unmatched_events = sorted(all_event_cids - traced_cids)
    if unmatched_events:
        return 1, f"FAIL: unmatched event container IDs without trace records: {unmatched_events}"
    missing_create = sorted(traced_cids - event_created_cids)
    if missing_create:
        return 1, f"FAIL: traced workers missing create event: {missing_create}"

    for cid in sorted(traced_cids):
        st = qual_events[cid]
        for req_st in ("create", "start", "remove"):
            if req_st not in st:
                return 1, f"FAIL: worker {cid} missing {req_st!r} lifecycle event (saw {sorted(st)})"
        if cid in qual_event_inst and qual_event_inst[cid] != traced_by_cid[cid]["instance"]:
            return 1, f"FAIL: event instance mismatch for {cid}"
        if cid in qual_event_img and qual_event_img[cid] != traced_by_cid[cid]["image_id"]:
            return 1, f"FAIL: event image mismatch for {cid}: {qual_event_img[cid]} != {traced_by_cid[cid]['image_id']}"

    ev_root = pathlib.Path(evidence_dir)
    for gate_name, spec in gates.items():
        gate_cids = [cid for cid, rec in traced_by_cid.items() if rec["gate_name"] == gate_name]
        if len(gate_cids) < spec["min_workers"]:
            return 1, f"FAIL: gate {gate_name} traced {len(gate_cids)} workers < required {spec['min_workers']}"
        rep_rel = spec.get("resource_report")
        if rep_rel:
            rep_data, r_err = load_json_result(ev_root / rep_rel)
            if r_err:
                return r_err
            claimed = rep_data.get("workers_started")
            if not is_valid_int(claimed, 1) or len(gate_cids) != claimed:
                return 1, f"FAIL: gate {gate_name} traced {len(gate_cids)} workers != report workers_started={claimed}"
            disc_ns = rep_data.get("discovery_finished_ns")
            if not is_valid_int(disc_ns, 1):
                return 2, f"PARTIAL: gate {gate_name} missing discovery_finished_ns"
            for cid in gate_cids:
                if traced_by_cid[cid]["ts_ns"] <= disc_ns:
                    return 1, f"FAIL: gate {gate_name} worker {cid} created during discovery window"
                if cid not in qual_create_ts:
                    return 2, f"PARTIAL: gate {gate_name} create event for {cid} missing timestamp"
                ev_ns, exact = qual_create_ts[cid]
                if exact and ev_ns <= disc_ns:
                    return 1, f"FAIL: gate {gate_name} event create for {cid} occurred during discovery window"
                if not exact and ev_ns < (disc_ns // 1_000_000_000) * 1_000_000_000:
                    return 1, f"FAIL: gate {gate_name} event create second for {cid} preceded discovery end"

    return (
        0,
        f"PASS: verified {len(traced_cids)} worker lifecycles (create+start+remove) "
        f"under runtime={expected_runtime}, probe_barriers={len(probe_cids)}",
    )


def _check_non_unavailable_file(path, label):
    p = pathlib.Path(path)
    if not p.exists():
        return 2, f"PARTIAL: missing {label} ({path})"
    text = p.read_text().strip()
    if text.startswith("UNAVAILABLE"):
        return 1, f"FAIL: {label} unavailable: {text}"
    return 0, ""


def _check_pass_marker(path, label):
    p = pathlib.Path(path)
    if not p.exists():
        return 2, f"PARTIAL: missing {label} ({path})"
    text = p.read_text().strip()
    if not text.startswith("PASS:"):
        first = text.splitlines()[0] if text else "empty"
        return 1, f"FAIL: {label} non-PASS: {first}"
    return 0, ""


def _check_exit_zero(path, label):
    p = pathlib.Path(path)
    if not p.exists():
        return 2, f"PARTIAL: missing {label} ({path})"
    text = p.read_text().strip()
    if text != "0":
        return 1, f"FAIL: {label} exited {text!r}"
    return 0, ""


def _parse_args_tokens(path):
    p = pathlib.Path(path)
    if not p.exists():
        return None
    text = p.read_text().strip()
    if not text:
        return []
    try:
        return shlex.split(text)
    except ValueError:
        return None


def _get_flag_value(tokens, flag):
    for i, tok in enumerate(tokens):
        if tok.startswith(f"{flag}="):
            return tok.split("=", 1)[1]
        if tok == flag and i + 1 < len(tokens):
            return tokens[i + 1]
    return None


def _has_flag_value(tokens, flag, expected):
    return _get_flag_value(tokens, flag) == expected


def check_manifest(evidence_dir, target_sha, expected_script_sha256, expected_validator_sha256):
    root = pathlib.Path(evidence_dir)
    if not root.is_dir():
        return 1, f"FAIL: evidence directory not found: {evidence_dir}"
    if not is_hex(target_sha, 40):
        return 1, f"FAIL: invalid target_sha: {target_sha!r}"
    if not is_hex(expected_script_sha256, 64) or not is_hex(expected_validator_sha256, 64):
        return 1, "FAIL: invalid expected script/validator SHA-256"

    # 1. Global baseline, storage, provenance, binary, ELF, images, observer, cleanup.
    for fn, label in (
        (root / "baseline-inventory.txt", "baseline-inventory"),
    ):
        rc, msg = _check_non_unavailable_file(fn, label)
        if rc:
            return rc, msg
    if not (root / "baseline-inventory.txt.stderr.log").exists():
        return 2, "PARTIAL: missing baseline-inventory.txt.stderr.log"

    if not (root / "g0-storage.txt").exists() or not (root / "g0-storage.txt").read_text().strip():
        return 2, "PARTIAL: missing or empty g0-storage.txt"
    rc, msg = _check_pass_marker(root / "g0-storage.validation.txt", "g0-storage")
    if rc:
        return rc, msg
    for fn in ("g0-krun-path.txt", "g0-libkrun.txt"):
        p = root / fn
        if not p.exists() or not p.read_text().strip():
            return 2, f"PARTIAL: missing or empty {fn}"

    prov, err = load_json_result(root / "g0-provenance.json")
    if err:
        return err
    for key in REQUIRED_PROVENANCE_KEYS:
        val = prov.get(key)
        if key == "env_controls":
            if not isinstance(val, dict) or not val:
                return 2, "PARTIAL: missing or empty provenance field env_controls"
        elif not is_nonempty_str(val):
            return 2, f"PARTIAL: missing or empty provenance field {key}"
    ext_inputs = prov.get("external_build_inputs")
    if not isinstance(ext_inputs, dict) or not ext_inputs:
        return 2, "PARTIAL: missing or empty provenance field external_build_inputs"
    if prov["commit"] != target_sha:
        return 1, f"FAIL: provenance commit {prov['commit']} != {target_sha}"
    if prov["script_sha256"] != expected_script_sha256:
        return 1, f"FAIL: provenance script_sha256 {prov['script_sha256']} != {expected_script_sha256}"
    if prov["validator_sha256"] != expected_validator_sha256:
        return 1, f"FAIL: provenance validator_sha256 {prov['validator_sha256']} != {expected_validator_sha256}"

    bin_meta, err = load_json_result(root / "g1-binary-metadata.json")
    if err:
        return err
    if (
        not is_valid_int(bin_meta.get("stripped_binary_bytes"), 1)
        or bin_meta["stripped_binary_bytes"] >= MAX_BINARY_BYTES
        or not is_hex(bin_meta.get("stripped_binary_sha256"), 64)
        or not is_hex(bin_meta.get("release_binary_sha256"), 64)
        or not is_nonempty_str(bin_meta.get("build_command"))
    ):
        return 1, f"FAIL: invalid g1-binary-metadata.json: {bin_meta}"

    mock_elf, err = load_json_result(root / "g2-mock-binary.json")
    if err:
        return err
    if (
        mock_elf.get("status") != "PASS"
        or mock_elf.get("binary_target") != "x86_64-unknown-linux-musl"
        or mock_elf.get("readelf_d_exit_code") != 0
        or mock_elf.get("readelf_l_exit_code") != 0
        or mock_elf.get("needed_count") != 0
        or mock_elf.get("interp_present") is not False
        or not is_hex(mock_elf.get("binary_sha256"), 64)
    ):
        return 1, f"FAIL: invalid g2-mock-binary.json: {mock_elf}"
    for fn in ("g2-mock-readelf-d.stdout.log", "g2-mock-readelf-l.stdout.log"):
        if not (root / fn).exists():
            return 2, f"PARTIAL: missing {fn}"

    img_prov, err = load_json_result(root / "image-provenance.json")
    if err:
        return err
    mock_img = normalize_image_id(img_prov.get("mock_image_id"))
    google_img = normalize_image_id(img_prov.get("google_image_id"))
    if (
        mock_img is None
        or google_img is None
        or mock_img == google_img
        or img_prov.get("mock_image_commit") != target_sha
        or img_prov.get("google_image_commit") != target_sha
        or not is_nonempty_str(img_prov.get("mock_image_tag"))
        or not is_nonempty_str(img_prov.get("google_image_tag"))
    ):
        return 1, f"FAIL: invalid image-provenance.json: {img_prov}"
    for iid_name, want_img in (("g2-mock-image.iid", mock_img), ("g4-google-image.iid", google_img)):
        iid_path = root / iid_name
        if not iid_path.exists():
            return 2, f"PARTIAL: missing {iid_name}"
        got_iid = normalize_image_id(iid_path.read_text())
        if got_iid != want_img:
            return 1, f"FAIL: {iid_name} digest {got_iid!r} != {want_img!r}"

    obs, err = load_json_result(root / "observer-status.json")
    if err:
        return err
    if (
        obs.get("status") != "PASS"
        or not is_nonempty_str(obs.get("event_logger"))
        or obs.get("event_logger") == "none"
        or obs.get("probe_barrier_seen") is not True
        or obs.get("completion_barrier_seen") is not True
        or obs.get("alive_before_stop") is not True
        or obs.get("stop_signal") != "SIGTERM"
        or not is_valid_int(obs.get("observer_exit_code"), 0)
        or obs.get("observer_exit_code") not in (0, 143)
    ):
        return 1, f"FAIL: invalid observer-status.json: {obs}"

    cleanup, err = load_json_result(root / "cleanup-status.json")
    if err:
        return err
    if (
        cleanup.get("status") != "PASS"
        or cleanup.get("run_id") != prov["run_id"]
        or cleanup.get("cleanup_exit_code") != 0
        or cleanup.get("inventory_status") != "OK"
        or cleanup.get("remaining_owned_pids_count") != 0
        or cleanup.get("remaining_owned_containers_count") != 0
        or cleanup.get("late_containers_detected_count") != 0
        or cleanup.get("ownership_mismatches_count") != 0
        or cleanup.get("failed_removals_count") != 0
        or cleanup.get("worktree_removed") is not True
    ):
        return 1, f"FAIL: cleanup verification did not PASS: {cleanup}"

    # 2. Execution order reconciliation.
    order_recs, err = load_jsonl_strict(root / "execution-order.jsonl")
    if err:
        return err
    if len(order_recs) != len(EXPECTED_EXECUTION_ORDER):
        return 1, f"FAIL: execution-order length {len(order_recs)} != expected {len(EXPECTED_EXECUTION_ORDER)}"
    for idx, (rec, expected_gate) in enumerate(zip(order_recs, EXPECTED_EXECUTION_ORDER), 1):
        if rec.get("seq") != idx or rec.get("gate") != expected_gate or rec.get("exit_code") != 0:
            return 1, f"FAIL: execution-order mismatch at {idx}: got {rec}, expected gate={expected_gate} exit=0"

    # 3. Special G0/G1 gates.
    for fn in ("g0-kvm.stdout.log", "g0-kvm.stderr.log"):
        if not (root / fn).exists():
            return 2, f"PARTIAL: missing {fn}"
    if "KVM functional: API version 12" not in (root / "g0-kvm.stdout.log").read_text():
        return 1, "FAIL: g0-kvm.stdout.log missing KVM API version 12 confirmation"
    rc, msg = _check_exit_zero(root / "g0-kvm.exitcode", "g0-kvm")
    if rc:
        return rc, msg
    rc, msg = _check_pass_marker(root / "g0-kvm.validation.txt", "g0-kvm")
    if rc:
        return rc, msg

    for fn in ("g0-probe-runtime.txt", "g0-probe-create.stdout.log", "g0-probe-create.stderr.log", "g0-probe.stdout.log", "g0-probe.stderr.log"):
        if not (root / fn).exists():
            return 2, f"PARTIAL: missing {fn}"
    if "probe_oci_runtime=krun" not in (root / "g0-probe-runtime.txt").read_text():
        return 1, "FAIL: g0-probe-runtime.txt does not confirm OCIRuntime=krun"
    if "synthetic worker diagnostics" not in (root / "g0-probe.stderr.log").read_text():
        return 1, "FAIL: g0-probe.stderr.log missing 'synthetic worker diagnostics' boot marker"
    for ev_marker in ("g0-probe-event.validation.txt", "observer-barrier-event.validation.txt"):
        rc, msg = _check_pass_marker(root / ev_marker, ev_marker)
        if rc:
            return rc, msg
    rc, msg = _check_exit_zero(root / "g0-probe.exitcode", "g0-probe")
    if rc:
        return rc, msg
    rc, msg = _check_pass_marker(root / "g0-probe.validation.txt", "g0-probe")
    if rc:
        return rc, msg

    rc, msg = _check_pass_marker(root / "g1-binary-size.validation.txt", "g1-binary-size")
    if rc:
        return rc, msg

    # 4. Command gates.
    for gate in EXPECTED_CMD_GATES:
        for suffix in (".args.txt", ".stdout.log", ".stderr.log"):
            if not (root / f"{gate}{suffix}").exists():
                return 2, f"PARTIAL: missing {gate}{suffix}"
        args_tokens = _parse_args_tokens(root / f"{gate}.args.txt")
        if not args_tokens:
            return 1, f"FAIL: empty or unparseable {gate}.args.txt"
        rc, msg = _check_exit_zero(root / f"{gate}.exitcode", gate)
        if rc:
            return rc, msg
        rc, msg = _check_pass_marker(root / f"{gate}.validation.txt", gate)
        if rc:
            return rc, msg

    # 5. JSON gates (re-run underlying validators directly!).
    exp_gates_doc, err = load_json_result(root / "gate-expectations.json")
    if err:
        return err
    exp_gates_map = exp_gates_doc.get("gates") or {}
    for gate, kind, extra in EXPECTED_JSON_GATES:
        for suffix in (".args.txt", ".json", ".stderr.log", ".exitcode", ".post-inventory.txt", ".validation.txt"):
            if not (root / f"{gate}{suffix}").exists():
                return 2, f"PARTIAL: missing {gate}{suffix}"
        rc, msg = _check_exit_zero(root / f"{gate}.exitcode", gate)
        if rc:
            return rc, msg
        rc, msg = _check_non_unavailable_file(root / f"{gate}.post-inventory.txt", f"{gate}.post-inventory")
        if rc:
            return rc, msg
        rc, msg = _check_pass_marker(root / f"{gate}.validation.txt", gate)
        if rc:
            return rc, msg
        tokens = _parse_args_tokens(root / f"{gate}.args.txt")
        if not tokens:
            return 1, f"FAIL: empty or unparseable {gate}.args.txt"
        spec = exp_gates_map.get(gate)
        if not isinstance(spec, dict):
            return 1, f"FAIL: gate {gate} missing from gate-expectations.json"
        if not _has_flag_value(tokens, "--runtime", "krun"):
            return 1, f"FAIL: {gate}.args.txt missing --runtime krun"
        if not _has_flag_value(tokens, "--instance", spec.get("instance", "")):
            return 1, f"FAIL: {gate}.args.txt missing --instance {spec.get('instance')}"
        expected_img = mock_img if gate in ("g2-microvm", "g3-idle-synthetic", "g7-idle-native-mock") else google_img
        if normalize_image_id(_get_flag_value(tokens, "--image")) != expected_img:
            return 1, f"FAIL: {gate}.args.txt missing pinned --image {expected_img}"
        if gate == "g7-idle-native-mock":
            if "--native" not in tokens or "--fake-google" in tokens or any(t.startswith("--fake-google=") for t in tokens):
                return 1, f"FAIL: g7-idle-native-mock.args.txt must have --native and must not have --fake-google"
        if gate == "g3-idle-synthetic":
            if "--native" in tokens or "--fake-google" in tokens or any(t.startswith("--fake-google=") for t in tokens):
                return 1, f"FAIL: g3-idle-synthetic.args.txt must not have --native or --fake-google"
        if kind == "native" and not _has_flag_value(tokens, "--accounts", str(extra)):
            return 1, f"FAIL: {gate}.args.txt missing --accounts {extra}"

        json_path = str(root / f"{gate}.json")
        if kind == "microvm":
            v_rc, v_msg = check_microvm(json_path)
        elif kind == "google-worker":
            v_rc, v_msg = check_google_worker(json_path)
        elif kind == "native":
            v_rc, v_msg = check_native(json_path, extra)
        elif kind == "resource":
            v_rc, v_msg = check_resource(
                json_path,
                target_sha,
                bin_meta["stripped_binary_sha256"],
                bin_meta["stripped_binary_bytes"],
                "krun",
                mock_img,
                extra,
                spec["instance"],
            )
        else:
            return 1, f"FAIL: unknown gate kind {kind}"
        if v_rc != 0:
            return v_rc, f"FAIL: manifest re-validation failed for {gate}: {v_msg}"

    # 6. Worker runtime reconciliation (re-run directly!).
    rc, msg = _check_pass_marker(root / "worker-runtime-reconciliation.validation.txt", "worker-runtime-reconciliation")
    if rc:
        return rc, msg
    w_rc, w_msg = check_workers(
        str(root / "worker-registry.jsonl"),
        str(root / "podman-events.jsonl"),
        str(root / "gate-expectations.json"),
        str(root),
    )
    if w_rc != 0:
        return w_rc, f"FAIL: manifest worker reconciliation failed: {w_msg}"

    return 0, f"PASS: manifest complete ({len(EXPECTED_MANIFEST_GATES)}/{len(EXPECTED_MANIFEST_GATES)} gates passed, artifacts and cleanup verified)"


def main():
    if len(sys.argv) < 2:
        print(
            "usage: qualify_validate.py <microvm|google-worker|native|resource|workers|manifest|trace-podman|cleanup|verify-elf|wait-event|active-proc-add|active-proc-remove|proc-starttime> ...",
            file=sys.stderr,
        )
        sys.exit(1)
    mode = sys.argv[1]
    if mode == "trace-podman":
        sys.exit(cmd_trace_podman(sys.argv[2:]))
    elif mode == "active-proc-add" and len(sys.argv) >= 5:
        sys.exit(cmd_active_proc_add(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif mode == "active-proc-remove" and len(sys.argv) >= 4:
        sys.exit(cmd_active_proc_remove(sys.argv[2], sys.argv[3]))
    elif mode == "proc-starttime" and len(sys.argv) >= 3:
        sys.exit(cmd_proc_starttime(sys.argv[2]))
    elif mode == "cleanup" and len(sys.argv) >= 10:
        sys.exit(cmd_cleanup(*sys.argv[2:10]))
    elif mode == "verify-elf" and len(sys.argv) >= 6:
        sys.exit(cmd_verify_elf(*sys.argv[2:6]))
    elif mode == "wait-event" and len(sys.argv) >= 6:
        sys.exit(cmd_wait_event(*sys.argv[2:6]))
    elif mode == "microvm" and len(sys.argv) >= 3:
        rc, msg = check_microvm(sys.argv[2])
        print(msg)
        sys.exit(rc)
    elif mode == "google-worker" and len(sys.argv) >= 3:
        rc, msg = check_google_worker(sys.argv[2])
        print(msg)
        sys.exit(rc)
    elif mode == "native" and len(sys.argv) >= 4:
        rc, msg = check_native(sys.argv[2], int(sys.argv[3]))
        print(msg)
        sys.exit(rc)
    elif mode == "resource" and len(sys.argv) >= 10:
        rc, msg = check_resource(
            sys.argv[2],
            sys.argv[3],
            sys.argv[4],
            int(sys.argv[5]),
            sys.argv[6],
            sys.argv[7],
            sys.argv[8],
            sys.argv[9],
        )
        print(msg)
        sys.exit(rc)
    elif mode == "workers" and len(sys.argv) >= 6:
        rc, msg = check_workers(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
        print(msg)
        sys.exit(rc)
    elif mode == "manifest" and len(sys.argv) >= 6:
        rc, msg = check_manifest(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
        print(msg)
        sys.exit(rc)
    else:
        print(f"FAIL: unknown mode or invalid argument count for {mode!r}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
