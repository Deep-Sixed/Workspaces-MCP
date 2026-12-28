#!/usr/bin/env python3
"""Strict qualification report, worker-runtime, and manifest validators for P70.

Exit codes:
  0 -> PASS
  1 -> FAIL
  2 -> PARTIAL (missing mandatory measurement, schema field, or evidence)

Never uses Python `assert` statements for qualification decisions (P2-05).
"""

import json
import math
import pathlib
import sys


def is_valid_int(value, minimum=0):
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def is_valid_number(value, minimum=0.0):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and value >= minimum


def load_json(path):
    try:
        data = json.loads(pathlib.Path(path).read_text())
    except Exception as exc:
        print(f"FAIL: invalid or unreadable JSON in {path}: {exc}")
        sys.exit(1)
    if not isinstance(data, dict):
        print(f"FAIL: expected JSON object in {path}, got {type(data).__name__}")
        sys.exit(1)
    return data


def validate_microvm(path):
    d = load_json(path)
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
        print(f"PARTIAL: missing microvm checks in {path}: {missing}")
        sys.exit(2)
    if extra:
        print(f"FAIL: unexpected microvm keys in {path}: {extra}")
        sys.exit(1)
    failed = {k: v for k, v in d.items() if v is not True}
    if failed:
        print(f"FAIL: failed microvm checks in {path}: {failed}")
        sys.exit(1)
    print(f"PASS: microvm (6/6) validated in {path}")


def validate_google_worker(path):
    d = load_json(path)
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
        print(f"PARTIAL: missing checks object in {path}")
        sys.exit(2)
    missing = sorted(expected_checks - set(checks.keys()))
    if missing:
        print(f"PARTIAL: missing google-worker checks in {path}: {missing}")
        sys.exit(2)
    extra = sorted(set(checks.keys()) - expected_checks)
    if extra:
        print(f"FAIL: unexpected google-worker checks in {path}: {extra}")
        sys.exit(1)
    failed = {k: v for k, v in checks.items() if v is not True}
    if failed:
        print(f"FAIL: failed google-worker checks in {path}: {failed}")
        sys.exit(1)
    mem = d.get("peak_worker_memory_bytes")
    if not isinstance(mem, list) or len(mem) != 2 or any(not is_valid_int(x, 1) for x in mem):
        print(f"PARTIAL: missing or invalid peak_worker_memory_bytes in {path}: {mem}")
        sys.exit(2)
    print(f"PASS: google-worker (7/7) peak_worker_memory_bytes={mem}")


def validate_native(path, expected_accounts):
    d = load_json(path)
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
        print(f"PARTIAL: missing checks object in {path}")
        sys.exit(2)
    missing = sorted(expected_checks - set(checks.keys()))
    if missing:
        print(f"PARTIAL: missing native checks in {path}: {missing}")
        sys.exit(2)
    extra = sorted(set(checks.keys()) - expected_checks)
    if extra:
        print(f"FAIL: unexpected native checks in {path}: {extra}")
        sys.exit(1)
    failed = {k: v for k, v in checks.items() if v is not True}
    failures = d.get("failures")
    if failed:
        print(f"FAIL: failed native checks in {path}: {failed}; failures={failures}")
        sys.exit(1)
    if failures:
        print(f"FAIL: nonempty failures despite passing checks in {path}: {failures}")
        sys.exit(1)
    if not is_valid_int(d.get("accounts"), 1) or d["accounts"] != expected_accounts:
        print(f"FAIL: accounts={d.get('accounts')} != expected {expected_accounts} in {path}")
        sys.exit(1)
    for key in ("worker_memory_limit_mib", "all_first_responses_ms", "controller_rss_bytes_with_all_active"):
        if not is_valid_int(d.get(key), 1):
            print(f"PARTIAL: missing or invalid mandatory measurement {key}={d.get(key)} in {path}")
            sys.exit(2)
    mem = d.get("peak_worker_memory_bytes")
    if not isinstance(mem, list) or len(mem) != expected_accounts or any(not is_valid_int(x, 1) for x in mem):
        print(f"PARTIAL: missing or invalid peak_worker_memory_bytes in {path}: {mem}")
        sys.exit(2)
    sign_in_ms = d.get("sign_in_address_ms")
    if not isinstance(sign_in_ms, list) or len(sign_in_ms) != expected_accounts or any(not is_valid_int(x, 0) for x in sign_in_ms):
        print(f"PARTIAL: missing or invalid sign_in_address_ms in {path}: {sign_in_ms}")
        sys.exit(2)
    print(
        f"PASS: native-{expected_accounts} (24/24) "
        f"first_responses_ms={d['all_first_responses_ms']} "
        f"peak_worker_bytes_max={max(mem)} "
        f"controller_rss_active={d['controller_rss_bytes_with_all_active']}"
    )


def validate_resource(path, expected_commit, expected_sha256, expected_runtime, expected_image, expected_workload):
    d = load_json(path)
    required_top = [
        "commit", "uncommitted_changes", "toolchain", "platform", "podman",
        "runtime", "image", "workload", "instance",
        "settle_seconds", "sample_seconds",
        "executable_bytes", "executable_sha256", "executable_within_budget",
        "cold", "after_cycles",
        "workers_after_discovery", "workers_after_retirement",
        "cycles", "workers_started", "worker_start_ms_max", "cold_call_ms_max",
    ]
    missing = [k for k in required_top if k not in d or d[k] is None]
    if missing:
        print(f"PARTIAL: missing mandatory resource measurements in {path}: {missing}")
        sys.exit(2)

    if d["commit"] != expected_commit:
        print(f"FAIL: commit={d['commit']} != expected {expected_commit} in {path}")
        sys.exit(1)
    if d["uncommitted_changes"] is not False:
        print(f"FAIL: uncommitted_changes={d['uncommitted_changes']} must be False in {path}")
        sys.exit(1)
    if d["executable_sha256"] != expected_sha256:
        print(f"FAIL: executable_sha256={d['executable_sha256']} != expected {expected_sha256} in {path}")
        sys.exit(1)
    if d["runtime"] != expected_runtime:
        print(f"FAIL: runtime={d['runtime']} != expected {expected_runtime} in {path}")
        sys.exit(1)
    if d["image"] != expected_image:
        print(f"FAIL: image={d['image']} != expected {expected_image} in {path}")
        sys.exit(1)
    if d["workload"] != expected_workload:
        print(f"FAIL: workload={d['workload']} != expected {expected_workload} in {path}")
        sys.exit(1)
    if not is_valid_int(d["settle_seconds"], 30) or d["settle_seconds"] != 30:
        print(f"FAIL: settle_seconds={d['settle_seconds']} != 30 in {path}")
        sys.exit(1)
    if not is_valid_int(d["sample_seconds"], 180) or d["sample_seconds"] != 180:
        print(f"FAIL: sample_seconds={d['sample_seconds']} != 180 in {path}")
        sys.exit(1)
    if not is_valid_int(d["executable_bytes"], 1) or d["executable_bytes"] >= 10 * 1024 * 1024 or d["executable_within_budget"] is not True:
        print(f"FAIL: executable_bytes={d['executable_bytes']} within_budget={d['executable_within_budget']} in {path}")
        sys.exit(1)
    if not is_valid_int(d["workers_after_discovery"], 0) or d["workers_after_discovery"] != 0:
        print(f"FAIL: workers_after_discovery={d['workers_after_discovery']} != 0 in {path}")
        sys.exit(1)
    if not is_valid_int(d["workers_after_retirement"], 0) or d["workers_after_retirement"] != 0:
        print(f"FAIL: workers_after_retirement={d['workers_after_retirement']} != 0 in {path}")
        sys.exit(1)
    if not is_valid_int(d["cycles"], 100) or not is_valid_int(d["workers_started"], 200):
        print(f"FAIL: cycles={d['cycles']} workers_started={d['workers_started']} in {path}")
        sys.exit(1)
    if not is_valid_int(d["worker_start_ms_max"], 0) or not is_valid_number(d["cold_call_ms_max"], 0.0):
        print(f"PARTIAL: invalid startup/call timing in {path}: start={d['worker_start_ms_max']} call={d['cold_call_ms_max']}")
        sys.exit(2)

    for phase in ("cold", "after_cycles"):
        s = d[phase]
        if not isinstance(s, dict):
            print(f"PARTIAL: invalid {phase} object in {path}")
            sys.exit(2)
        for field in ("peak_rss_bytes", "cpu_percent_of_one_core", "within_budget"):
            if field not in s or s[field] is None:
                print(f"PARTIAL: missing {phase}.{field} in {path}")
                sys.exit(2)
        if not is_valid_int(s["peak_rss_bytes"], 1):
            print(f"FAIL: invalid {phase}.peak_rss_bytes={s['peak_rss_bytes']} in {path}")
            sys.exit(1)
        if not is_valid_number(s["cpu_percent_of_one_core"], 0.0):
            print(f"FAIL: invalid {phase}.cpu_percent_of_one_core={s['cpu_percent_of_one_core']} in {path}")
            sys.exit(1)
        if s["peak_rss_bytes"] >= 20 * 1024 * 1024:
            print(f"FAIL: {phase}.peak_rss_bytes={s['peak_rss_bytes']} >= 20 MiB in {path}")
            sys.exit(1)
        if s["cpu_percent_of_one_core"] >= 0.5:
            print(f"FAIL: {phase}.cpu_percent_of_one_core={s['cpu_percent_of_one_core']}% >= 0.5% in {path}")
            sys.exit(1)
        if s["within_budget"] is not True:
            print(f"FAIL: {phase}.within_budget={s['within_budget']} is not True in {path}")
            sys.exit(1)

    print(
        f"PASS: resource ({expected_workload}) "
        f"exe_bytes={d['executable_bytes']} "
        f"cold_rss={d['cold']['peak_rss_bytes']} "
        f"post_rss={d['after_cycles']['peak_rss_bytes']} "
        f"cold_cpu={d['cold']['cpu_percent_of_one_core']}% "
        f"post_cpu={d['after_cycles']['cpu_percent_of_one_core']}% "
        f"cycles={d['cycles']} started={d['workers_started']} "
        f"worker_start_ms_max={d['worker_start_ms_max']} cold_call_ms_max={d['cold_call_ms_max']}"
    )


def validate_workers(registry_path, events_path, expected_runtime, allowed_instances_path):
    reg_file = pathlib.Path(registry_path)
    if not reg_file.exists():
        print(f"PARTIAL: missing worker registry {registry_path}")
        sys.exit(2)
    allowed = {
        line.strip()
        for line in pathlib.Path(allowed_instances_path).read_text().splitlines()
        if line.strip()
    }
    records = []
    for lineno, line in enumerate(reg_file.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception as exc:
            print(f"FAIL: corrupt JSON at {registry_path}:{lineno}: {exc}")
            sys.exit(1)
        records.append(rec)

    starts = [r for r in records if r.get("action") == "start"]
    if not starts:
        print(f"PARTIAL: no worker start records captured in {registry_path}")
        sys.exit(2)

    required_fields = ("container_id", "image_id", "oci_runtime", "instance", "workspace", "gate", "repetition")
    for rec in starts:
        missing = [f for f in required_fields if not rec.get(f)]
        if missing:
            print(f"PARTIAL: worker record missing mandatory fields {missing}: {rec}")
            sys.exit(2)
        if rec["oci_runtime"] != expected_runtime:
            print(f"FAIL: worker ran under {rec['oci_runtime']} != required {expected_runtime}: {rec}")
            sys.exit(1)
        if rec["instance"] not in allowed:
            print(f"FAIL: worker instance {rec['instance']} not in run-owned registry")
            sys.exit(1)

    ev_file = pathlib.Path(events_path)
    if not ev_file.exists():
        print(f"PARTIAL: missing independent podman events log {events_path}")
        sys.exit(2)
    event_creates = 0
    event_removes = 0
    for line in ev_file.read_text().splitlines():
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        attrs = ev.get("Attributes") or {}
        if attrs.get("io.workspaces-mcp.instance") not in allowed:
            continue
        status = ev.get("Status") or ev.get("Action") or ""
        if status == "create":
            event_creates += 1
        elif status == "remove":
            event_removes += 1

    if event_creates < len(starts):
        print(f"PARTIAL: event observer saw {event_creates} creates < {len(starts)} traced starts")
        sys.exit(2)
    if event_removes < event_creates:
        print(f"FAIL: event observer saw {event_removes} removes < {event_creates} creates (orphaned workers)")
        sys.exit(1)
    print(f"PASS: verified {len(starts)} worker starts under runtime={expected_runtime}, events create={event_creates} remove={event_removes}")


def validate_manifest(evidence_dir):
    root = pathlib.Path(evidence_dir)
    expected_gates = [
        "g0-kvm",
        "g0-probe",
        "g1-fmt",
        "g1-clippy",
        "g1-test",
        "g1-build",
        "g1-binary-size",
        "g2-build-mock-worker",
        "g2-build-mock-image",
        "g2-microvm",
        "g3-idle-synthetic",
        "g4-build-google-image",
        "g4-google-worker",
        *[f"g5-native-2-run{i}" for i in range(1, 11)],
        *[f"g6-native-6-run{i}" for i in range(1, 11)],
        "g7-idle-native-mock",
        "worker-runtime-reconciliation",
    ]
    missing = []
    failed = []
    for gate in expected_gates:
        val_file = root / f"{gate}.validation.txt"
        if not val_file.exists():
            missing.append(gate)
            continue
        text = val_file.read_text().strip()
        if not text.startswith("PASS:"):
            failed.append((gate, text.splitlines()[0] if text else "empty"))
    if missing:
        print(f"PARTIAL: manifest missing gates: {missing}")
        sys.exit(2)
    if failed:
        print(f"FAIL: manifest has non-PASS gates: {failed}")
        sys.exit(1)
    print(f"PASS: manifest complete ({len(expected_gates)}/{len(expected_gates)} gates passed)")


def main():
    if len(sys.argv) < 3:
        print("usage: qualify_validate.py <microvm|google-worker|native|resource|workers|manifest> ...", file=sys.stderr)
        sys.exit(1)
    mode = sys.argv[1]
    if mode == "microvm":
        validate_microvm(sys.argv[2])
    elif mode == "google-worker":
        validate_google_worker(sys.argv[2])
    elif mode == "native":
        validate_native(sys.argv[2], int(sys.argv[3]))
    elif mode == "resource":
        validate_resource(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7])
    elif mode == "workers":
        validate_workers(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif mode == "manifest":
        validate_manifest(sys.argv[2])
    else:
        print(f"FAIL: unknown validator mode {mode}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
