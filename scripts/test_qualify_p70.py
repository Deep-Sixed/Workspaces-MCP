#!/usr/bin/env python3
"""Synthetic-fixture regression tests for qualify_p70.sh, qualify_validate.py, and check_native.py.

Covers Review #1-#4 findings plus Residual P1-07:
  - P1-04: Global-option-aware trace-podman enforcing runtime/image/instance/workspace
    BEFORE attach, exact Codex Review #3 & #4 false-PASS cases rejected, ordered
    create->start->remove transition reconciliation, barrier bracketing.
  - P1-05: Pidfd + exact run-token cleanup & observer shutdown (no cmdline fallback),
    exact 3-tuple (cid, instance, workspace) ownership enforcement, unreadable /proc
    and deadline expiration fail closed, unmasked active-proc errors, exit-code preservation.
  - P1-07 (residual): Mandatory readelf -h/-d/-l verification rejecting empty/wrong-arch/
    (NEEDED)/INTERP transcripts and retained mock_worker re-hashing in manifest.
  - P1-08: Pre-git env sanitization, ancestor-symlink/inode-replacement rejection,
    required provenance dicts, detached worktree cleanup.
  - P2-02: Strict JSON-RPC 2.0 classification (Review #4 Cases A & B), multi-item leak
    detection, exact tool-payload validation, crash disconnect rules.
  - P2-04: Full resource metadata, monotonic windows, ns-precision zero-overlap checks,
    per-workspace accounting, scratch_cleaned enforcement.
  - P2-05: Canonical 37-gate manifest reconciliation rejecting marker-only, contradictory,
    and tampered gate-expectations.json fixtures, zero Python assert statements.
"""

import ast
import hashlib
import json
import math
import os
import pathlib
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import TimeoutError as FuturesTimeoutError

REPO = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
RUNBOOK = SCRIPTS / "qualify_p70.sh"
VALIDATOR = SCRIPTS / "qualify_validate.py"

if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import check_native  # noqa: E402
import qualify_validate as qv  # noqa: E402

CID_A = "a" * 64
CID_B = "b" * 64
CID_C = "c" * 64
CID_OWNED = "1" * 64
CID_UNREL_LABELED = "2" * 64
CID_UNREL_PLAIN = "3" * 64
CID_COLLIDE = "4" * 64
CID_LATE = "5" * 64
CID_PROBE = "6" * 64
CID_BARRIER = "7" * 64
IMG_MOCK = "sha256:" + "d" * 64
IMG_GOOGLE = "sha256:" + "e" * 64
IMG_WRONG = "sha256:" + "f" * 64
COMMIT = "0" * 40
SCRIPT_SHA = "1" * 64
VALIDATOR_SHA = "2" * 64

VALID_READELF_H = (
    "ELF Header:\n"
    "  Class:                             ELF64\n"
    "  Type:                              DYN (Position-Independent Executable file)\n"
    "  Machine:                           Advanced Micro Devices X86-64\n"
)
VALID_READELF_D = "\nThere is no dynamic section in this file.\n"
VALID_READELF_L = (
    "\nElf file type is DYN (Position-Independent Executable file)\n"
    "Program Headers:\n"
    "  Type           Offset             VirtAddr           PhysAddr\n"
    "  LOAD           0x0000000000000000 0x0000000000000000 0x0000000000000000\n"
)


def run_validator(*args, env=None):
    return subprocess.run(
        [sys.executable, str(VALIDATOR), *args],
        capture_output=True,
        text=True,
        env=env,
    )


def sha256_of(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def write_test_evidence_identity(ev_dir):
    ev = pathlib.Path(ev_dir)
    ev.mkdir(mode=0o700, exist_ok=True)
    ev.chmod(0o700)
    subdirs = {}
    for sub in ("bin", "target", "scratch"):
        sd = ev / sub
        sd.mkdir(mode=0o700, exist_ok=True)
        sd.chmod(0o700)
        sst = os.lstat(sd)
        subdirs[sub] = {"dev": sst.st_dev, "ino": sst.st_ino}
    abs_ev = os.path.abspath(str(ev))
    chain = qv.build_ancestor_chain(abs_ev)
    ev_st = os.lstat(ev)
    pst = os.lstat(ev.parent)
    ident = {
        "canonical_path": abs_ev,
        "root_path": os.path.dirname(abs_ev),
        "dev": ev_st.st_dev,
        "ino": ev_st.st_ino,
        "root_dev": pst.st_dev,
        "root_ino": pst.st_ino,
        "uid": os.getuid(),
        "ancestor_chain": chain,
        "subdirs": subdirs,
    }
    (ev / "evidence-identity.json").write_text(json.dumps(ident, indent=2) + "\n")
    return ident


def make_resource_doc(
    instance,
    workload,
    exe_bytes=3_000_000,
    exe_sha="3" * 64,
    exe_path="/evidence/bin/workspaces-mcp",
    cycles=100,
    workers_started=200,
    disc_ns=226_000_000_000,
):
    sec = 1_000_000_000
    alpha_count = workers_started // 2
    beta_count = workers_started - alpha_count
    cold_settle_start = 10 * sec
    cold_settle_end = 40 * sec
    cold_win_start = 40 * sec
    cold_win_end = 220 * sec
    post_settle_start = 410 * sec
    post_settle_end = 440 * sec
    post_win_start = 440 * sec
    post_win_end = 620 * sec
    return {
        "commit": COMMIT,
        "uncommitted_changes": False,
        "toolchain": "rustc 1.90.0",
        "platform": "Linux-test",
        "kernel": "6.6.0-test",
        "machine": "x86_64",
        "logical_cpus": 4,
        "memory_total_bytes": 8 * 1024**3,
        "podman": "podman",
        "runtime": "krun",
        "image": IMG_MOCK,
        "workload": workload,
        "instance": instance,
        "settle_seconds": 30,
        "sample_seconds": 180,
        "executable_path": exe_path,
        "executable_bytes": exe_bytes,
        "executable_sha256": exe_sha,
        "executable_within_budget": True,
        "cold": {
            "settle_started_ns": cold_settle_start,
            "settle_finished_ns": cold_settle_end,
            "settle_elapsed_seconds": 30.0,
            "window_started_ns": cold_win_start,
            "window_finished_ns": cold_win_end,
            "sample_timestamps_ns": [cold_win_start + n * sec for n in range(1, 181)],
            "sample_count": 180,
            "elapsed_seconds": 180.0,
            "cpu_delta_seconds": 0.0,
            "host_cpu_busy_percent": 1.2,
            "peak_rss_bytes": 4_000_000,
            "cpu_percent_of_one_core": 0.0,
            "within_budget": True,
        },
        "after_cycles": {
            "settle_started_ns": post_settle_start,
            "settle_finished_ns": post_settle_end,
            "settle_elapsed_seconds": 30.0,
            "window_started_ns": post_win_start,
            "window_finished_ns": post_win_end,
            "sample_timestamps_ns": [post_win_start + n * sec for n in range(1, 181)],
            "sample_count": 180,
            "elapsed_seconds": 180.0,
            "cpu_delta_seconds": 0.036,
            "host_cpu_busy_percent": 1.5,
            "peak_rss_bytes": 5_000_000,
            "cpu_percent_of_one_core": 0.02,
            "within_budget": True,
        },
        "discovery_started_ns": disc_ns - sec,
        "discovery_finished_ns": disc_ns,
        "discovery_finished_utc": "2026-12-28T00:00:00.000000Z",
        "workers_started_during_discovery": 0,
        "workers_after_discovery": 0,
        "workers_after_retirement": 0,
        "workers_after_shutdown": 0,
        "controller_exit_code": 0,
        "shutdown_duration_ms": 120.5,
        "cleanup_duration_ms": 15.0,
        "cycles": cycles,
        "cycles_completed": cycles,
        "workers_started": workers_started,
        "workers_started_by_workspace": {"alpha": alpha_count, "beta": beta_count},
        "worker_start_ms_max": 250,
        "cold_call_ms_max": 300.5,
        "provider_connections": 0 if workload == "synthetic-mock" else workers_started,
        "scratch_cleaned": True,
    }


def make_microvm_doc():
    return {
        "separate_guest_kernels": True,
        "isolated_scratch_space": True,
        "no_direct_network": True,
        "cancellation_tears_down_worker": True,
        "stalled_worker_outlives_crash": True,
        "restart_removes_leftovers": True,
        "works_after_restart": True,
        "clean_shutdown": True,
        "scratch_cleaned": True,
    }


def make_google_worker_doc():
    return {
        "checks": {
            "parallel_calendars_keep_their_own_data": True,
            "gmail_works_where_allowed": True,
            "gmail_is_refused_elsewhere": True,
            "provider_errors_reach_the_client": True,
            "one_request_per_provider_error": True,
            "one_worker_each": True,
            "clean_shutdown": True,
            "scratch_cleaned": True,
        },
        "worker_memory_limit_mib": 512,
        "peak_worker_memory_scope": "podman_state_pid_vmhwm_not_complete_microvm_cgroup_rss",
        "peak_worker_memory_bytes": [100_000_000, 110_000_000],
        "first_response_ms": [200, 220],
        "next_response_ms": [10, 12],
    }


def make_native_doc(accounts):
    return {
        "accounts": accounts,
        "checks": {
            "one_command_signs_in": True,
            "logins_are_private_and_encrypted": True,
            "first_calls_work_at_once": True,
            "logins_renew_themselves": True,
            "overlapping_calls_keep_their_own_data": True,
            "one_worker_each": True,
            "sign_in_tools_are_not_offered": True,
            "a_disabled_workspace_stops_alone": True,
            "an_account_can_join_while_others_run": True,
            "an_account_can_leave_while_others_run": True,
            "clean_shutdown": True,
            "logins_survive_a_controller_restart": True,
            "an_outage_keeps_the_login": True,
            "a_crash_leaves_no_workers": True,
            "logins_survive_a_crash": True,
            "a_revoked_account_stops_alone": True,
            "signing_in_again_restores_it": True,
            "an_always_on_worker_starts_by_itself": True,
            "only_the_others_retire": True,
            "an_always_on_worker_comes_back": True,
            "nothing_is_left_running": True,
            "logs_have_no_account_data": True,
            "only_expected_hosts": True,
            "no_anonymous_requests": True,
            "scratch_cleaned": True,
        },
        "worker_memory_limit_mib": 512,
        "peak_worker_memory_scope": "podman_state_pid_vmhwm_not_complete_microvm_cgroup_rss",
        "all_first_responses_ms": 1500,
        "controller_rss_bytes_with_all_active": 6_000_000,
        "peak_worker_memory_bytes": [120_000_000] * accounts,
        "sign_in_address_ms": [50] * accounts,
        "revoked_texts": ["Please run the login command.", "Please run the login command."],
    }


MOCK_PODMAN = r'''#!/usr/bin/env python3
import json, os, pathlib, sys, time

state_file = pathlib.Path(os.environ["MOCK_PODMAN_STATE"])
log_file = os.environ.get("MOCK_PODMAN_LOG")
fail_ps = os.environ.get("MOCK_PODMAN_FAIL_PS") == "1"
exists_exit = os.environ.get("MOCK_PODMAN_EXISTS_EXIT")
exists_sleep = float(os.environ.get("MOCK_PODMAN_EXISTS_SLEEP", "0"))
late_inject = os.environ.get("MOCK_PODMAN_LATE_INJECT") == "1"
late_flag = pathlib.Path(os.environ.get("MOCK_PODMAN_LATE_FLAG", str(state_file) + ".late"))
ps_count_file = pathlib.Path(str(state_file) + ".pscount")
fail_create = os.environ.get("MOCK_PODMAN_FAIL_CREATE") == "1"
inspect_mode = os.environ.get("MOCK_PODMAN_INSPECT_MODE", "ok")

def load():
    return json.loads(state_file.read_text())

def save(data):
    state_file.write_text(json.dumps(data, indent=2))

raw_args = sys.argv[1:]
if log_file:
    with open(log_file, "a") as fh:
        fh.write(json.dumps(raw_args) + "\n")

i = 0
while i < len(raw_args) and raw_args[i].startswith("-"):
    if "=" not in raw_args[i] and raw_args[i] in ("--runtime", "--root", "--runroot"):
        i += 2
    else:
        i += 1
args = raw_args[i:]
if not args:
    sys.exit(1)

cmd = args[0]
if cmd == "ps":
    if fail_ps:
        sys.stderr.write("mock podman ps unavailable\n")
        sys.exit(1)
    count = int(ps_count_file.read_text()) if ps_count_file.exists() else 0
    count += 1
    ps_count_file.write_text(str(count))
    if late_inject and not late_flag.exists() and count >= 3:
        late_flag.write_text("1")
        items = load()
        items.append({"id": "5" * 64, "name": "late-worker", "instance": "q12345678-g2", "workspace": "alpha", "image": "sha256:" + "d" * 64, "oci_runtime": "krun"})
        save(items)
    filt = None
    for idx, a in enumerate(args):
        if a == "--filter" and idx + 1 < len(args):
            filt = args[idx + 1]
        elif a.startswith("--filter="):
            filt = a.split("=", 1)[1]
    quiet = "--quiet" in args
    no_trunc = "--no-trunc" in args
    is_json = False
    for idx, a in enumerate(args):
        if a == "--format" and idx + 1 < len(args) and args[idx + 1] == "json":
            is_json = True
        elif a == "--format=json":
            is_json = True
    is_final_ps = (not quiet) and (is_json or ("{{.Labels}}" in " ".join(args)))
    if is_final_ps:
        final_sleep = float(os.environ.get("MOCK_PODMAN_FINAL_PS_SLEEP", "0"))
        if final_sleep > 0:
            time.sleep(final_sleep)
        if os.environ.get("MOCK_PODMAN_FAIL_FINAL_PS") == "1":
            sys.stderr.write("mock final podman ps unavailable\n")
            sys.exit(1)
        raw_override = os.environ.get("MOCK_PODMAN_FINAL_PS_RAW")
        if raw_override is not None:
            sys.stdout.write(raw_override)
            sys.exit(0)
    rows = []
    for c in load():
        if filt and filt.startswith("label=io.workspaces-mcp.instance="):
            want = filt.split("=", 2)[2]
            if c.get("instance") != want:
                continue
        out_id = c["id"] if no_trunc else c["id"][:12]
        if quiet:
            print(out_id)
        elif is_json:
            labels = {}
            if c.get("instance"):
                labels["io.workspaces-mcp.instance"] = c["instance"]
            if c.get("workspace"):
                labels["io.workspaces-mcp.workspace"] = c["workspace"]
            rows.append({"Id": out_id, "Names": [c["name"]], "Labels": labels})
        else:
            print(f"{out_id} {c['name']} io.workspaces-mcp.instance={c.get('instance', '')}")
    if is_json and not quiet:
        extra_obj = os.environ.get("MOCK_PODMAN_FINAL_PS_EXTRA_OBJ", "")
        if extra_obj:
            rows.append(json.loads(extra_obj))
        print(json.dumps(rows))
        sys.exit(0)
    final_extra = os.environ.get("MOCK_PODMAN_FINAL_PS_EXTRA", "")
    if final_extra and is_final_ps:
        print(final_extra)
    sys.exit(0)

if cmd == "container" and len(args) >= 3 and args[1] == "exists":
    if exists_sleep:
        time.sleep(exists_sleep)
    if exists_exit is not None:
        sys.exit(int(exists_exit))
    target = args[2]
    sys.exit(0 if any(c["id"] == target or c["name"] == target for c in load()) else 1)

if cmd == "inspect":
    target = args[-1]
    if inspect_mode == "fail":
        sys.stderr.write("inspect boom\n")
        sys.exit(1)
    for c in load():
        if c["id"] == target or c["name"] == target:
            obj = {
                "Id": c["id"],
                "Name": "/" + c["name"],
                "Image": "f" * 64 if inspect_mode == "wrong_image" else c.get("image", "d" * 64),
                "OCIRuntime": "" if inspect_mode == "no_runtime" else ("crun" if inspect_mode == "wrong_runtime" else c.get("oci_runtime", "krun")),
                "Config": {
                    "Labels": {
                        "io.workspaces-mcp.instance": "foreign-inst" if inspect_mode == "wrong_inst" else c.get("instance", ""),
                        "io.workspaces-mcp.workspace": "bogus-ws" if inspect_mode == "wrong_ws" else c.get("workspace", ""),
                    }
                },
            }
            print(json.dumps([obj]))
            sys.exit(0)
    sys.exit(1)

if cmd == "create":
    if fail_create:
        sys.stderr.write("create failed\n")
        sys.exit(125)
    cid = "a" * 64
    name = "worker"
    inst = ""
    ws = ""
    for a in args:
        if a.startswith("--name="):
            name = a.split("=", 1)[1]
        elif a.startswith("--label=io.workspaces-mcp.instance="):
            inst = a.split("=", 2)[2]
        elif a.startswith("--label=io.workspaces-mcp.workspace="):
            ws = a.split("=", 2)[2]
    items = load()
    items.append({"id": cid, "name": name, "instance": inst, "workspace": ws, "image": "d" * 64, "oci_runtime": "krun"})
    save(items)
    print(cid)
    sys.exit(0)

if cmd == "start":
    print("started:" + args[-1])
    sys.exit(0)

if cmd == "rm":
    target = args[-1]
    items = load()
    new_items = [c for c in items if c["id"] != target and c["name"] != target]
    if len(new_items) == len(items):
        sys.exit(1)
    save(new_items)
    print(target)
    sys.exit(0)

sys.exit(0)
'''


class WorkerTracingTests(unittest.TestCase):
    def _trace_env(self, state, reg, owned, allowed, log=None, extra=None):
        env = {
            **os.environ,
            "MOCK_PODMAN_STATE": str(state),
            "WSMCP_WORKER_REGISTRY": str(reg),
            "WSMCP_OWNED_CONTAINERS": str(owned),
            "WSMCP_ALLOWED_INSTANCES": str(allowed),
            "WSMCP_EXPECTED_RUNTIME": "krun",
            "WSMCP_EXPECTED_IMAGE": IMG_MOCK,
            "WSMCP_EXPECTED_INSTANCE": "q12345678-g2",
            "WSMCP_ALLOWED_WORKSPACES": "alpha,beta",
            "WSMCP_CURRENT_GATE": "g2",
            "WSMCP_CURRENT_REP": "1",
        }
        if log is not None:
            env["MOCK_PODMAN_LOG"] = str(log)
        if extra:
            env.update(extra)
        return env

    def test_parse_controller_global_option_ordering(self):
        g, sub, rest = qv.parse_podman_global_and_subcmd([
            "--runtime=krun", "run", "--rm", "--interactive", "--pull=never",
            "--name=wsmcp-alpha", IMG_MOCK,
        ])
        self.assertEqual(g, ["--runtime=krun"])
        self.assertEqual(sub, "run")
        self.assertEqual(rest[0], "--rm")

    def test_trace_podman_two_step_with_controller_args(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = root / "state.json"
            state.write_text("[]")
            log = root / "podman.log"
            reg = root / "worker-registry.jsonl"
            owned = root / "owned-containers.txt"
            allowed = root / "allowed.txt"
            allowed.write_text("q12345678-g2\n")
            env = self._trace_env(state, reg, owned, allowed, log=log, extra={"WSMCP_REAL_PODMAN": str(mock_podman)})
            res = run_validator(
                "trace-podman", "--runtime=krun", "run", "--rm", "--interactive", "--pull=never",
                "--name=wsmcp-alpha", "--label=io.workspaces-mcp.instance=q12345678-g2",
                "--label=io.workspaces-mcp.workspace=alpha", IMG_MOCK,
                env=env,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual([c[1] for c in calls], ["create", "inspect", "start"])
            self.assertEqual(owned.read_text().strip(), f"{CID_A} q12345678-g2 alpha")
            rec = json.loads(reg.read_text().strip())
            self.assertIn("create_started_ns", rec)
            self.assertLessEqual(rec["create_started_ns"], rec["ts_ns"])

    def test_trace_podman_rejects_mismatched_expectations_before_start(self):
        for mode, env_extra, want_action in (
            ("create_fail", {"MOCK_PODMAN_FAIL_CREATE": "1"}, "create_failed"),
            ("inspect_fail", {"MOCK_PODMAN_INSPECT_MODE": "fail"}, "inspect_failed"),
            ("no_runtime", {"MOCK_PODMAN_INSPECT_MODE": "no_runtime"}, "inspect_failed"),
            ("wrong_runtime", {"MOCK_PODMAN_INSPECT_MODE": "wrong_runtime"}, "inspect_failed"),
            ("wrong_image", {"MOCK_PODMAN_INSPECT_MODE": "wrong_image"}, "inspect_failed"),
            ("wrong_inst", {"MOCK_PODMAN_INSPECT_MODE": "wrong_inst"}, "inspect_failed"),
            ("wrong_ws", {"MOCK_PODMAN_INSPECT_MODE": "wrong_ws"}, "inspect_failed"),
        ):
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                mock_podman = root / "mock-podman"
                mock_podman.write_text(MOCK_PODMAN)
                mock_podman.chmod(0o700)
                state = root / "state.json"
                state.write_text("[]")
                log = root / "podman.log"
                reg = root / "worker-registry.jsonl"
                owned = root / "owned-containers.txt"
                allowed = root / "allowed.txt"
                allowed.write_text("q12345678-g2\n")
                env = self._trace_env(state, reg, owned, allowed, log=log, extra={"WSMCP_REAL_PODMAN": str(mock_podman), **env_extra})
                res = run_validator(
                    "trace-podman", "--runtime=krun", "run", "--rm", "--interactive",
                    "--name=colliding-name", "--label=io.workspaces-mcp.instance=q12345678-g2",
                    "--label=io.workspaces-mcp.workspace=alpha", IMG_MOCK,
                    env=env,
                )
                self.assertNotEqual(res.returncode, 0, mode)
                self.assertFalse(owned.exists() and owned.read_text().strip(), mode)
                calls = [json.loads(ln) for ln in log.read_text().splitlines()]
                self.assertNotIn("start", [c[1] for c in calls if len(c) > 1], mode)
                rec = json.loads(reg.read_text().strip())
                self.assertEqual(rec["action"], want_action, mode)

    def _base_expectations(self):
        return {
            "expected_runtime": "krun",
            "allowed_instances": ["q12345678-g2"],
            "probe_instances": ["q12345678-probe", "q12345678-barrier"],
            "probe_container_ids": [CID_PROBE, CID_BARRIER],
            "gates": {
                "g2-microvm": {
                    "gate": "g2",
                    "repetition": "1",
                    "image_id": IMG_MOCK,
                    "instance": "q12345678-g2",
                    "min_workers": 1,
                    "allowed_workspaces": ["alpha", "beta"],
                    "resource_report": None,
                }
            },
        }

    def _good_worker_fixtures(self, root):
        exp = root / "exp.json"
        exp.write_text(json.dumps(self._base_expectations()))
        reg = root / "reg.jsonl"
        ev = root / "ev.jsonl"
        good_reg = {
            "action": "created",
            "create_started_ns": 1_900_000,
            "ts_ns": 2_000_000,
            "container_id": CID_A,
            "image_id": IMG_MOCK,
            "oci_runtime": "krun",
            "instance": "q12345678-g2",
            "workspace": "alpha",
            "gate": "g2",
            "repetition": "1",
        }
        good_evs = [
            {"ID": CID_PROBE, "Status": "create", "TimeNano": 1_000_000, "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}},
            {"ID": CID_PROBE, "Status": "start", "TimeNano": 1_000_100, "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}},
            {"ID": CID_PROBE, "Status": "remove", "TimeNano": 1_000_200, "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}},
            {"ID": CID_A, "Status": "create", "TimeNano": 2_000_000, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2", "io.workspaces-mcp.workspace": "alpha"}},
            {"ID": CID_A, "Status": "start", "TimeNano": 2_000_100, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2", "io.workspaces-mcp.workspace": "alpha"}},
            {"ID": CID_A, "Status": "die", "TimeNano": 2_000_150},
            {"ID": CID_A, "Status": "remove", "TimeNano": 2_000_200},
            {"ID": CID_BARRIER, "Status": "create", "TimeNano": 3_000_000, "Attributes": {"io.workspaces-mcp.instance": "q12345678-barrier"}},
            {"ID": CID_BARRIER, "Status": "start", "TimeNano": 3_000_100, "Attributes": {"io.workspaces-mcp.instance": "q12345678-barrier"}},
            {"ID": CID_BARRIER, "Status": "remove", "TimeNano": 3_000_200, "Attributes": {"io.workspaces-mcp.instance": "q12345678-barrier"}},
        ]
        reg.write_text(json.dumps(good_reg) + "\n")
        ev.write_text("\n".join(json.dumps(e) for e in good_evs) + "\n")
        return exp, reg, ev, good_reg, good_evs

    def test_review4_p104_ordered_lifecycle_false_pass_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            exp, reg, ev, _, good_evs = self._good_worker_fixtures(root)
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 0)

            probe_head = good_evs[:3]
            barrier_tail = good_evs[-3:]
            # Exact Codex Review #4 false PASS sequence: remove start create create start remove unknown
            bad_seq = [{"ID": CID_A, "Status": s} for s in ("remove", "start", "create", "create", "start", "remove", "unknown")]
            ev.write_text("\n".join(json.dumps(e) for e in [*probe_head, *bad_seq, *barrier_tail]) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Same-ID event carrying foreign instance label
            foreign_ev = [*good_evs[:5], {"ID": CID_A, "Status": "die", "Attributes": {"io.workspaces-mcp.instance": "foreign-inst"}}, *good_evs[6:]]
            ev.write_text("\n".join(json.dumps(e) for e in foreign_ev) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Empty event object {}
            ev.write_text("\n".join(json.dumps(e) for e in [*good_evs, {}]) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Reversed start before create
            reversed_evs = [*probe_head, good_evs[4], good_evs[3], good_evs[6], *barrier_tail]
            ev.write_text("\n".join(json.dumps(e) for e in reversed_evs) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Unknown status between start and remove
            unknown_ev = [*good_evs[:5], {"ID": CID_A, "Status": "mystery"}, *good_evs[6:]]
            ev.write_text("\n".join(json.dumps(e) for e in unknown_ev) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Probe barrier not bracketing worker (worker before probe remove)
            unbracketed = [good_evs[3], good_evs[4], *probe_head, good_evs[6], *barrier_tail]
            ev.write_text("\n".join(json.dumps(e) for e in unbracketed) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Exact Codex Review #3 Case #1 (CID_A traced, B/C events)
            ev.write_text("\n".join(json.dumps(e) for e in [
                *probe_head,
                {"ID": CID_B, "Status": "create", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}},
                {"ID": CID_C, "Status": "remove", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}},
                *barrier_tail,
            ]) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)


class CleanupSafetyTests(unittest.TestCase):
    def _base_containers(self):
        return [
            {"id": CID_UNREL_LABELED, "name": "prod-worker", "instance": "unrelated-prod", "workspace": "prod"},
            {"id": CID_UNREL_PLAIN, "name": "other-app", "instance": "", "workspace": ""},
            {"id": CID_COLLIDE, "name": "wsmcp-q12345678-g2-collide", "instance": "unrelated-owner", "workspace": "other"},
            {"id": CID_OWNED, "name": "wsmcp-q12345678-g2-a", "instance": "q12345678-g2", "workspace": "alpha"},
        ]

    def _run_cleanup(self, containers, extra_env=None, owned_lines=None, aux_instances=None, active_procs=None, token="tok-abc123"):
        with tempfile.TemporaryDirectory(prefix="wsmcp-cleanup-") as td:
            root = pathlib.Path(td)
            ev = root / "evidence"
            write_test_evidence_identity(ev)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = root / "state.json"
            state.write_text(json.dumps(containers))
            (ev / "owned-instances.txt").write_text("q12345678-g2\n")
            (ev / "auxiliary-instances.txt").write_text("\n".join(aux_instances or []) + ("\n" if aux_instances else ""))
            (ev / "owned-containers.txt").write_text("\n".join(owned_lines or []) + ("\n" if owned_lines else ""))
            (ev / "active-procs.jsonl").write_text("\n".join(json.dumps(p) for p in (active_procs or [])) + ("\n" if active_procs else ""))
            ev_pid_file = ev / "events-pid.txt"
            ev_pid_file.write_text("")
            env = {
                **os.environ,
                "MOCK_PODMAN_STATE": str(state),
                "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                **(extra_env or {}),
            }
            res = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(ev / "nonexistent-wt"),
                "q12345678", token, str(os.getpid()), str(ev_pid_file),
                env=env,
            )
            doc = json.loads((ev / "cleanup-status.json").read_text())
            remaining = json.loads(state.read_text())
            return res.returncode, doc, remaining

    def test_review4_p105_tokenless_observer_never_signaled(self):
        # Launch a tokenless process whose cmdline contains "podman".
        tokenless = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)", "podman-sim"],
            env={k: v for k, v in os.environ.items() if k != "WSMCP_QUAL_RUN_TOKEN"},
        )
        try:
            start = qv.read_proc_stat(tokenless.pid)[1]
            with tempfile.TemporaryDirectory() as td:
                ev = pathlib.Path(td)
                ev_pid_file = ev / "events-pid.txt"
                ev_pid_file.write_text(f"{tokenless.pid} {start}\n")
                stop_json = ev / "stop.json"
                rc = qv.cmd_stop_observer(str(ev_pid_file), str(stop_json), "tok-different")
                self.assertNotEqual(rc, 0)
                self.assertIsNone(tokenless.poll(), "tokenless observer must NOT be signaled by stop-observer")
                stop_doc = json.loads(stop_json.read_text())
                self.assertEqual(stop_doc["verification"], "no_token")

                rc2, c_doc, _ = self._run_cleanup(
                    self._base_containers(),
                    active_procs=[{"pid": tokenless.pid, "starttime": start, "role": "events"}],
                    token="tok-different",
                )
                self.assertEqual(rc2, 0)
                self.assertIsNone(tokenless.poll(), "tokenless observer must NOT be signaled by cleanup")
                self.assertGreaterEqual(c_doc["stale_or_recycled_pids_skipped"], 1)
        finally:
            tokenless.terminate()
            tokenless.wait(5)

    def test_review4_p105_registered_cid_with_other_run_instance_refused(self):
        # Container CID_OWNED is registered under q12345678-g2 alpha, but inspect returns q12345678-g3 alpha.
        containers = [
            {"id": CID_OWNED, "name": "moved", "instance": "q12345678-g3", "workspace": "alpha"},
            {"id": CID_UNREL_PLAIN, "name": "other", "instance": "", "workspace": ""},
        ]
        rc, doc, remaining = self._run_cleanup(
            containers,
            owned_lines=[f"{CID_OWNED} q12345678-g2 alpha"],
            aux_instances=["q12345678-g3"],
        )
        self.assertNotEqual(rc, 0)
        self.assertEqual(doc["status"], "FAIL")
        self.assertGreaterEqual(doc["ownership_mismatches_count"], 1)
        self.assertEqual({c["id"] for c in remaining}, {CID_OWNED, CID_UNREL_PLAIN})

    def test_review4_p105_unreadable_proc_and_deadline_expiration_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-unread-") as td:
            root = pathlib.Path(td)
            ev = root / "evidence"
            write_test_evidence_identity(ev)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = root / "state.json"
            state.write_text(json.dumps(self._base_containers()))
            (ev / "owned-instances.txt").write_text("q12345678-g2\n")
            (ev / "auxiliary-instances.txt").write_text("")
            (ev / "owned-containers.txt").write_text(f"{CID_OWNED} q12345678-g2 alpha\n")
            (ev / "active-procs.jsonl").write_text("")
            (ev / "events-pid.txt").write_text("")
            orig_env = qv._read_proc_environ_token_strict
            old_state = os.environ.get("MOCK_PODMAN_STATE")
            old_stab = os.environ.get("WSMCP_CLEANUP_STABILITY_SEC")
            os.environ["MOCK_PODMAN_STATE"] = str(state)
            os.environ["WSMCP_CLEANUP_STABILITY_SEC"] = "0.05"
            # Deterministic: supply our own live same-UID non-ancestor candidate so the
            # fail-closed sweep has something to classify even in an isolated PID namespace.
            candidate = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            qv._read_proc_environ_token_strict = lambda _pid, _tok: ("unreadable", None)
            try:
                rc = qv.cmd_cleanup(
                    str(ev), str(mock_podman), str(REPO), str(ev / "no-wt"),
                    "q12345678", "tok-unread", str(os.getpid()), str(ev / "events-pid.txt"),
                )
            finally:
                qv._read_proc_environ_token_strict = orig_env
                candidate.kill()
                candidate.wait(timeout=5)
                if old_state is None:
                    os.environ.pop("MOCK_PODMAN_STATE", None)
                else:
                    os.environ["MOCK_PODMAN_STATE"] = old_state
                if old_stab is None:
                    os.environ.pop("WSMCP_CLEANUP_STABILITY_SEC", None)
                else:
                    os.environ["WSMCP_CLEANUP_STABILITY_SEC"] = old_stab
            doc = json.loads((ev / "cleanup-status.json").read_text())
            self.assertNotEqual(rc, 0)
            self.assertGreaterEqual(doc["unreadable_proc_metadata_count"], 1)
            self.assertEqual(doc["status"], "FAIL")

        # Deadline expiration
        rc_dl, doc_dl, _ = self._run_cleanup(
            self._base_containers(),
            extra_env={"WSMCP_CLEANUP_DEADLINE_SEC": "0.5", "MOCK_PODMAN_EXISTS_SLEEP": "0.8"},
            owned_lines=[f"{CID_OWNED} q12345678-g2 alpha"],
        )
        self.assertNotEqual(rc_dl, 0)
        self.assertTrue(doc_dl["cleanup_timed_out"])
        self.assertEqual(doc_dl["status"], "FAIL")

    def test_review4_p105_observer_ignoring_sigterm_fails(self):
        token = f"tok-stubborn-{os.getpid()}-{time.time_ns()}"
        with tempfile.TemporaryDirectory(prefix="wsmcp-stubborn-") as td:
            ready = pathlib.Path(td) / "ready"
            stubborn = subprocess.Popen(
                [
                    sys.executable, "-c",
                    f"import pathlib, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    f"pathlib.Path({str(ready)!r}).write_text('1'); time.sleep(60)",
                ],
                env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": token},
            )
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                start = qv.read_proc_stat(stubborn.pid)[1]
                ev_pid_file = pathlib.Path(td) / "events-pid.txt"
                ev_pid_file.write_text(f"{stubborn.pid} {start}\n")
                stop_json = pathlib.Path(td) / "stop.json"
                rc = qv.cmd_stop_observer(str(ev_pid_file), str(stop_json), token)
                self.assertNotEqual(rc, 0)
                doc = json.loads(stop_json.read_text())
                self.assertEqual(doc["stop_signal"], "SIGKILL")
                self.assertEqual(doc["remaining_alive"], 0)
                stubborn.wait(timeout=5)
            finally:
                if stubborn.poll() is None:
                    stubborn.kill()
                    stubborn.wait(5)

    def test_sigterm_failure_timeout_and_success_preserve_exit_codes(self):
        for scenario, want_rc in (("success", 0), ("failure", 7), ("timeout", 124), ("sigterm", 143)):
            with tempfile.TemporaryDirectory(prefix=f"wsmcp-trap-{scenario}-") as td:
                root = pathlib.Path(td)
                ev = root / "evidence"
                write_test_evidence_identity(ev)
                mock_podman = root / "mock-podman"
                mock_podman.write_text(MOCK_PODMAN)
                mock_podman.chmod(0o700)
                state = root / "state.json"
                state.write_text(json.dumps(self._base_containers()))
                (ev / "owned-instances.txt").write_text("q12345678-g2\n")
                (ev / "auxiliary-instances.txt").write_text("")
                (ev / "owned-containers.txt").write_text("")
                (ev / "active-procs.jsonl").write_text("")
                (ev / "events-pid.txt").write_text("")
                token = f"tok-trap-{scenario}-{time.time_ns()}"
                driver = root / "driver.sh"
                action = {
                    "success": "exit 0",
                    "failure": "exit 7",
                    "timeout": "timeout 1 sleep 10",
                    "sigterm": f"sleep 30 &\necho ready > '{root}/ready'\nwait $!",
                }[scenario]
                driver.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
export WSMCP_QUAL_RUN_TOKEN="{token}"
VALIDATOR_BIN="{VALIDATOR}"
EVIDENCE_DIR="{ev}"
REAL_PODMAN="{mock_podman}"
REPO_ROOT="{REPO}"
WORKTREE="{ev}/nonexistent-wt"
RUN_ID="q12345678"
RUN_TOKEN="{token}"
EVENTS_PID_FILE="{ev}/events-pid.txt"
CLEANUP_RAN=0
run_owned_cleanup() {{
  python3 "$VALIDATOR_BIN" cleanup "$EVIDENCE_DIR" "$REAL_PODMAN" "$REPO_ROOT" "$WORKTREE" "$RUN_ID" "$RUN_TOKEN" "$$" "$EVENTS_PID_FILE"
}}
cleanup_trap() {{
  local orig_rc=$?
  [ "$CLEANUP_RAN" -eq 1 ] && exit "$orig_rc"
  CLEANUP_RAN=1
  set +e
  local c_rc=0
  run_owned_cleanup || c_rc=$?
  [ "$orig_rc" -ne 0 ] && exit "$orig_rc"
  exit "$c_rc"
}}
trap cleanup_trap EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
{action}
""")
                driver.chmod(0o700)
                env = {**os.environ, "MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05"}
                if scenario == "sigterm":
                    proc = subprocess.Popen([str(driver)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    deadline = time.monotonic() + 5
                    while not (root / "ready").exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    proc.send_signal(signal.SIGTERM)
                    proc.communicate(timeout=10)
                    rc = proc.returncode
                else:
                    res = subprocess.run([str(driver)], env=env, capture_output=True, text=True, timeout=15)
                    rc = res.returncode
                self.assertEqual(rc, want_rc, scenario)
                doc = json.loads((ev / "cleanup-status.json").read_text())
                self.assertEqual(doc["status"], "PASS", scenario)
                remaining = json.loads(state.read_text())
                self.assertEqual({c["id"] for c in remaining}, {CID_UNREL_LABELED, CID_UNREL_PLAIN, CID_COLLIDE})

    def test_review4_p105_active_proc_failure_not_masked(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # Point ACTIVE_PROCS to a directory so active-proc-add fails.
            bad_active = root / "active-is-dir"
            bad_active.mkdir()
            driver = root / "rig.sh"
            driver.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
VALIDATOR_BIN="{VALIDATOR}"
ACTIVE_PROCS="{bad_active}"
run_in_group() {{
  local limit_sec="$1"; shift
  local out="$1"; shift
  local err="$1"; shift
  local rc_file="$1"; shift
  local rc=0
  setsid timeout --signal=TERM --kill-after=30 "$limit_sec" "$@" >"$out" 2>"$err" &
  local pid=$!
  if ! python3 "$VALIDATOR_BIN" active-proc-add "$ACTIVE_PROCS" "$pid" "gate"; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    exit 125
  fi
  wait "$pid" || rc=$?
  if ! python3 "$VALIDATOR_BIN" active-proc-remove "$ACTIVE_PROCS" "$pid"; then
    exit 125
  fi
  echo "$rc" >"$rc_file"
}}
run_in_group 10 "{root}/out" "{root}/err" "{root}/rc" true
""")
            driver.chmod(0o700)
            res = subprocess.run([str(driver)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 125, res.stderr)

    def test_colliding_unrelated_container_and_two_tuple_entry_refused(self):
        rc, doc, remaining = self._run_cleanup(
            self._base_containers(),
            owned_lines=[
                f"{CID_OWNED} q12345678-g2 alpha",
                f"{CID_COLLIDE} q12345678-g2",  # invalid 2-tuple
                f"{CID_COLLIDE} q12345678-g2 other",  # inspect reveals unrelated-owner!
            ],
        )
        self.assertNotEqual(rc, 0)
        self.assertEqual(doc["status"], "FAIL")
        self.assertGreaterEqual(doc["ownership_mismatches_count"], 2)
        self.assertEqual({c["id"] for c in remaining}, {CID_UNREL_LABELED, CID_UNREL_PLAIN, CID_COLLIDE})

    def test_separate_pgid_descendant_with_token_terminated(self):
        token = f"tok-desc-{os.getpid()}-{time.time_ns()}"
        desc = subprocess.Popen(
            [sys.executable, "-c", "import os, time; os.setpgrp(); time.sleep(30)"],
            env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": token},
        )
        unrelated = subprocess.Popen(["sleep", "30"])
        try:
            time.sleep(0.15)
            rc, doc, _ = self._run_cleanup(self._base_containers(), token=token)
            self.assertEqual(rc, 0, doc)
            self.assertEqual(doc["status"], "PASS")
            self.assertEqual(doc["remaining_owned_pids_count"], 0)
            self.assertGreaterEqual(doc["terminated_owned_pids_count"], 1)
            self.assertIsNotNone(desc.wait(timeout=3))
            self.assertIsNone(unrelated.poll())
        finally:
            for p in (desc, unrelated):
                if p.poll() is None:
                    p.terminate()
                    p.wait(5)

    def test_late_container_creation_and_inventory_errors_fail_closed(self):
        rc_late, doc_late, _ = self._run_cleanup(self._base_containers(), extra_env={"MOCK_PODMAN_LATE_INJECT": "1"})
        self.assertNotEqual(rc_late, 0)
        self.assertGreaterEqual(doc_late["late_containers_detected_count"], 1)

        for label, extra, want_len in (
            ("ps_fail", {"MOCK_PODMAN_FAIL_PS": "1"}, 3),
            ("exists_err", {"MOCK_PODMAN_EXISTS_EXIT": "2"}, 4),
        ):
            rc, doc, remaining = self._run_cleanup(
                self._base_containers(),
                owned_lines=[f"{CID_OWNED} q12345678-g2 alpha"],
                extra_env=extra,
            )
            self.assertNotEqual(rc, 0, label)
            self.assertEqual(doc["inventory_status"], "UNAVAILABLE", label)
            self.assertEqual(len(remaining), want_len, label)


class BootstrapProvenanceAndElfTests(unittest.TestCase):
    def test_bash_syntax_and_zero_python_asserts(self):
        res = subprocess.run(["bash", "-n", str(RUNBOOK)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        tree = ast.parse(VALIDATOR.read_text(), filename=str(VALIDATOR))
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.Assert, "found assert in qualify_validate.py")
        mtree = ast.parse((SCRIPTS / "measure_idle.py").read_text(), filename="measure_idle.py")
        for node in ast.walk(mtree):
            self.assertNotIsInstance(node, ast.Assert, "found assert in measure_idle.py")
        runbook_text = RUNBOOK.read_text()
        blocks = re.findall(r"<<'PY'[^\n]*\n(.*?)\nPY", runbook_text, flags=re.S)
        self.assertGreaterEqual(len(blocks), 7)
        for idx, block in enumerate(blocks, 1):
            bt = ast.parse(block, filename=f"qualify_p70.sh:block{idx}")
            for node in ast.walk(bt):
                self.assertNotIsInstance(node, ast.Assert, f"found assert in runbook block {idx}")
        # S4: inline `python3 -c '...'` snippets are scanned too (bash single quotes cannot nest).
        inline = re.findall(r"python3\s+(?:-[A-Za-z]+\s+)*-c\s+'([^']*)'", runbook_text)
        self.assertGreaterEqual(len(inline), 5)
        self.assertTrue(any("retained_sha256" in snip for snip in inline), "retain-bin inline snippet not scanned")
        for idx, snip in enumerate(inline, 1):
            it = ast.parse(snip, filename=f"qualify_p70.sh:inline{idx}")
            for node in ast.walk(it):
                self.assertNotIsInstance(node, ast.Assert, f"found assert in runbook inline python3 -c snippet {idx}")
        self.assertNotRegex(runbook_text, r"(?m)^\s*assert\b")
        self.assertRegex(runbook_text, r"(?m)^unset PYTHONOPTIMIZE\b")

    def test_review4_p108_ancestor_symlink_and_permissive_evidence_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_parent = root / "real_parent"
            real_parent.mkdir(mode=0o700)
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(real_parent)
            # Ancestor symlink traversal must be rejected even though leaf does not yet exist!
            res = run_validator("prepare-evidence-dir", str(sym_parent / "ev-root"), str(REPO), "run1")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("symlink", res.stderr.lower())

            open_dir = root / "open"
            open_dir.mkdir(mode=0o777)
            open_dir.chmod(0o777)
            res2 = run_validator("prepare-evidence-dir", str(open_dir), str(REPO), "run1")
            self.assertNotEqual(res2.returncode, 0)

            good_root = root / "good"
            good_root.mkdir(mode=0o700)
            res3 = run_validator("prepare-evidence-dir", str(good_root), str(REPO), "run1")
            self.assertEqual(res3.returncode, 0, res3.stderr)
            created = pathlib.Path(res3.stdout.strip())
            self.assertTrue((created / "evidence-identity.json").is_file())
            self.assertTrue((created / "scratch").is_dir())

    def test_review4_residual_p107_elf_transcripts_hardening(self):
        ok, _, meta = qv.parse_and_check_elf_transcripts(VALID_READELF_H, VALID_READELF_D, VALID_READELF_L)
        self.assertTrue(ok)
        self.assertEqual(meta["elf_type"], "DYN")

        # Empty transcripts must fail
        for h, d, l in (("", VALID_READELF_D, VALID_READELF_L), (VALID_READELF_H, "", VALID_READELF_L), (VALID_READELF_H, VALID_READELF_D, "")):
            self.assertFalse(qv.parse_and_check_elf_transcripts(h, d, l)[0])

        # Wrong architecture / class / type must fail
        self.assertFalse(qv.parse_and_check_elf_transcripts(VALID_READELF_H.replace("X86-64", "AArch64"), VALID_READELF_D, VALID_READELF_L)[0])
        self.assertFalse(qv.parse_and_check_elf_transcripts(VALID_READELF_H.replace("ELF64", "ELF32"), VALID_READELF_D, VALID_READELF_L)[0])
        self.assertFalse(qv.parse_and_check_elf_transcripts(VALID_READELF_H.replace("DYN", "REL"), VALID_READELF_D, VALID_READELF_L)[0])

        # NEEDED and INTERP must fail
        self.assertFalse(qv.parse_and_check_elf_transcripts(VALID_READELF_H, "Dynamic section at offset 0x10\n (NEEDED) libc.so.6\n", VALID_READELF_L)[0])
        self.assertFalse(qv.parse_and_check_elf_transcripts(VALID_READELF_H, VALID_READELF_D, VALID_READELF_L + "  INTERP 0x200\n")[0])

        # CLI verify-elf end-to-end with mock readelf
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fake_bin = root / "mock_worker"
            fake_bin.write_bytes(b"fake-elf")
            fake_readelf = root / "readelf"
            fake_readelf.write_text(
                "#!/usr/bin/env bash\n"
                "case \"$1\" in\n"
                f"  -h) cat <<'EOF'\n{VALID_READELF_H}EOF\n;;\n"
                f"  -d) cat <<'EOF'\n{VALID_READELF_D}EOF\n;;\n"
                f"  -l) cat <<'EOF'\n{VALID_READELF_L}EOF\n;;\n"
                "esac\n"
            )
            fake_readelf.chmod(0o700)
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}"}
            res = run_validator(
                "verify-elf", str(fake_bin),
                str(root / "h"), str(root / "d"), str(root / "l"), str(root / "out.json"),
                env=env,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_pinned_worktree_mismatch_cleans_up(self):
        old_sha_res = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "--verify", "c91696d^{commit}"],
            capture_output=True, text=True,
        )
        if old_sha_res.returncode != 0:
            self.skipTest("commit c91696d not present in clone")
        old_sha = old_sha_res.stdout.strip()
        s_sha = sha256_of(RUNBOOK)
        v_sha = sha256_of(VALIDATOR)
        with tempfile.TemporaryDirectory(prefix="wsmcp-pin-test-") as td:
            root = pathlib.Path(td)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = root / "state.json"
            state.write_text("[]")
            before_wt = subprocess.run(
                ["git", "-C", str(REPO), "worktree", "list", "--porcelain"],
                capture_output=True, text=True, check=True,
            ).stdout
            res = subprocess.run(
                [
                    str(RUNBOOK), "--sha", old_sha,
                    "--expected-script-sha256", s_sha,
                    "--expected-validator-sha256", v_sha,
                    "--evidence-root", "rel-ev",
                ],
                cwd=str(root),
                env={
                    **os.environ,
                    "PODMAN_BIN": str(mock_podman),
                    "MOCK_PODMAN_STATE": str(state),
                    "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                },
                capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("worktree qualify_p70.sh SHA-256", res.stderr)
            after_wt = subprocess.run(
                ["git", "-C", str(REPO), "worktree", "list", "--porcelain"],
                capture_output=True, text=True, check=True,
            ).stdout
            self.assertEqual(after_wt, before_wt)


class NativeOutcomeAndIsolationTests(unittest.TestCase):
    def test_review4_p202_cases_a_and_b_and_strict_rpc(self):
        all_accts = ["account-1", "account-2", "account-10"]
        # Case A: jsonrpc 1.0, wrong id 99, string "true" isError
        case_a = json.dumps({
            "jsonrpc": "1.0",
            "id": 99,
            "result": {"isError": "true", "content": [{"text": "account-1@example.test"}]},
        })
        self.assertEqual(check_native.classify_line(case_a, expected_id=2).kind, "malformed")
        self.assertEqual(check_native.classify_line(case_a).kind, "malformed")

        # Case B: multi-item content where second item leaks account-2
        case_b = json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [
                    {"text": '[{"id":"account-1@example.test"}]'},
                    {"text": "leaked account-2@example.test"},
                ]
            },
        })
        out_b = check_native.classify_line(case_b, expected_id=2)
        self.assertEqual(out_b.kind, "ok")
        self.assertEqual(
            check_native.matches_positive_identity("account-1", all_accts, "account-1@example.test", out_b, tool_name="calendar_list"),
            (False, ["account-2"]),
        )

        # Extra top-level key, bool id, result+error
        self.assertEqual(check_native.classify_line('{"jsonrpc":"2.0","id":2,"extra":1,"result":{"content":[{"text":"ok"}]}}', 2).kind, "malformed")
        self.assertEqual(check_native.classify_line('{"jsonrpc":"2.0","id":true,"result":{"content":[{"text":"ok"}]}}', 1).kind, "malformed")
        self.assertEqual(check_native.classify_line('{"jsonrpc":"2.0","id":2,"result":{"content":[{"text":"ok"}]},"error":{"code":-1,"message":"x"}}', 2).kind, "malformed")

        # Tool-specific JSON payload check rejects prose containing email
        prose_ok = check_native.classify_line(json.dumps({
            "jsonrpc": "2.0", "id": 2, "result": {"content": [{"text": "account-1@example.test"}]},
        }), expected_id=2)
        self.assertFalse(check_native.matches_positive_identity("account-1", all_accts, "account-1@example.test", prose_ok, tool_name="calendar_list")[0])

        good_cal = check_native.classify_line(json.dumps({
            "jsonrpc": "2.0", "id": 2, "result": {"content": [{"text": '[{"id":"account-1@example.test"}]'}]},
        }), expected_id=2)
        self.assertTrue(check_native.matches_positive_identity("account-1", all_accts, "account-1@example.test", good_cal, tool_name="calendar_list")[0])

        # Error code capture
        err_out = check_native.classify_line(json.dumps({
            "jsonrpc": "2.0", "id": 2, "error": {"code": -32001, "message": "not authorized"},
        }), expected_id=2)
        self.assertEqual(err_out.kind, "protocol_error")
        self.assertEqual(err_out.error_code, -32001)

    def test_crash_outcomes_reject_timeouts_and_malformed(self):
        self.assertTrue(check_native.is_permitted_crash_outcome(check_native.classify_line("")))
        self.assertTrue(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(ConnectionResetError("r"))))
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(TimeoutError("t"))))
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(FuturesTimeoutError())))
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(OSError("o"))))
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_line("{bad")))


class ResourceAndManifestTests(unittest.TestCase):
    def test_review4_p204_resource_validation(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "res.json"
            valid = make_resource_doc("q12345678-g3", "synthetic-mock")
            args = ("resource", str(p), COMMIT, "3" * 64, "3000000", "krun", IMG_MOCK, "synthetic-mock", "q12345678-g3", "/evidence/bin/workspaces-mcp")
            p.write_text(json.dumps(valid))
            self.assertEqual(run_validator(*args).returncode, 0)

            for label, mutate, want_rc in (
                ("host_cpu_900", lambda d: d["cold"].update(host_cpu_busy_percent=900.0), 1),
                ("toolchain_unknown", lambda d: d.update(toolchain="unknown"), 1),
                ("wrong_exe_path", lambda d: d.update(executable_path="/wrong/bin"), 1),
                ("bad_utc", lambda d: d.update(discovery_finished_utc="garbage"), 1),
                ("low_samples", lambda d: d["cold"].update(sample_count=10), 1),
                ("low_elapsed", lambda d: d["cold"].update(elapsed_seconds=5.0), 1),
                ("cpu_formula_mismatch", lambda d: d["after_cycles"].update(cpu_delta_seconds=5.0), 1),
                ("scratch_dirty", lambda d: d.update(scratch_cleaned=False), 1),
                ("ws_mismatch", lambda d: d.update(workers_started_by_workspace={"alpha": 50, "beta": 150}), 1),
                ("cycles_completed_mismatch", lambda d: d.update(cycles_completed=99), 1),
                ("bool_rss", lambda d: d["cold"].update(peak_rss_bytes=True), 1),
                ("zero_cpus", lambda d: d.update(logical_cpus=0), 1),
                ("tiny_mem", lambda d: d.update(memory_total_bytes=1024), 1),
            ):
                bad = json.loads(json.dumps(valid))
                mutate(bad)
                p.write_text(json.dumps(bad))
                self.assertEqual(run_validator(*args).returncode, want_rc, label)

            p.write_text(json.dumps(valid).replace("0.02", "NaN"))
            self.assertEqual(run_validator(*args).returncode, 1)

    def _build_valid_evidence_dir(self, root):
        run_id = "q12345678"
        write_test_evidence_identity(root)
        exe_file = root / "bin" / "workspaces-mcp"
        exe_file.write_bytes(b"fake-stripped-controller")
        exe_bytes = exe_file.stat().st_size
        exe_sha = sha256_of(exe_file)
        mock_file = root / "bin" / "mock_worker"
        mock_file.write_bytes(b"fake-musl-mock-worker")
        mock_sha = sha256_of(mock_file)
        (root / "baseline-inventory.txt").write_text("[]\n")
        (root / "baseline-inventory.txt.stderr.log").write_text("")
        (root / "final-inventory.txt").write_text("[]\n")
        (root / "final-inventory.txt.stderr.log").write_text("")
        (root / "g0-storage.txt").write_text("Filesystem Size Used Avail\n")
        (root / "g0-storage.validation.txt").write_text("PASS: available_kib=9999999\n")
        (root / "g0-krun-path.txt").write_text("/usr/bin/krun\n")
        (root / "g0-libkrun.txt").write_text("libkrun.so => /lib/libkrun.so\n")
        (root / "g0-provenance.json").write_text(json.dumps({
            "run_id": run_id,
            "commit": COMMIT,
            "script_path": "/repo/scripts/qualify_p70.sh",
            "script_sha256": SCRIPT_SHA,
            "validator_path": "/repo/scripts/qualify_validate.py",
            "validator_sha256": VALIDATOR_SHA,
            "rustc_verbose": "rustc 1.90.0",
            "cargo": "cargo 1.90.0",
            "podman": "podman 5.0.0",
            "event_logger": "journald",
            "uname": "Linux",
            "kernel": "6.6.0",
            "machine": "x86_64",
            "cargo_target_dir": "/ev/target",
            "cargo_lock_sha256": "a" * 64,
            "examples_containerfile_sha256": "b" * 64,
            "google_containerfile_sha256": "c" * 64,
            "readelf": "GNU readelf",
            "strip": "GNU strip",
            "git": "git 2.43",
            "python3": "Python 3.12",
            "effective_cargo_configs": {"/home/test/.cargo/config.toml": "<absent>"},
            "tool_identities": {
                name: {"path": f"/usr/bin/{name}", "sha256": "1" * 64}
                for name in ("rustc", "cargo", "podman", "readelf", "strip", "git", "python3", "krun")
            },
            "external_build_inputs": {
                "google_base_image": "node@sha256:" + "0" * 64,
                "google_upstream_repo": "https://example.invalid/workspace",
                "google_upstream_commit": "0" * 40,
            },
            "env_controls": {"CARGO_INCREMENTAL": "0"},
        }))
        (root / "g1-binary-metadata.json").write_text(json.dumps({
            "build_command": "cargo build --release --locked --bins --examples",
            "release_binary": "/ev/target/release/workspaces-mcp",
            "release_binary_sha256": "4" * 64,
            "stripped_binary": str(exe_file),
            "stripped_binary_sha256": exe_sha,
            "stripped_binary_bytes": exe_bytes,
        }))
        (root / "g2-mock-binary.json").write_text(json.dumps({
            "status": "PASS",
            "binary_target": "x86_64-unknown-linux-musl",
            "binary_sha256": mock_sha,
            "readelf_h_exit_code": 0,
            "readelf_d_exit_code": 0,
            "readelf_l_exit_code": 0,
            "needed_count": 0,
            "interp_present": False,
        }))
        (root / "g2-mock-readelf-h.stdout.log").write_text(VALID_READELF_H)
        (root / "g2-mock-readelf-d.stdout.log").write_text(VALID_READELF_D)
        (root / "g2-mock-readelf-l.stdout.log").write_text(VALID_READELF_L)
        (root / "g2-mock-image.iid").write_text(IMG_MOCK + "\n")
        (root / "g4-google-image.iid").write_text(IMG_GOOGLE + "\n")
        (root / "g2-mock-image-inspect.json").write_text(json.dumps([{"Id": IMG_MOCK, "Config": {"Labels": {"io.workspaces-mcp.commit": COMMIT, "io.workspaces-mcp.run": run_id}}}]))
        (root / "g4-google-image-inspect.json").write_text(json.dumps([{"Id": IMG_GOOGLE, "Config": {"Labels": {"io.workspaces-mcp.commit": COMMIT, "io.workspaces-mcp.run": run_id}}}]))
        sec = 1_000_000_000
        (root / "image-provenance.json").write_text(json.dumps({
            "run_id": run_id,
            "mock_image_tag": "localhost/mock:q1",
            "mock_image_id": IMG_MOCK,
            "mock_image_commit": COMMIT,
            "google_image_tag": "localhost/google:q1",
            "google_image_id": IMG_GOOGLE,
            "google_image_commit": COMMIT,
        }))
        (root / "observer-status.json").write_text(json.dumps({
            "status": "PASS",
            "run_id": run_id,
            "event_logger": "journald",
            "probe_container_id": CID_PROBE,
            "probe_barrier_seen": True,
            "completion_container_id": CID_BARRIER,
            "completion_barrier_seen": True,
            "alive_before_stop": True,
            "stop_signal": "SIGTERM",
            "terminated_confirmed": True,
            "process_state": "confirmed_terminated",
            "timed_out": False,
            "remaining_alive": 0,
            "observer_exit_code": 143,
        }))
        (root / "cleanup-status.json").write_text(json.dumps({
            "run_id": run_id,
            "cleanup_exit_code": 0,
            "inventory_status": "OK",
            "remaining_owned_pids_count": 0,
            "remaining_owned_containers_count": 0,
            "final_inventory_owned_containers_count": 0,
            "unresolved_observer_records_count": 0,
            "late_containers_detected_count": 0,
            "ownership_mismatches_count": 0,
            "failed_removals_count": 0,
            "unreadable_proc_metadata_count": 0,
            "scratch_dirs_remaining_count": 0,
            "cleanup_timed_out": False,
            "worktree_removed": True,
            "final_quiescence_verified": True,
            "final_quiescence_remaining_pids": 0,
            "final_quiescence_verified_at_ns": 750 * sec,
            "final_inventory_captured_at_ns": 751 * sec,
            "status": "PASS",
        }))
        (root / "g0-worktree.stdout.log").write_text("Preparing worktree\n")
        (root / "g0-worktree.stderr.log").write_text("")
        (root / "g0-worktree.exitcode").write_text("0\n")
        (root / "g0-kvm.stdout.log").write_text("KVM functional: API version 12\n")
        (root / "g0-kvm.stderr.log").write_text("")
        (root / "g0-kvm.exitcode").write_text("0\n")
        (root / "g0-kvm.validation.txt").write_text("PASS: KVM\n")
        (root / "g0-probe-runtime.txt").write_text(f"probe_oci_runtime=krun\nprobe_container_id={CID_PROBE}\n")
        (root / "g0-probe-create.stdout.log").write_text(CID_PROBE + "\n")
        (root / "g0-probe-create.stderr.log").write_text("")
        (root / "g0-probe-create.exitcode").write_text("0\n")
        (root / "observer-barrier-create.stdout.log").write_text(CID_BARRIER + "\n")
        (root / "observer-barrier-create.stderr.log").write_text("")
        (root / "observer-barrier-create.exitcode").write_text("0\n")
        (root / "observer-barrier.stdout.log").write_text("")
        (root / "observer-barrier.stderr.log").write_text("")
        (root / "observer-barrier.exitcode").write_text("0\n")
        (root / "g0-probe.stdout.log").write_text("")
        (root / "g0-probe.stderr.log").write_text("synthetic worker diagnostics\n")
        (root / "g0-probe.exitcode").write_text("0\n")
        (root / "g0-probe.validation.txt").write_text("PASS: probe\n")
        (root / "g0-probe-event.validation.txt").write_text("PASS: observed remove\n")
        (root / "observer-barrier-event.validation.txt").write_text("PASS: observed remove\n")
        (root / "g1-binary-size.validation.txt").write_text("PASS: size\n")
        (root / "cleanup-verification.validation.txt").write_text("PASS: cleanup verified\n")

        cmd_vectors = dict(qv.EXPECTED_CMD_EXACT_ARGS)
        cmd_vectors["g2-build-mock-image"] = [
            "/usr/bin/podman", "build", "--pull=never",
            "--iidfile", str(root / "worktree" / ".mock-image.iid"),
            "--label", f"io.workspaces-mcp.commit={COMMIT}",
            "--label", f"io.workspaces-mcp.run={run_id}",
            "-t", "localhost/mock:q1", "-f", "examples/Containerfile", ".",
        ]
        cmd_vectors["g4-build-google-image"] = [
            "/usr/bin/podman", "build",
            "--iidfile", str(root / "worktree" / ".google-image.iid"),
            "--label", f"io.workspaces-mcp.commit={COMMIT}",
            "--label", f"io.workspaces-mcp.run={run_id}",
            "-t", "localhost/google:q1", "-f", "workers/google-workspace/Containerfile", ".",
        ]
        for g in qv.EXPECTED_CMD_GATES:
            (root / f"{g}.args.txt").write_text(shlex.join(cmd_vectors[g]) + "\n")
            (root / f"{g}.stdout.log").write_text("ok\n")
            (root / f"{g}.stderr.log").write_text("")
            (root / f"{g}.exitcode").write_text("0\n")
            (root / f"{g}.validation.txt").write_text("PASS: cmd\n")

        order = [{"seq": i, "gate": g, "exit_code": 0, "ts_ns": 1000 + i} for i, g in enumerate(qv.EXPECTED_EXECUTION_ORDER, 1)]
        (root / "execution-order.jsonl").write_text("\n".join(json.dumps(r) for r in order) + "\n")

        plan = qv.build_canonical_plan(run_id, IMG_MOCK, IMG_GOOGLE, CID_PROBE, CID_BARRIER)
        (root / "gate-expectations.json").write_text(json.dumps(plan))

        owned_lines = [f"{CID_PROBE} {run_id}-probe probe"]
        reg_lines = []
        ev_lines = [
            json.dumps({"ID": CID_PROBE, "Status": "create", "TimeNano": 1 * sec, "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-probe"}}),
            json.dumps({"ID": CID_PROBE, "Status": "start", "TimeNano": 1 * sec + 1000, "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-probe"}}),
            json.dumps({"ID": CID_PROBE, "Status": "remove", "TimeNano": 1 * sec + 2000, "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-probe"}}),
        ]
        counter = 1
        for gate, kind, extra in qv.EXPECTED_JSON_GATES:
            spec = plan["gates"][gate]
            if gate == "g2-microvm":
                doc = make_microvm_doc()
                args_txt = f"python3 scripts/check_microvm.py --binary {exe_file} --runtime krun --image {spec['image_id']} --instance {spec['instance']}\n"
            elif gate == "g3-idle-synthetic":
                doc = make_resource_doc(spec["instance"], "synthetic-mock", exe_bytes=exe_bytes, exe_sha=exe_sha, exe_path=str(exe_file), cycles=100, workers_started=200)
                args_txt = f"python3 scripts/measure_idle.py --binary {exe_file} --runtime krun --image {spec['image_id']} --instance {spec['instance']} --cycles 100 --settle 30 --seconds 180\n"
            elif gate == "g4-google-worker":
                doc = make_google_worker_doc()
                args_txt = f"python3 scripts/check_google_worker.py --binary {exe_file} --runtime krun --image {spec['image_id']} --fake-google /ev/target/release/examples/fake_google --instance {spec['instance']}\n"
            elif gate == "g7-idle-native-mock":
                doc = make_resource_doc(spec["instance"], "native-mock-relay", exe_bytes=exe_bytes, exe_sha=exe_sha, exe_path=str(exe_file), cycles=100, workers_started=200)
                args_txt = f"python3 scripts/measure_idle.py --binary {exe_file} --runtime krun --native --image {spec['image_id']} --instance {spec['instance']} --cycles 100 --settle 30 --seconds 180\n"
            elif kind == "native" and extra == 2:
                doc = make_native_doc(2)
                args_txt = f"python3 scripts/check_native.py --binary {exe_file} --runtime krun --image {spec['image_id']} --fake-google /ev/target/release/examples/fake_google --accounts 2 --instance {spec['instance']}\n"
            else:
                doc = make_native_doc(6)
                args_txt = f"python3 scripts/check_native.py --binary {exe_file} --runtime krun --image {spec['image_id']} --fake-google /ev/target/release/examples/fake_google --accounts 6 --instance {spec['instance']}\n"

            (root / f"{gate}.args.txt").write_text(args_txt)
            (root / f"{gate}.json").write_text(json.dumps(doc))
            (root / f"{gate}.stderr.log").write_text("")
            (root / f"{gate}.exitcode").write_text("0\n")
            (root / f"{gate}.post-inventory.txt").write_text("[]\n")
            (root / f"{gate}.validation.txt").write_text("PASS: ok\n")
            allowed_ws = spec["allowed_workspaces"]
            for j in range(spec["min_workers"]):
                cid = f"{counter:064x}"
                counter += 1
                ws = allowed_ws[j % 2] if gate in ("g3-idle-synthetic", "g7-idle-native-mock") else allowed_ws[0]
                ts_ns = 240 * sec + counter * 1_000_000
                owned_lines.append(f"{cid} {spec['instance']} {ws}")
                reg_lines.append(json.dumps({
                    "action": "created",
                    "create_started_ns": ts_ns - 500,
                    "ts_ns": ts_ns,
                    "container_id": cid,
                    "image_id": spec["image_id"],
                    "oci_runtime": "krun",
                    "instance": spec["instance"],
                    "workspace": ws,
                    "gate": spec["gate"],
                    "repetition": spec["repetition"],
                }))
                for offset, st in enumerate(("create", "start", "remove")):
                    ev_lines.append(json.dumps({
                        "ID": cid,
                        "Status": st,
                        "TimeNano": ts_ns + offset * 100,
                        "Attributes": {"io.workspaces-mcp.instance": spec["instance"], "io.workspaces-mcp.workspace": ws},
                    }))

        owned_lines.append(f"{CID_BARRIER} {run_id}-barrier probe")
        ev_lines.extend([
            json.dumps({"ID": CID_BARRIER, "Status": "create", "TimeNano": 700 * sec, "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-barrier"}}),
            json.dumps({"ID": CID_BARRIER, "Status": "start", "TimeNano": 700 * sec + 1000, "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-barrier"}}),
            json.dumps({"ID": CID_BARRIER, "Status": "remove", "TimeNano": 700 * sec + 2000, "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-barrier"}}),
        ])
        (root / "owned-containers.txt").write_text("\n".join(owned_lines) + "\n")
        (root / "worker-registry.jsonl").write_text("\n".join(reg_lines) + "\n")
        (root / "podman-events.jsonl").write_text("\n".join(ev_lines) + "\n")
        (root / "worker-runtime-reconciliation.validation.txt").write_text("PASS: workers\n")

    def test_full_valid_37_gate_manifest_passes_and_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._build_valid_evidence_dir(root)
            res = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("(37/37 gates passed", res.stdout)

        def mutate_tampered_plan(r):
            p = json.loads((r / "gate-expectations.json").read_text())
            for spec in p["gates"].values():
                spec["min_workers"] = 1
                spec["resource_report"] = None
            (r / "gate-expectations.json").write_text(json.dumps(p))

        for label, mutate in (
            ("control_exitcode_1", lambda r: (r / "g1-test.exitcode").write_text("1\n")),
            ("contradictory_fail_after_pass", lambda r: (r / "g1-test.validation.txt").write_text("PASS: ok\nFAIL: later\n")),
            ("bad_cmd_args", lambda r: (r / "g1-test.args.txt").write_text("false\n")),
            ("needed_in_readelf_d", lambda r: (r / "g2-mock-readelf-d.stdout.log").write_text("Dynamic section at offset 0x1\n (NEEDED) libc.so.6\n")),
            ("interp_in_readelf_l", lambda r: (r / "g2-mock-readelf-l.stdout.log").write_text(VALID_READELF_L + "  INTERP 0x200\n")),
            ("garbage_inventory", lambda r: (r / "final-inventory.txt").write_text("garbage-not-inventory\n")),
            ("modified_retained_exe", lambda r: (r / "bin" / "workspaces-mcp").write_bytes(b"tampered")),
            ("modified_retained_mock", lambda r: (r / "bin" / "mock_worker").write_bytes(b"tampered")),
            ("inode_mismatch", lambda r: (r / "evidence-identity.json").write_text(json.dumps({"dev": 1, "ino": 2}))),
            ("missing_cargo_configs", lambda r: (lambda d: (d.pop("effective_cargo_configs"), (r / "g0-provenance.json").write_text(json.dumps(d))))(json.loads((r / "g0-provenance.json").read_text()))),
            ("invalid_cargo_config_val", lambda r: (lambda d: (d["effective_cargo_configs"].update({"/bad": "not-a-sha"}), (r / "g0-provenance.json").write_text(json.dumps(d))))(json.loads((r / "g0-provenance.json").read_text()))),
            ("missing_tool_identity", lambda r: (lambda d: (d["tool_identities"].pop("krun"), (r / "g0-provenance.json").write_text(json.dumps(d))))(json.loads((r / "g0-provenance.json").read_text()))),
            ("tampered_mock_image_inspect", lambda r: (r / "g2-mock-image-inspect.json").write_text(json.dumps([{"Id": IMG_WRONG, "Config": {"Labels": {"io.workspaces-mcp.commit": COMMIT, "io.workspaces-mcp.run": "q12345678"}}}]))),
            ("tampered_gate_expectations", mutate_tampered_plan),
            ("leftover_scratch", lambda r: (r / "scratch" / "leftover").write_text("secret")),
            ("marker_only_cleanup_missing", lambda r: (r / "cleanup-verification.validation.txt").unlink()),
            ("empty_observer_ids", lambda r: (lambda d: (d.update(probe_container_id=""), (r / "observer-status.json").write_text(json.dumps(d))))(json.loads((r / "observer-status.json").read_text()))),
            ("wrong_g3_image", lambda r: (lambda d: (d.update(image=IMG_WRONG), (r / "g3-idle-synthetic.json").write_text(json.dumps(d))))(json.loads((r / "g3-idle-synthetic.json").read_text()))),
            ("g7_fake_google", lambda r: (r / "g7-idle-native-mock.args.txt").write_text((r / "g7-idle-native-mock.args.txt").read_text().strip() + " --fake-google /x\n")),
        ):
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                self._build_valid_evidence_dir(root)
                mutate(root)
                res = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
                self.assertNotEqual(res.returncode, 0, f"manifest must fail for {label}: {res.stdout}")

    def test_exact_codex_case2_marker_only_manifest_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            for gate in qv.EXPECTED_MANIFEST_GATES:
                (root / f"{gate}.validation.txt").write_text("PASS:\n")
            res = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertNotEqual(res.returncode, 0, res.stdout)

    def test_gate_expectations_generator_exec_module_mod(self):
        text = RUNBOOK.read_text()
        self.assertIn("spec.loader.exec_module(mod)", text)
        self.assertNotIn("spec.loader.exec_module(spec)", text)
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "gate-expectations.json"
            res = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import importlib.util, json, sys; "
                        "out, mod_path, run_id, mock_img, google_img, probe_cid, barrier_cid = sys.argv[1:]; "
                        "spec = importlib.util.spec_from_file_location('qualify_validate', mod_path); "
                        "mod = importlib.util.module_from_spec(spec); "
                        "spec.loader.exec_module(mod); "
                        "doc = mod.build_canonical_plan(run_id, mock_img, google_img, probe_cid, barrier_cid); "
                        "open(out, 'w', encoding='utf-8').write(json.dumps(doc))"
                    ),
                    str(out),
                    str(VALIDATOR),
                    "q12345678",
                    IMG_MOCK,
                    IMG_GOOGLE,
                    CID_PROBE,
                    CID_BARRIER,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            doc = json.loads(out.read_text())
            self.assertEqual(doc, qv.build_canonical_plan("q12345678", IMG_MOCK, IMG_GOOGLE, CID_PROBE, CID_BARRIER))

    def test_check_microvm_rejects_six_check_and_accepts_nine_check(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "microvm.json"
            old_six = {
                "separate_guest_kernels": True,
                "no_direct_network": True,
                "stalled_worker_outlives_crash": True,
                "restart_removes_leftovers": True,
                "works_after_restart": True,
                "clean_shutdown": True,
            }
            p.write_text(json.dumps(old_six))
            self.assertEqual(run_validator("microvm", str(p)).returncode, 2)
            p.write_text(json.dumps(make_microvm_doc()))
            self.assertEqual(run_validator("microvm", str(p)).returncode, 0)

    def test_manifest_rejects_ancestor_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            real_parent = base / "real"
            real_parent.mkdir(mode=0o700)
            ev = real_parent / "ev"
            ev.mkdir(mode=0o700)
            self._build_valid_evidence_dir(ev)
            sym_parent = base / "sym"
            sym_parent.symlink_to(real_parent)
            res = run_validator("manifest", str(sym_parent / "ev"), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("symlink", res.stdout.lower())

    def test_workers_accepts_podman_died_ancillary_event(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            exp = root / "exp.json"
            exp.write_text(json.dumps({
                "expected_runtime": "krun",
                "allowed_instances": ["q12345678-g2"],
                "probe_instances": ["q12345678-probe", "q12345678-barrier"],
                "probe_container_ids": [CID_PROBE, CID_BARRIER],
                "gates": {
                    "g2-microvm": {
                        "gate": "g2", "repetition": "1", "image_id": IMG_MOCK,
                        "instance": "q12345678-g2", "min_workers": 1,
                        "allowed_workspaces": ["alpha", "beta"], "resource_report": None,
                    }
                },
            }))
            reg = root / "reg.jsonl"
            reg.write_text(json.dumps({
                "action": "created", "create_started_ns": 1_900_000, "ts_ns": 2_000_000,
                "container_id": CID_A, "image_id": IMG_MOCK, "oci_runtime": "krun",
                "instance": "q12345678-g2", "workspace": "alpha", "gate": "g2", "repetition": "1",
            }) + "\n")
            base_evs = [
                {"ID": CID_PROBE, "Status": "create", "TimeNano": 1_000_000, "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}},
                {"ID": CID_PROBE, "Status": "start", "TimeNano": 1_000_100, "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}},
                {"ID": CID_PROBE, "Status": "remove", "TimeNano": 1_000_200, "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}},
                {"ID": CID_A, "Status": "create", "TimeNano": 2_000_000, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}},
                {"ID": CID_A, "Status": "start", "TimeNano": 2_000_100, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}},
                {"ID": CID_A, "Status": "died", "TimeNano": 2_000_150},
                {"ID": CID_A, "Status": "remove", "TimeNano": 2_000_200},
                {"ID": CID_BARRIER, "Status": "create", "TimeNano": 3_000_000, "Attributes": {"io.workspaces-mcp.instance": "q12345678-barrier"}},
                {"ID": CID_BARRIER, "Status": "start", "TimeNano": 3_000_100, "Attributes": {"io.workspaces-mcp.instance": "q12345678-barrier"}},
                {"ID": CID_BARRIER, "Status": "remove", "TimeNano": 3_000_200, "Attributes": {"io.workspaces-mcp.instance": "q12345678-barrier"}},
            ]
            ev = root / "ev.jsonl"
            ev.write_text("\n".join(json.dumps(e) for e in base_evs) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 0)
            bad_evs = [dict(e, Status="unknown") if e["ID"] == CID_A and e["Status"] == "died" else e for e in base_evs]
            ev.write_text("\n".join(json.dumps(e) for e in bad_evs) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

    def test_resource_window_overlap_and_second_precision_rejected(self):
        sec = 1_000_000_000
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            res_doc = make_resource_doc("q12345678-g3", "synthetic-mock", cycles=100, workers_started=2, disc_ns=226 * sec)
            (root / "g3.json").write_text(json.dumps(res_doc))
            exp = {
                "expected_runtime": "krun",
                "allowed_instances": ["q12345678-g3"],
                "probe_instances": ["q12345678-probe", "q12345678-barrier"],
                "probe_container_ids": [CID_PROBE, CID_BARRIER],
                "gates": {
                    "g3-idle-synthetic": {
                        "gate": "g3", "repetition": "1", "image_id": IMG_MOCK,
                        "instance": "q12345678-g3", "min_workers": 2,
                        "allowed_workspaces": ["alpha", "beta"], "resource_report": "g3.json",
                    }
                },
            }
            (root / "exp.json").write_text(json.dumps(exp))
            reg_recs = [
                {"action": "created", "create_started_ns": 250 * sec, "ts_ns": 250 * sec + 10_000, "container_id": CID_A, "image_id": IMG_MOCK, "oci_runtime": "krun", "instance": "q12345678-g3", "workspace": "alpha", "gate": "g3", "repetition": "1"},
                {"action": "created", "create_started_ns": 260 * sec, "ts_ns": 260 * sec + 10_000, "container_id": CID_B, "image_id": IMG_MOCK, "oci_runtime": "krun", "instance": "q12345678-g3", "workspace": "beta", "gate": "g3", "repetition": "1"},
            ]
            (root / "reg.jsonl").write_text("\n".join(json.dumps(r) for r in reg_recs) + "\n")

            def write_evs(c_ts_a=250 * sec + 5_000, r_ts_a=250 * sec + 500_000, use_sec=False):
                ev_list = [
                    {"ID": CID_PROBE, "Status": "create", "TimeNano": 1 * sec},
                    {"ID": CID_PROBE, "Status": "start", "TimeNano": 1 * sec + 10_000},
                    {"ID": CID_PROBE, "Status": "remove", "TimeNano": 1 * sec + 20_000},
                ]
                for cid, cts, rts in ((CID_A, c_ts_a, r_ts_a), (CID_B, 260 * sec + 5_000, 260 * sec + 500_000)):
                    ts_key = "Time" if (use_sec and cid == CID_A) else "TimeNano"
                    ev_list.append({"ID": cid, "Status": "create", ts_key: 250 if (use_sec and cid == CID_A) else cts})
                    ev_list.append({"ID": cid, "Status": "start", "TimeNano": cts + 100})
                    ev_list.append({"ID": cid, "Status": "remove", "TimeNano": rts})
                ev_list.extend([
                    {"ID": CID_BARRIER, "Status": "create", "TimeNano": 700 * sec},
                    {"ID": CID_BARRIER, "Status": "start", "TimeNano": 700 * sec + 10_000},
                    {"ID": CID_BARRIER, "Status": "remove", "TimeNano": 700 * sec + 20_000},
                ])
                (root / "ev.jsonl").write_text("\n".join(json.dumps(e) for e in ev_list) + "\n")

            write_evs()
            self.assertEqual(run_validator("workers", str(root / "reg.jsonl"), str(root / "ev.jsonl"), str(root / "exp.json"), str(root)).returncode, 0)

            # Second-resolution timestamp rejected (PARTIAL=2)
            write_evs(use_sec=True)
            self.assertEqual(run_validator("workers", str(root / "reg.jsonl"), str(root / "ev.jsonl"), str(root / "exp.json"), str(root)).returncode, 2)

            # Overlap with cold_settle window
            write_evs(c_ts_a=20 * sec, r_ts_a=250 * sec + 500_000)
            self.assertEqual(run_validator("workers", str(root / "reg.jsonl"), str(root / "ev.jsonl"), str(root / "exp.json"), str(root)).returncode, 1)

            # Overlap with cold window
            write_evs(c_ts_a=100 * sec, r_ts_a=250 * sec + 500_000)
            self.assertEqual(run_validator("workers", str(root / "reg.jsonl"), str(root / "ev.jsonl"), str(root / "exp.json"), str(root)).returncode, 1)

            # Overlap with after_cycles window
            write_evs(c_ts_a=250 * sec + 5_000, r_ts_a=450 * sec)
            self.assertEqual(run_validator("workers", str(root / "reg.jsonl"), str(root / "ev.jsonl"), str(root / "exp.json"), str(root)).returncode, 1)


class OptionBSafetyTests(unittest.TestCase):
    def _run_cleanup_detail(self, containers, extra_env=None, owned_lines=None, events_pid_text="", token="tok-optb"):
        with tempfile.TemporaryDirectory(prefix="wsmcp-optb-cleanup-") as td:
            root = pathlib.Path(td)
            ev = root / "evidence"
            write_test_evidence_identity(ev)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = root / "state.json"
            state.write_text(json.dumps(containers))
            (ev / "owned-instances.txt").write_text("q12345678-g2\n")
            (ev / "auxiliary-instances.txt").write_text("q12345678-probe\n")
            (ev / "owned-containers.txt").write_text("\n".join(owned_lines or []) + ("\n" if owned_lines else ""))
            (ev / "active-procs.jsonl").write_text("")
            ev_pid_file = ev / "events-pid.txt"
            ev_pid_file.write_text(events_pid_text)
            env = {
                **os.environ,
                "MOCK_PODMAN_STATE": str(state),
                "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                **(extra_env or {}),
            }
            res = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(ev / "nonexistent-wt"),
                "q12345678", token, str(os.getpid()), str(ev_pid_file),
                env=env,
            )
            doc = json.loads((ev / "cleanup-status.json").read_text())
            final_inv = (ev / "final-inventory.txt").read_text() if (ev / "final-inventory.txt").exists() else ""
            remaining = json.loads(state.read_text())
            return res.returncode, doc, final_inv, remaining

    def _run_cleanup_custom(self, containers, extra_env=None, owned_lines=None, events_pid_text="", token="tok-optb"):
        rc, doc, _, _ = self._run_cleanup_detail(containers, extra_env, owned_lines, events_pid_text, token)
        return rc, doc, None

    def test_option_b_final_inventory_rejects_registered_cid_and_go_map_or_eq_instance(self):
        unrel = [{"id": CID_UNREL_PLAIN, "name": "other", "instance": "", "workspace": ""}]
        # (a) Run-owned instance appearing only in final raw JSON inventory must FAIL cleanup,
        # retain raw inventory, and preserve unrelated bystander container.
        leaked_obj = {
            "Id": CID_LATE,
            "Names": ["wsmcp-late"],
            "Labels": {"io.workspaces-mcp.instance": "q12345678-g2", "io.workspaces-mcp.workspace": "alpha"},
        }
        rc_map, doc_map, inv_map, rem_map = self._run_cleanup_detail(
            unrel,
            extra_env={"MOCK_PODMAN_FINAL_PS_EXTRA_OBJ": json.dumps(leaked_obj)},
        )
        self.assertNotEqual(rc_map, 0)
        self.assertEqual(doc_map["status"], "FAIL")
        self.assertEqual(doc_map["final_inventory_owned_containers_count"], 1)
        self.assertGreaterEqual(doc_map["remaining_owned_containers_count"], 1)
        self.assertIn(CID_LATE, inv_map)
        self.assertIn(CID_UNREL_PLAIN, inv_map)
        self.assertEqual({c["id"] for c in rem_map}, {CID_UNREL_PLAIN})

        # (b) Aux probe instance appearing only in final raw JSON inventory must FAIL cleanup.
        leaked_aux = {
            "Id": CID_LATE,
            "Names": ["wsmcp-late-aux"],
            "Labels": {"io.workspaces-mcp.instance": "q12345678-probe", "io.workspaces-mcp.workspace": "probe"},
        }
        rc_eq, doc_eq, inv_eq, rem_eq = self._run_cleanup_detail(
            unrel,
            extra_env={"MOCK_PODMAN_FINAL_PS_EXTRA_OBJ": json.dumps(leaked_aux)},
        )
        self.assertNotEqual(rc_eq, 0)
        self.assertEqual(doc_eq["status"], "FAIL")
        self.assertEqual(doc_eq["final_inventory_owned_containers_count"], 1)
        self.assertIn("q12345678-probe", inv_eq)
        self.assertEqual({c["id"] for c in rem_eq}, {CID_UNREL_PLAIN})

        # (c) Registered container ID appearing with empty/unrelated labels must FAIL cleanup.
        leaked_cid = {"Id": CID_OWNED, "Names": ["renamed-container"], "Labels": {}}
        rc_cid, doc_cid, inv_cid, rem_cid = self._run_cleanup_detail(
            unrel,
            owned_lines=[f"{CID_OWNED} q12345678-g2 alpha"],
            extra_env={"MOCK_PODMAN_FINAL_PS_EXTRA_OBJ": json.dumps(leaked_cid)},
        )
        self.assertNotEqual(rc_cid, 0)
        self.assertEqual(doc_cid["status"], "FAIL")
        self.assertEqual(doc_cid["final_inventory_owned_containers_count"], 1)
        self.assertIn(CID_OWNED, inv_cid)
        self.assertEqual({c["id"] for c in rem_cid}, {CID_UNREL_PLAIN})

        # (d) Prefix lookalike instance (q12345678-g20) must NOT false-match q12345678-g2.
        lookalike = {
            "Id": CID_UNREL_LABELED,
            "Names": ["other"],
            "Labels": {"io.workspaces-mcp.instance": "q12345678-g20", "io.workspaces-mcp.workspace": "beta"},
        }
        rc_ok, doc_ok, inv_ok, rem_ok = self._run_cleanup_detail(
            unrel,
            extra_env={"MOCK_PODMAN_FINAL_PS_EXTRA_OBJ": json.dumps(lookalike)},
        )
        self.assertEqual(rc_ok, 0)
        self.assertEqual(doc_ok["status"], "PASS")
        self.assertEqual(doc_ok["final_inventory_owned_containers_count"], 0)
        self.assertIn(CID_UNREL_PLAIN, inv_ok)
        self.assertEqual({c["id"] for c in rem_ok}, {CID_UNREL_PLAIN})

        # (e) Malformed, truncated (12-hex / empty), unavailable, and timed-out final inventories FAIL closed.
        for label, extra in (
            ("malformed", {"MOCK_PODMAN_FINAL_PS_RAW": "not-a-valid-inventory-line\n"}),
            ("truncated", {"MOCK_PODMAN_FINAL_PS_RAW": json.dumps([{"Id": "a" * 12, "Names": ["wsmcp-short"], "Labels": {}}])}),
            ("empty_raw", {"MOCK_PODMAN_FINAL_PS_RAW": ""}),
            ("unavailable", {"MOCK_PODMAN_FAIL_FINAL_PS": "1"}),
        ):
            rc_bad, doc_bad, inv_bad, rem_bad = self._run_cleanup_detail(unrel, extra_env=extra)
            self.assertNotEqual(rc_bad, 0, label)
            self.assertEqual(doc_bad["status"], "FAIL", label)
            self.assertEqual(doc_bad["inventory_status"], "UNAVAILABLE", label)
            if label != "empty_raw":
                self.assertTrue(inv_bad.strip(), label)
            self.assertEqual({c["id"] for c in rem_bad}, {CID_UNREL_PLAIN}, label)

        rc_to, doc_to, inv_to, rem_to = self._run_cleanup_detail(
            unrel,
            extra_env={"WSMCP_CLEANUP_DEADLINE_SEC": "0.5", "MOCK_PODMAN_FINAL_PS_SLEEP": "0.8"},
        )
        self.assertNotEqual(rc_to, 0)
        self.assertEqual(doc_to["status"], "FAIL")
        self.assertEqual(doc_to["inventory_status"], "UNAVAILABLE")
        self.assertTrue(inv_to.startswith("UNAVAILABLE"), inv_to)
        self.assertEqual({c["id"] for c in rem_to}, {CID_UNREL_PLAIN})

        # (f) check_manifest rejects owned instance AND registered CID_PROBE in strict JSON final-inventory.txt.
        manifest_helper = ResourceAndManifestTests()
        with tempfile.TemporaryDirectory(prefix="wsmcp-optb-manifest-") as td:
            root = pathlib.Path(td) / "run1"
            manifest_helper._build_valid_evidence_dir(root)
            self.assertEqual(run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA).returncode, 0)
            (root / "final-inventory.txt").write_text(
                json.dumps([{"Id": CID_LATE, "Names": ["wsmcp-late"], "Labels": {"io.workspaces-mcp.instance": "q12345678-g2"}}]) + "\n"
            )
            self.assertEqual(run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA).returncode, 1)
            (root / "final-inventory.txt").write_text(
                json.dumps([{"Id": CID_PROBE, "Names": ["probe-renamed"], "Labels": {}}]) + "\n"
            )
            self.assertEqual(run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA).returncode, 1)

    def test_option_b_post_gate_inventory_rejects_registered_cid_with_null_or_changed_labels(self):
        manifest_helper = ResourceAndManifestTests()
        with tempfile.TemporaryDirectory(prefix="wsmcp-optb-postinv-") as td:
            root = pathlib.Path(td) / "run1"
            manifest_helper._build_valid_evidence_dir(root)
            self.assertEqual((root / "final-inventory.txt").read_text().strip(), "[]")
            self.assertEqual(run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA).returncode, 0)

            reg_first = json.loads((root / "worker-registry.jsonl").read_text().splitlines()[0])
            worker_cid = reg_first["container_id"]
            post_inv = root / "g2-microvm.post-inventory.txt"

            # Registered worker CID with null Labels must fail even when final-inventory.txt is clean.
            post_inv.write_text(
                json.dumps([{"Id": worker_cid, "Names": ["worker-null-labels"], "Labels": None}]) + "\n"
            )
            res_null = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertEqual(res_null.returncode, 1, res_null.stdout + res_null.stderr)
            self.assertIn("g2-microvm.post-inventory", res_null.stdout)
            self.assertIn(worker_cid, res_null.stdout)

            # Registered worker CID with changed/unrelated Labels must fail even when final-inventory.txt is clean.
            post_inv.write_text(
                json.dumps([{
                    "Id": worker_cid,
                    "Names": ["worker-relabeled"],
                    "Labels": {"io.workspaces-mcp.instance": "unrelated-other", "io.workspaces-mcp.workspace": "other"},
                }]) + "\n"
            )
            res_changed = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertEqual(res_changed.returncode, 1, res_changed.stdout + res_changed.stderr)
            self.assertIn("g2-microvm.post-inventory", res_changed.stdout)
            self.assertIn(worker_cid, res_changed.stdout)

            # Registered probe/barrier CIDs with null Labels must also fail post-gate inventory checks.
            for special_cid, cname in ((CID_PROBE, "probe-null"), (CID_BARRIER, "barrier-null")):
                post_inv.write_text(
                    json.dumps([{"Id": special_cid, "Names": [cname], "Labels": None}]) + "\n"
                )
                res_special = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
                self.assertEqual(res_special.returncode, 1, f"{cname}: {res_special.stdout}{res_special.stderr}")
                self.assertIn(special_cid, res_special.stdout)

            # Existing forbidden instance check still rejects an unregistered CID carrying a run-owned instance label.
            post_inv.write_text(
                json.dumps([{
                    "Id": CID_LATE,
                    "Names": ["wsmcp-late"],
                    "Labels": {"io.workspaces-mcp.instance": "q12345678-g2"},
                }]) + "\n"
            )
            res_inst = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertEqual(res_inst.returncode, 1, res_inst.stdout + res_inst.stderr)
            self.assertIn(CID_LATE, res_inst.stdout)

            # Unrelated bystander container with null or unrelated labels must still pass.
            post_inv.write_text(
                json.dumps([
                    {"Id": CID_UNREL_PLAIN, "Names": ["bystander-null"], "Labels": None},
                    {"Id": CID_UNREL_LABELED, "Names": ["bystander-other"], "Labels": {"io.workspaces-mcp.instance": "unrelated-other"}},
                ]) + "\n"
            )
            res_ok = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)

    def test_option_b_s2_final_inventory_applied_across_success_failure_timeout_and_sigterm(self):
        leaked_obj = {
            "Id": CID_LATE,
            "Names": ["wsmcp-late"],
            "Labels": {"io.workspaces-mcp.instance": "q12345678-g2", "io.workspaces-mcp.workspace": "alpha"},
        }
        unrel = [
            {"id": CID_UNREL_PLAIN, "name": "other-app", "instance": "", "workspace": ""},
            {"id": CID_UNREL_LABELED, "name": "prod-worker", "instance": "unrelated-prod", "workspace": "prod"},
        ]
        for scenario, want_rc in (("success", 1), ("failure", 7), ("timeout", 124), ("sigterm", 143)):
            with tempfile.TemporaryDirectory(prefix=f"wsmcp-s2-{scenario}-") as td:
                root = pathlib.Path(td)
                ev = root / "evidence"
                write_test_evidence_identity(ev)
                mock_podman = root / "mock-podman"
                mock_podman.write_text(MOCK_PODMAN)
                mock_podman.chmod(0o700)
                state = root / "state.json"
                state.write_text(json.dumps(unrel))
                (ev / "owned-instances.txt").write_text("q12345678-g2\n")
                (ev / "auxiliary-instances.txt").write_text("")
                (ev / "owned-containers.txt").write_text("")
                (ev / "active-procs.jsonl").write_text("")
                (ev / "events-pid.txt").write_text("")
                token = f"tok-s2-{scenario}-{time.time_ns()}"
                action = {
                    "success": "exit 0",
                    "failure": "exit 7",
                    "timeout": "timeout 1 sleep 10",
                    "sigterm": f"sleep 30 &\necho ready > '{root}/ready'\nwait $!",
                }[scenario]
                driver = root / "driver.sh"
                driver.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
export WSMCP_QUAL_RUN_TOKEN="{token}"
VALIDATOR_BIN="{VALIDATOR}"
EVIDENCE_DIR="{ev}"
REAL_PODMAN="{mock_podman}"
REPO_ROOT="{REPO}"
WORKTREE="{ev}/nonexistent-wt"
RUN_ID="q12345678"
RUN_TOKEN="{token}"
EVENTS_PID_FILE="{ev}/events-pid.txt"
CLEANUP_RAN=0
run_owned_cleanup() {{
  python3 "$VALIDATOR_BIN" cleanup "$EVIDENCE_DIR" "$REAL_PODMAN" "$REPO_ROOT" "$WORKTREE" "$RUN_ID" "$RUN_TOKEN" "$$" "$EVENTS_PID_FILE"
}}
cleanup_trap() {{
  local orig_rc=$?
  [ "$CLEANUP_RAN" -eq 1 ] && exit "$orig_rc"
  CLEANUP_RAN=1
  set +e
  local c_rc=0
  run_owned_cleanup || c_rc=$?
  [ "$orig_rc" -ne 0 ] && exit "$orig_rc"
  exit "$c_rc"
}}
trap cleanup_trap EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
{action}
""")
                driver.chmod(0o700)
                env = {
                    **os.environ,
                    "MOCK_PODMAN_STATE": str(state),
                    "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                    "MOCK_PODMAN_FINAL_PS_EXTRA_OBJ": json.dumps(leaked_obj),
                }
                if scenario == "sigterm":
                    proc = subprocess.Popen([str(driver)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    deadline = time.monotonic() + 5
                    while not (root / "ready").exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    proc.send_signal(signal.SIGTERM)
                    proc.communicate(timeout=10)
                    rc = proc.returncode
                else:
                    res = subprocess.run([str(driver)], env=env, capture_output=True, text=True, timeout=15)
                    rc = res.returncode
                self.assertEqual(rc, want_rc, scenario)
                doc = json.loads((ev / "cleanup-status.json").read_text())
                self.assertEqual(doc["status"], "FAIL", scenario)
                self.assertEqual(doc["final_inventory_owned_containers_count"], 1, scenario)
                self.assertIn(CID_LATE, (ev / "final-inventory.txt").read_text(), scenario)
                rem = json.loads(state.read_text())
                self.assertEqual({c["id"] for c in rem}, {CID_UNREL_PLAIN, CID_UNREL_LABELED}, scenario)

    def test_option_b_bounded_observer_shutdown_unknown_state_and_retained_records(self):
        # (a) Tokenless observer -> unknown_unverified, remaining_alive is None, terminated_confirmed is False.
        tokenless = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            env={k: v for k, v in os.environ.items() if k != "WSMCP_QUAL_RUN_TOKEN"},
        )
        try:
            start = qv.read_proc_stat(tokenless.pid)[1]
            with tempfile.TemporaryDirectory(prefix="wsmcp-optb-obs-") as td:
                ev = pathlib.Path(td) / "evidence"
                write_test_evidence_identity(ev)
                ev_pid_file = ev / "events-pid.txt"
                ev_pid_file.write_text(f"{tokenless.pid} {start}\n")
                stop_json = ev / "observer-stop.json"
                rc = qv.cmd_stop_observer(str(ev_pid_file), str(stop_json), "tok-optb-diff", str(ev))
                self.assertNotEqual(rc, 0)
                self.assertIsNone(tokenless.poll())
                doc = json.loads(stop_json.read_text())
                self.assertIs(doc["terminated_confirmed"], False)
                self.assertEqual(doc["process_state"], "unknown_unverified")
                self.assertIsNone(doc["remaining_alive"])
                self.assertIs(doc["timed_out"], False)

                # (c) Exact stop_observer_bounded from qualify_p70.sh returns boundedly and retains events-pid.txt.
                runbook_text = RUNBOOK.read_text()
                m = re.search(r"(stop_observer_bounded\(\) \{.*?\n\})", runbook_text, flags=re.S)
                self.assertIsNotNone(m, "stop_observer_bounded not found in qualify_p70.sh")
                fn_body = m.group(1)
                driver = pathlib.Path(td) / "stop-driver.sh"
                driver.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
VALIDATOR_BIN="{VALIDATOR}"
EVIDENCE_DIR="{ev}"
EVENTS_PID_FILE="{ev_pid_file}"
RUN_TOKEN="tok-optb-diff"
EVENTS_PID="{tokenless.pid}"
OBSERVER_STOP_ATTEMPTED=0
{fn_body}
rc=0
stop_observer_bounded "{stop_json}" || rc=$?
echo "RC=$rc EXIT=$STOP_OBSERVER_EXIT PID_VAR=$EVENTS_PID"
""")
                driver.chmod(0o700)
                t0 = time.monotonic()
                sh_res = subprocess.run([str(driver)], capture_output=True, text=True, timeout=5)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 3.0)
                self.assertEqual(sh_res.returncode, 0)
                self.assertIn("RC=1", sh_res.stdout)
                self.assertIn("EXIT=125", sh_res.stdout)
                self.assertIsNone(tokenless.poll(), "shell stop_observer_bounded must not kill tokenless process")
                self.assertEqual(ev_pid_file.read_text().strip(), f"{tokenless.pid} {start}")

                # (d) Retained unresolved events-pid.txt (tokenless and malformed) fails cmd_cleanup without signaling.
                rc_tok, doc_tok, _ = self._run_cleanup_custom(
                    [], events_pid_text=f"{tokenless.pid} {start}\n", token="tok-optb-diff"
                )
                self.assertNotEqual(rc_tok, 0)
                self.assertIsNone(tokenless.poll(), "cleanup must not signal tokenless observer")
                self.assertGreaterEqual(doc_tok["unresolved_observer_records_count"], 1)
                self.assertEqual(doc_tok["status"], "FAIL")

                rc_mal, doc_mal, _ = self._run_cleanup_custom([], events_pid_text="corrupt-record\n")
                self.assertNotEqual(rc_mal, 0)
                self.assertGreaterEqual(doc_mal["unresolved_observer_records_count"], 1)
                self.assertEqual(doc_mal["status"], "FAIL")
        finally:
            tokenless.terminate()
            tokenless.wait(5)

        # (b) Unreadable /proc stat during stop-observer polling -> bounded timeout, unknown_unverified, remaining_alive None.
        token = f"tok-optb-unread-{os.getpid()}-{time.time_ns()}"
        with tempfile.TemporaryDirectory(prefix="wsmcp-optb-unr-") as td:
            ready = pathlib.Path(td) / "ready"
            owned = subprocess.Popen(
                [
                    sys.executable, "-c",
                    f"import pathlib, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    f"pathlib.Path({str(ready)!r}).write_text('1'); time.sleep(60)",
                ],
                env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": token},
            )
            try:
                r_deadline = time.monotonic() + 5.0
                while not ready.exists() and time.monotonic() < r_deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists())
                start = qv.read_proc_stat(owned.pid)[1]
                ev = pathlib.Path(td) / "evidence"
                write_test_evidence_identity(ev)
                ev_pid_file = ev / "events-pid.txt"
                ev_pid_file.write_text(f"{owned.pid} {start}\n")
                stop_json = ev / "observer-stop.json"
                orig_stat = qv._read_proc_stat_strict
                calls = {"n": 0}
                def flaky_stat(pid):
                    if pid == owned.pid:
                        calls["n"] += 1
                        if calls["n"] >= 2:
                            return "unreadable", None
                    return orig_stat(pid)
                old_dl = os.environ.get("WSMCP_OBSERVER_STOP_DEADLINE_SEC")
                os.environ["WSMCP_OBSERVER_STOP_DEADLINE_SEC"] = "0.3"
                qv._read_proc_stat_strict = flaky_stat
                try:
                    t0 = time.monotonic()
                    rc_unr = qv.cmd_stop_observer(str(ev_pid_file), str(stop_json), token, str(ev))
                    elapsed = time.monotonic() - t0
                finally:
                    qv._read_proc_stat_strict = orig_stat
                    if old_dl is None:
                        os.environ.pop("WSMCP_OBSERVER_STOP_DEADLINE_SEC", None)
                    else:
                        os.environ["WSMCP_OBSERVER_STOP_DEADLINE_SEC"] = old_dl
                self.assertNotEqual(rc_unr, 0)
                self.assertLess(elapsed, 2.5)
                doc_unr = json.loads(stop_json.read_text())
                self.assertIs(doc_unr["terminated_confirmed"], False)
                self.assertEqual(doc_unr["process_state"], "unknown_unverified")
                self.assertIsNone(doc_unr["remaining_alive"])
                self.assertIs(doc_unr["timed_out"], True)
            finally:
                owned.kill()
                owned.wait(5)

    def test_option_b_s3_verified_normal_recycled_tampered_and_shared_deadline(self):
        runbook_text = RUNBOOK.read_text()
        stop_fn = re.search(r"(stop_observer_bounded\(\) \{.*?\n\})", runbook_text, flags=re.S).group(1)
        mono_fn = re.search(r"(ensure_cleanup_deadline_mono\(\) \{.*?\n\})", runbook_text, flags=re.S).group(1)
        run_cl_fn = re.search(r"(run_owned_cleanup\(\) \{.*?\n\})", runbook_text, flags=re.S).group(1)
        trap_fn = re.search(r"(cleanup_trap\(\) \{.*?\n\})", runbook_text, flags=re.S).group(1)

        # (1) Verified normal observer stopped and reaped cleanly via stop_observer_bounded.
        tok_norm = f"tok-s3-norm-{os.getpid()}-{time.time_ns()}"
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-norm-") as td:
            ev = pathlib.Path(td) / "evidence"
            write_test_evidence_identity(ev)
            ev_pid_file = ev / "events-pid.txt"
            stop_json = ev / "observer-stop.json"
            driver = pathlib.Path(td) / "norm.sh"
            driver.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
export WSMCP_QUAL_RUN_TOKEN="{tok_norm}"
VALIDATOR_BIN="{VALIDATOR}"
EVIDENCE_DIR="{ev}"
EVENTS_PID_FILE="{ev_pid_file}"
RUN_TOKEN="{tok_norm}"
OBSERVER_STOP_ATTEMPTED=0
{mono_fn}
{stop_fn}
sleep 60 &
EVENTS_PID=$!
echo "$EVENTS_PID $(python3 "$VALIDATOR_BIN" proc-starttime "$EVENTS_PID")" >"$EVENTS_PID_FILE"
stop_observer_bounded "{stop_json}"
echo "OBS_EXIT=$STOP_OBSERVER_EXIT PID_VAR=$EVENTS_PID"
""")
            driver.chmod(0o700)
            res = subprocess.run([str(driver)], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("PID_VAR=", res.stdout)
            self.assertRegex(res.stdout, r"OBS_EXIT=(0|143)\s+PID_VAR=$")
            self.assertEqual(ev_pid_file.read_text().strip(), "")
            doc = json.loads(stop_json.read_text())
            self.assertIs(doc["terminated_confirmed"], True)
            self.assertEqual(doc["process_state"], "confirmed_terminated")
            self.assertEqual(doc["remaining_alive"], 0)
            self.assertEqual(doc["stop_signal"], "SIGTERM")

        # (2) Recycled/mismatched starttime even with valid run token -> never signaled, retained.
        tok_rec = f"tok-s3-rec-{os.getpid()}-{time.time_ns()}"
        rec_proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": tok_rec},
        )
        try:
            real_start = qv.read_proc_stat(rec_proc.pid)[1]
            wrong_start = str(int(real_start) + 999)
            with tempfile.TemporaryDirectory(prefix="wsmcp-s3-rec-") as td:
                ev = pathlib.Path(td) / "evidence"
                write_test_evidence_identity(ev)
                ev_pid_file = ev / "events-pid.txt"
                ev_pid_file.write_text(f"{rec_proc.pid} {wrong_start}\n")
                stop_json = ev / "observer-stop.json"
                rc = qv.cmd_stop_observer(str(ev_pid_file), str(stop_json), tok_rec, str(ev))
                self.assertNotEqual(rc, 0)
                self.assertIsNone(rec_proc.poll(), "mismatched starttime process must NOT be signaled")
                doc = json.loads(stop_json.read_text())
                self.assertEqual(doc["verification"], "recycled")
                self.assertIs(doc["terminated_confirmed"], False)
                self.assertEqual(doc["process_state"], "unknown_unverified")
                self.assertIsNone(doc["remaining_alive"])
                # Also verify cleanup fails closed on retained recycled record without signaling it.
                rc_cl, doc_cl, _, _ = self._run_cleanup_detail(
                    [], events_pid_text=f"{rec_proc.pid} {wrong_start}\n", token="tok-other"
                )
                self.assertNotEqual(rc_cl, 0)
                self.assertIsNone(rec_proc.poll())
                self.assertGreaterEqual(doc_cl["unresolved_observer_records_count"], 1)
                self.assertEqual(doc_cl["status"], "FAIL")
        finally:
            rec_proc.terminate()
            rec_proc.wait(5)

        # (3) Tampered remaining_alive=0 with failed verification cannot authorize reaping.
        tok_tamp = f"tok-s3-tamp-{os.getpid()}-{time.time_ns()}"
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-tamp-") as td:
            ev = pathlib.Path(td) / "evidence"
            write_test_evidence_identity(ev)
            ev_pid_file = ev / "events-pid.txt"
            stop_json = ev / "observer-stop.json"
            fake_val = pathlib.Path(td) / "fake-val.py"
            fake_val.write_text(
                "import json, sys\n"
                "open(sys.argv[3], 'w').write(json.dumps({'verification': 'no_token', 'terminated_confirmed': False, "
                "'process_state': 'unknown_unverified', 'remaining_alive': 0, 'timed_out': False}))\n"
                "sys.exit(1)\n"
            )
            fake_val.chmod(0o700)
            driver = pathlib.Path(td) / "tamp.sh"
            driver.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
VALIDATOR_BIN="{fake_val}"
EVIDENCE_DIR="{ev}"
EVENTS_PID_FILE="{ev_pid_file}"
RUN_TOKEN="{tok_tamp}"
OBSERVER_STOP_ATTEMPTED=0
{stop_fn}
sleep 60 &
EVENTS_PID=$!
echo "$EVENTS_PID 12345" >"$EVENTS_PID_FILE"
rc=0
stop_observer_bounded "{stop_json}" || rc=$?
alive=0
kill -0 "$EVENTS_PID" 2>/dev/null && alive=1
kill -TERM "$EVENTS_PID" 2>/dev/null || true
wait "$EVENTS_PID" 2>/dev/null || true
echo "RC=$rc EXIT=$STOP_OBSERVER_EXIT ALIVE=$alive RETAINED=$(wc -l <"$EVENTS_PID_FILE" | tr -d ' ')"
""")
            driver.chmod(0o700)
            t0 = time.monotonic()
            res = subprocess.run([str(driver)], capture_output=True, text=True, timeout=5)
            self.assertLess(time.monotonic() - t0, 2.5)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("RC=1", res.stdout)
            self.assertIn("EXIT=125", res.stdout)
            self.assertIn("ALIVE=1", res.stdout)
            self.assertIn("RETAINED=1", res.stdout)

        # (4) SIGTERM-ignoring observer under full cleanup_trap with shared WSMCP_CLEANUP_DEADLINE_SEC=2.5.
        tok_dl = f"tok-s3-dl-{os.getpid()}-{time.time_ns()}"
        unrel = [{"id": CID_UNREL_PLAIN, "name": "other", "instance": "", "workspace": ""}]
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-dl-") as td:
            root = pathlib.Path(td)
            ev = root / "evidence"
            write_test_evidence_identity(ev)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = root / "state.json"
            state.write_text(json.dumps(unrel))
            (ev / "owned-instances.txt").write_text("q12345678-g2\n")
            (ev / "auxiliary-instances.txt").write_text("")
            (ev / "owned-containers.txt").write_text("")
            (ev / "active-procs.jsonl").write_text("")
            ev_pid_file = ev / "events-pid.txt"
            ready = root / "ready"
            driver = root / "shared-dl.sh"
            driver.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
export WSMCP_QUAL_RUN_TOKEN="{tok_dl}"
export WSMCP_CLEANUP_DEADLINE_SEC="2.5"
export WSMCP_CLEANUP_STABILITY_SEC="0.05"
VALIDATOR_BIN="{VALIDATOR}"
EVIDENCE_DIR="{ev}"
REAL_PODMAN="{mock_podman}"
REPO_ROOT="{REPO}"
WORKTREE="{ev}/nonexistent-wt"
RUN_ID="q12345678"
RUN_TOKEN="{tok_dl}"
EVENTS_PID_FILE="{ev_pid_file}"
CLEANUP_RAN=0
OBSERVER_STOP_ATTEMPTED=0
EVENTS_PID=""
{mono_fn}
{run_cl_fn}
{stop_fn}
{trap_fn}
trap cleanup_trap EXIT
python3 -c "import pathlib, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); pathlib.Path('{ready}').write_text('1'); time.sleep(60)" &
EVENTS_PID=$!
for _ in $(seq 1 100); do [ -f "{ready}" ] && break; sleep 0.02; done
echo "$EVENTS_PID $(python3 "$VALIDATOR_BIN" proc-starttime "$EVENTS_PID")" >"$EVENTS_PID_FILE"
exit 0
""")
            driver.chmod(0o700)
            env = {**os.environ, "MOCK_PODMAN_STATE": str(state)}
            t0 = time.monotonic()
            res = subprocess.run([str(driver)], env=env, capture_output=True, text=True, timeout=8)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 4.0)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            stop_doc = json.loads((ev / "observer-stop.json").read_text())
            self.assertEqual(stop_doc["stop_signal"], "SIGKILL")
            self.assertIs(stop_doc["terminated_confirmed"], True)
            self.assertEqual(stop_doc["remaining_alive"], 0)
            cl_doc = json.loads((ev / "cleanup-status.json").read_text())
            self.assertEqual(cl_doc["status"], "PASS")
            rem = json.loads(state.read_text())
            self.assertEqual({c["id"] for c in rem}, {CID_UNREL_PLAIN})

    def test_option_b_evidence_dir_ancestor_replacement_and_symlink_containment(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-optb-anc-") as td:
            base = pathlib.Path(td)
            anc = base / "anc"
            ev_root = anc / "ev-root"
            ev_root.mkdir(parents=True, mode=0o700)
            ev_root.chmod(0o700)
            prep = run_validator("prepare-evidence-dir", str(ev_root), str(REPO), "run1")
            self.assertEqual(prep.returncode, 0, prep.stderr)
            ev = pathlib.Path(prep.stdout.strip())
            orig_ident_text = (ev / "evidence-identity.json").read_text()
            self.assertEqual(run_validator("verify-evidence-dir", str(ev)).returncode, 0)

            mock_podman = base / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = base / "state.json"
            state.write_text("[]")
            env = {**os.environ, "MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05"}

            # (a1) Ancestor renamed and replaced with a new real directory carrying copied evidence-identity.json.
            anc_orig = base / "anc.orig"
            os.rename(anc, anc_orig)
            replaced_ev = base / "anc" / "ev-root" / "run1"
            replaced_ev.mkdir(parents=True, mode=0o700)
            (base / "anc" / "ev-root").chmod(0o700)
            replaced_ev.chmod(0o700)
            (replaced_ev / "evidence-identity.json").write_text(orig_ident_text)
            self.assertNotEqual(run_validator("verify-evidence-dir", str(ev)).returncode, 0)
            cl_rep = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(ev / "wt"),
                "q12345678", "tok", str(os.getpid()), str(ev / "events-pid.txt"), env=env,
            )
            self.assertNotEqual(cl_rep.returncode, 0)
            self.assertFalse((replaced_ev / "cleanup-status.json").exists())
            self.assertNotEqual(run_validator("manifest", str(ev), COMMIT, SCRIPT_SHA, VALIDATOR_SHA).returncode, 0)

            # (a2) Ancestor replaced with a symlink to anc.orig.
            (replaced_ev / "evidence-identity.json").unlink()
            for child in (replaced_ev, base / "anc" / "ev-root", base / "anc"):
                child.rmdir()
            os.symlink(anc_orig, base / "anc")
            self.assertNotEqual(run_validator("verify-evidence-dir", str(ev)).returncode, 0)
            cl_sym = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(ev / "wt"),
                "q12345678", "tok", str(os.getpid()), str(ev / "events-pid.txt"), env=env,
            )
            self.assertNotEqual(cl_sym.returncode, 0)
            self.assertFalse((anc_orig / "ev-root" / "run1" / "cleanup-status.json").exists())

            # Restore original ancestor for sub-element tests.
            os.unlink(base / "anc")
            os.rename(anc_orig, anc)
            self.assertEqual(run_validator("verify-evidence-dir", str(ev)).returncode, 0)

            # (b) scratch replaced with symlink to outside directory containing a canary file.
            outside = base / "outside"
            outside.mkdir(mode=0o700)
            canary = outside / "canary.txt"
            canary.write_text("KEEP-ME")
            (ev / "scratch").rmdir()
            os.symlink(outside, ev / "scratch")
            self.assertNotEqual(run_validator("verify-evidence-dir", str(ev)).returncode, 0)
            cl_scr_sym = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(ev / "no-wt"),
                "q12345678", "tok", str(os.getpid()), str(ev / "events-pid.txt"), env=env,
            )
            self.assertNotEqual(cl_scr_sym.returncode, 0)
            self.assertTrue(canary.exists())
            self.assertEqual(canary.read_text(), "KEEP-ME")
            self.assertEqual(json.loads((ev / "cleanup-status.json").read_text())["status"], "FAIL")

            # (c) scratch replaced with a different real directory (mismatched dev/ino).
            os.unlink(ev / "scratch")
            swapped_scratch = ev / "scratch"
            swapped_scratch.mkdir(mode=0o700)
            swapped_canary = swapped_scratch / "swapped.txt"
            swapped_canary.write_text("KEEP-SWAPPED")
            self.assertNotEqual(run_validator("verify-evidence-dir", str(ev)).returncode, 0)
            cl_scr_ino = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(ev / "no-wt"),
                "q12345678", "tok", str(os.getpid()), str(ev / "events-pid.txt"), env=env,
            )
            self.assertNotEqual(cl_scr_ino.returncode, 0)
            self.assertTrue(swapped_canary.exists())

            # (d) final-inventory.txt replaced with symlink to outside canary file.
            inv_canary = outside / "inv-canary.txt"
            inv_canary.write_text("DO-NOT-OVERWRITE")
            (ev / "final-inventory.txt").unlink()
            os.symlink(inv_canary, ev / "final-inventory.txt")
            cl_inv_sym = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(ev / "no-wt"),
                "q12345678", "tok", str(os.getpid()), str(ev / "events-pid.txt"), env=env,
            )
            self.assertNotEqual(cl_inv_sym.returncode, 0)
            self.assertEqual(inv_canary.read_text(), "DO-NOT-OVERWRITE")
            os.unlink(ev / "final-inventory.txt")

            # (e) worktree replaced with symlink to outside directory.
            os.symlink(outside, ev / "wt-link")
            cl_wt_sym = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(ev / "wt-link"),
                "q12345678", "tok", str(os.getpid()), str(ev / "events-pid.txt"), env=env,
            )
            self.assertNotEqual(cl_wt_sym.returncode, 0)
            doc_wt = json.loads((ev / "cleanup-status.json").read_text())
            self.assertIs(doc_wt["worktree_removed"], False)
            self.assertEqual(doc_wt["status"], "FAIL")
            self.assertTrue(canary.exists())

            # (f) Unignored in-repository evidence root is rejected without leaving a directory behind.
            bad_repo_ev = REPO / "unignored-optb-evidence-check"
            self.assertFalse(bad_repo_ev.exists())
            try:
                prep_bad = run_validator("prepare-evidence-dir", str(bad_repo_ev), str(REPO), "run1")
                self.assertNotEqual(prep_bad.returncode, 0)
                self.assertFalse(bad_repo_ev.exists(), "rejected unignored repo evidence root must not be created")
            finally:
                if bad_repo_ev.exists():
                    bad_repo_ev.rmdir()

            # (g) trace-podman with WSMCP_EVIDENCE_DIR fails closed after ancestor replacement (exit 125).
            ev2_root = base / "tp-anc" / "ev-root"
            ev2_root.mkdir(parents=True, mode=0o700)
            ev2_root.chmod(0o700)
            prep2 = run_validator("prepare-evidence-dir", str(ev2_root), str(REPO), "run2")
            self.assertEqual(prep2.returncode, 0, prep2.stderr)
            ev2 = pathlib.Path(prep2.stdout.strip())
            orig_ident2 = (ev2 / "evidence-identity.json").read_text()
            tp_anc_orig = base / "tp-anc.orig"
            os.rename(base / "tp-anc", tp_anc_orig)
            rep_ev2 = base / "tp-anc" / "ev-root" / "run2"
            rep_ev2.mkdir(parents=True, mode=0o700)
            (base / "tp-anc" / "ev-root").chmod(0o700)
            rep_ev2.chmod(0o700)
            (rep_ev2 / "evidence-identity.json").write_text(orig_ident2)
            tp_env = {
                **os.environ,
                "WSMCP_EVIDENCE_DIR": str(ev2),
                "WSMCP_REAL_PODMAN": str(mock_podman),
                "WSMCP_WORKER_REGISTRY": str(ev2 / "worker-registry.jsonl"),
                "WSMCP_OWNED_CONTAINERS": str(ev2 / "owned-containers.txt"),
                "WSMCP_ALLOWED_INSTANCES": str(ev2 / "owned-instances.txt"),
                "WSMCP_EXPECTED_RUNTIME": "krun",
                "WSMCP_EXPECTED_IMAGE": IMG_MOCK,
                "WSMCP_EXPECTED_INSTANCE": "q12345678-g2",
                "WSMCP_CURRENT_GATE": "g2",
                "WSMCP_CURRENT_REP": "1",
            }
            tp_res = run_validator("trace-podman", "--runtime=krun", "run", "--rm", IMG_MOCK, env=tp_env)
            self.assertEqual(tp_res.returncode, 125)
            self.assertFalse((rep_ev2 / "worker-registry.jsonl").exists())
            self.assertFalse((rep_ev2 / "owned-containers.txt").exists())

            # (h) Nested symlink inside scratch/sub/escape -> outside is unlinked safely; outside canary survives.
            ev3_root = base / "scr-root"
            ev3_root.mkdir(mode=0o700)
            ev3_root.chmod(0o700)
            prep3 = run_validator("prepare-evidence-dir", str(ev3_root), str(REPO), "run3")
            self.assertEqual(prep3.returncode, 0, prep3.stderr)
            ev3 = pathlib.Path(prep3.stdout.strip())
            (ev3 / "scratch" / "sub").mkdir(mode=0o700)
            os.symlink(outside, ev3 / "scratch" / "sub" / "escape")
            cl_nest = run_validator(
                "cleanup", str(ev3), str(mock_podman), str(REPO), str(ev3 / "no-wt"),
                "q12345678", "tok", str(os.getpid()), str(ev3 / "events-pid.txt"), env=env,
            )
            self.assertEqual(cl_nest.returncode, 0, cl_nest.stderr)
            self.assertEqual(list((ev3 / "scratch").iterdir()), [])
            self.assertTrue(canary.exists())
            self.assertEqual(canary.read_text(), "KEEP-ME")

            # (i) Outside canary untouched across normal completion, failure, and SIGTERM trap tests.
            for scenario, want_rc in (("success", 0), ("failure", 7), ("sigterm", 143)):
                scen_root = base / f"s4-trap-{scenario}"
                scen_root.mkdir(mode=0o700)
                scen_root.chmod(0o700)
                p_s = run_validator("prepare-evidence-dir", str(scen_root), str(REPO), "run1")
                self.assertEqual(p_s.returncode, 0, p_s.stderr)
                ev_s = pathlib.Path(p_s.stdout.strip())
                os.symlink(outside, ev_s / "scratch" / "escape-link")
                (ev_s / "owned-instances.txt").write_text("q12345678-g2\n")
                (ev_s / "auxiliary-instances.txt").write_text("")
                (ev_s / "owned-containers.txt").write_text("")
                (ev_s / "active-procs.jsonl").write_text("")
                (ev_s / "events-pid.txt").write_text("")
                action = {
                    "success": "exit 0",
                    "failure": "exit 7",
                    "sigterm": f"sleep 30 &\necho ready > '{scen_root}/ready'\nwait $!",
                }[scenario]
                drv = scen_root / "drv.sh"
                drv.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
export WSMCP_QUAL_RUN_TOKEN="tok-s4-{scenario}"
export MOCK_PODMAN_STATE="{state}"
export WSMCP_CLEANUP_STABILITY_SEC="0.05"
CLEANUP_RAN=0
cleanup_trap() {{
  local orig_rc=$?
  [ "$CLEANUP_RAN" -eq 1 ] && exit "$orig_rc"
  CLEANUP_RAN=1
  set +e
  local c_rc=0
  python3 "{VALIDATOR}" cleanup "{ev_s}" "{mock_podman}" "{REPO}" "{ev_s}/no-wt" "q12345678" "tok-s4-{scenario}" "$$" "{ev_s}/events-pid.txt" || c_rc=$?
  [ "$orig_rc" -ne 0 ] && exit "$orig_rc"
  exit "$c_rc"
}}
trap cleanup_trap EXIT
trap 'exit 143' TERM
{action}
""")
                drv.chmod(0o700)
                if scenario == "sigterm":
                    pr = subprocess.Popen([str(drv)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    dl = time.monotonic() + 5
                    while not (scen_root / "ready").exists() and time.monotonic() < dl:
                        time.sleep(0.02)
                    pr.send_signal(signal.SIGTERM)
                    pr.communicate(timeout=10)
                    got_rc = pr.returncode
                else:
                    got_rc = subprocess.run([str(drv)], capture_output=True, text=True, timeout=10).returncode
                self.assertEqual(got_rc, want_rc, scenario)
                self.assertTrue(canary.exists(), scenario)
                self.assertEqual(canary.read_text(), "KEEP-ME", scenario)
                self.assertEqual(list((ev_s / "scratch").iterdir()), [], scenario)

    def test_option_b_check_native_verified_immutable_id_removal(self):
        # (a) Source-level verification: no name-based podman rm or kept[0] passed to rm.
        src = (SCRIPTS / "check_native.py").read_text()
        self.assertNotIn('"rm", "--force", "--time=0", kept[0]', src)
        self.assertIn("remove_verified_worker_by_id(", src)

        with tempfile.TemporaryDirectory(prefix="wsmcp-optb-native-rm-") as td:
            root = pathlib.Path(td)
            state_path = root / "state.json"
            rm_log = root / "rm.log"
            mock = root / "mock-podman"
            mock.write_text(f"""#!/usr/bin/env python3
import json, os, pathlib, sys
state_file = pathlib.Path({str(state_path)!r})
rm_log = pathlib.Path({str(rm_log)!r})
args = sys.argv[1:]
items = json.loads(state_file.read_text())
if args[0] == "ps":
    filters = [a.split("=", 1)[1] for a in args if a.startswith("--filter=")]
    for c in items:
        ok = True
        for f in filters:
            _, kv = f.split("=", 1)
            k, v = kv.split("=", 1)
            if k == "io.workspaces-mcp.instance" and c["ps_instance"] != v: ok = False
            if k == "io.workspaces-mcp.workspace" and c["ps_workspace"] != v: ok = False
            if k == "io.workspaces-mcp.worker" and c["ps_worker"] != v: ok = False
        if ok:
            print(c["id"])
    sys.exit(0)
if args[0] == "inspect":
    if os.environ.get("MOCK_INSPECT_VANISH") == "1":
        sys.exit(1)
    t = args[-1]
    for c in items:
        if c["id"] == t:
            if c.get("omit_labels"):
                print(json.dumps([{{"Id": c.get("inspect_id", c["id"]), "Name": "/" + c.get("inspect_name", c["ps_worker"]), "Config": {{}}}}]))
                sys.exit(0)
            labels = {{
                "io.workspaces-mcp.instance": c.get("inspect_instance", c["ps_instance"]),
                "io.workspaces-mcp.workspace": c.get("inspect_workspace", c["ps_workspace"]),
                "io.workspaces-mcp.worker": c.get("inspect_worker", c["ps_worker"]),
            }}
            if c.get("drop_worker_label"):
                labels.pop("io.workspaces-mcp.worker", None)
            print(json.dumps([{{
                "Id": c.get("inspect_id", c["id"]),
                "Name": "/" + c.get("inspect_name", c["ps_worker"]),
                "Config": {{"Labels": labels}}
            }}]))
            sys.exit(0)
    sys.exit(1)
if args[0] == "rm":
    t = args[-1]
    with open(rm_log, "a") as fh:
        fh.write(t + "\\n")
    if os.environ.get("MOCK_RM_VANISH") == "1":
        sys.exit(1)
    if os.environ.get("MOCK_RM_STICKY") == "1":
        sys.exit(0)
    new_items = [c for c in items if c["id"] != t]
    state_file.write_text(json.dumps(new_items))
    sys.exit(0 if len(new_items) < len(items) else 1)
if args[0] == "container" and args[1] == "exists":
    t = args[2]
    sys.exit(0 if any(c["id"] == t for c in items) else 1)
sys.exit(2)
""")
            mock.chmod(0o700)

            base_item = {
                "id": CID_A,
                "ps_instance": "inst-1",
                "ps_workspace": "account-1",
                "ps_worker": "wsmcp-inst-1-account-1-abc",
            }
            bystander = {
                "id": CID_UNREL_PLAIN,
                "ps_instance": "other",
                "ps_workspace": "other",
                "ps_worker": "other-app",
            }
            # (b) Positive match with bystander present: removes strictly CID_A and confirms absence.
            state_path.write_text(json.dumps([base_item, bystander]))
            ok, detail = check_native.remove_verified_worker_by_id(str(mock), "inst-1", "account-1", base_item["ps_worker"])
            self.assertTrue(ok, detail)
            self.assertEqual(detail, CID_A)
            self.assertEqual(rm_log.read_text(), f"{CID_A}\n")
            self.assertEqual({c["id"] for c in json.loads(state_path.read_text())}, {CID_UNREL_PLAIN})

            # (c) Exact name-replacement reproduction: CID_B reuses original worker Name with unrelated labels.
            replaced = {
                "id": CID_B,
                "ps_instance": "unrelated-inst",
                "ps_workspace": "other",
                "ps_worker": "other",
                "inspect_name": base_item["ps_worker"],
            }
            state_path.write_text(json.dumps([replaced, bystander]))
            ok_rep, _ = check_native.remove_verified_worker_by_id(str(mock), "inst-1", "account-1", base_item["ps_worker"])
            self.assertFalse(ok_rep)
            self.assertEqual({c["id"] for c in json.loads(state_path.read_text())}, {CID_B, CID_UNREL_PLAIN})
            self.assertEqual(rm_log.read_text(), f"{CID_A}\n")

            # (d) Negative cases: mismatches, missing labels, non-hex ID, non-unique ps result.
            negatives = [
                ("foreign_instance", [{**base_item, "inspect_instance": "foreign"}]),
                ("mismatched_workspace", [{**base_item, "inspect_workspace": "account-2"}]),
                ("mismatched_name", [{**base_item, "inspect_name": "replaced-worker"}]),
                ("missing_labels", [{**base_item, "omit_labels": True}]),
                ("missing_worker_label", [{**base_item, "drop_worker_label": True}]),
                ("non_hex_id", [{**base_item, "id": "short-id"}]),
                ("zero_containers", []),
                ("two_containers", [base_item, {**base_item, "id": CID_B}]),
            ]
            for label, items in negatives:
                state_path.write_text(json.dumps([*items, bystander]))
                ok_n, _ = check_native.remove_verified_worker_by_id(str(mock), "inst-1", "account-1", base_item["ps_worker"])
                self.assertFalse(ok_n, label)
            self.assertEqual(rm_log.read_text(), f"{CID_A}\n")

            # (e) Auto-removal vanish races (inspect vanish, rm vanish) and still-present after rm.
            state_path.write_text(json.dumps([base_item, bystander]))
            os.environ["MOCK_INSPECT_VANISH"] = "1"
            try:
                ok_iv, _ = check_native.remove_verified_worker_by_id(str(mock), "inst-1", "account-1", base_item["ps_worker"])
                self.assertFalse(ok_iv)
            finally:
                os.environ.pop("MOCK_INSPECT_VANISH", None)
            self.assertEqual(rm_log.read_text(), f"{CID_A}\n")

            os.environ["MOCK_RM_VANISH"] = "1"
            try:
                ok_rv, _ = check_native.remove_verified_worker_by_id(str(mock), "inst-1", "account-1", base_item["ps_worker"])
                self.assertFalse(ok_rv)
            finally:
                os.environ.pop("MOCK_RM_VANISH", None)

            os.environ["MOCK_RM_STICKY"] = "1"
            try:
                ok_st, msg_st = check_native.remove_verified_worker_by_id(str(mock), "inst-1", "account-1", base_item["ps_worker"])
                self.assertFalse(ok_st)
                self.assertIn("still present", msg_st)
            finally:
                os.environ.pop("MOCK_RM_STICKY", None)
            # Only CID_A was ever passed to rm; bystander remains untouched.
            self.assertTrue(all(ln.strip() == CID_A for ln in rm_log.read_text().splitlines()))
            self.assertIn(CID_UNREL_PLAIN, {c["id"] for c in json.loads(state_path.read_text())})


class FocusedSafetyRemediationTests(unittest.TestCase):
    def _run_cleanup_env(self, unrel, extra_env=None, owned_lines=None, worktree=None):
        with tempfile.TemporaryDirectory(prefix="wsmcp-focus-cl-") as td:
            root = pathlib.Path(td)
            ev = root / "evidence"
            write_test_evidence_identity(ev)
            (ev / "owned-instances.txt").write_text("q12345678-g2\n")
            (ev / "auxiliary-instances.txt").write_text("q12345678-probe\n")
            (ev / "owned-containers.txt").write_text("\n".join(owned_lines or []) + ("\n" if owned_lines else ""))
            (ev / "active-procs.jsonl").write_text("")
            (ev / "events-pid.txt").write_text("")
            state = root / "state.json"
            state.write_text(json.dumps(unrel))
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            env = {
                **os.environ,
                "MOCK_PODMAN_STATE": str(state),
                "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                **(extra_env or {}),
            }
            wt = str(worktree) if worktree is not None else ""
            res = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), wt,
                "q12345678", env.get("WSMCP_QUAL_RUN_TOKEN", "tok-focus"), str(os.getpid()), str(ev / "events-pid.txt"),
                env=env,
            )
            doc = json.loads((ev / "cleanup-status.json").read_text()) if (ev / "cleanup-status.json").exists() else {}
            inv = (ev / "final-inventory.txt").read_text() if (ev / "final-inventory.txt").exists() else ""
            return res.returncode, doc, inv, json.loads(state.read_text())

    def test_focus_s2_strict_inventory_rejects_both_codex_truncation_cases(self):
        unrel = [{"id": CID_UNREL_PLAIN, "name": "other", "instance": "", "workspace": ""}]
        trunc_cases = [
            ("legacy_after_name", f"{CID_OWNED} wsmcp-run\n"),
            ("legacy_in_labels", f"{CID_OWNED} wsmcp-run map[io.workspaces-mcp.instance:q123\n"),
            ("json_after_name", f'[{{"Id":"{CID_OWNED}","Names":["wsmcp-run"]'),
            ("json_in_labels", f'[{{"Id":"{CID_OWNED}","Names":["wsmcp-run"],"Labels":{{"io.workspaces-mcp.instance":"q123'),
            ("json_missing_labels", json.dumps([{"Id": CID_UNREL_PLAIN, "Names": ["other"]}]) + "\n"),
            ("json_not_array", json.dumps({"Id": CID_UNREL_PLAIN, "Names": ["other"], "Labels": {}}) + "\n"),
            ("empty_output", ""),
        ]
        manifest_helper = ResourceAndManifestTests()
        for label, payload in trunc_cases:
            rc_cl, doc_cl, _, rem_cl = self._run_cleanup_env(
                unrel, extra_env={"MOCK_PODMAN_FINAL_PS_RAW": payload}
            )
            self.assertNotEqual(rc_cl, 0, label)
            self.assertEqual(doc_cl["status"], "FAIL", label)
            self.assertEqual(doc_cl["inventory_status"], "UNAVAILABLE", label)
            self.assertEqual({c["id"] for c in rem_cl}, {CID_UNREL_PLAIN}, label)

            with tempfile.TemporaryDirectory(prefix=f"wsmcp-s2m-{label}-") as td:
                root = pathlib.Path(td) / "run1"
                manifest_helper._build_valid_evidence_dir(root)
                (root / "final-inventory.txt").write_text(payload)
                self.assertEqual(
                    run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA).returncode,
                    1,
                    label,
                )

        # Valid JSON with unrelated containers passes; owned instance or registered CID fails.
        valid_unrel = json.dumps([{"Id": CID_UNREL_PLAIN, "Names": ["other"], "Labels": {"other": "val"}}]) + "\n"
        self.assertEqual(qv.reconcile_inventory_strict(valid_unrel, "test", {"q12345678-g2"}, {CID_OWNED})[0], 0)
        valid_empty_lbl = json.dumps([{"Id": CID_UNREL_PLAIN, "Names": ["other"], "Labels": {}}]) + "\n"
        self.assertEqual(qv.reconcile_inventory_strict(valid_empty_lbl, "test", {"q12345678-g2"}, {CID_OWNED})[0], 0)
        valid_owned = json.dumps([{"Id": CID_LATE, "Names": ["x"], "Labels": {"io.workspaces-mcp.instance": "q12345678-g2"}}]) + "\n"
        self.assertEqual(qv.reconcile_inventory_strict(valid_owned, "test", {"q12345678-g2"}, {CID_OWNED})[0], 1)
        valid_reg = json.dumps([{"Id": CID_OWNED, "Names": ["renamed"], "Labels": {}}]) + "\n"
        self.assertEqual(qv.reconcile_inventory_strict(valid_reg, "test", {"q12345678-g2"}, {CID_OWNED})[0], 1)

    def test_focus_s3_supervised_launch_deadline_and_final_quiescence(self):
        runbook_text = RUNBOOK.read_text()
        rig = re.search(r"(run_in_group\(\) \{.*?\n\})", runbook_text, flags=re.S).group(1)
        self.assertIn("run-supervised", rig)
        self.assertNotIn("kill -TERM", rig)
        self.assertNotIn("wait ", rig)
        stop_fn = re.search(r"(stop_observer_bounded\(\) \{.*?\n\})", runbook_text, flags=re.S).group(1)
        self.assertNotIn("max(0.2", stop_fn)
        self.assertNotIn("--kill-after=2", stop_fn)

        # (a) run-supervised active-proc registration failure terminates SIGTERM-ignoring child via pidfd within bound.
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-sup-") as td:
            ev = pathlib.Path(td) / "evidence"
            write_test_evidence_identity(ev)
            pid_file = ev / "child.pid"
            child_code = (
                f"import pathlib, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(__import__('os').getpid())); time.sleep(60)"
            )
            t0 = time.monotonic()
            res = run_validator(
                "run-supervised", str(ev), "10", "out.log", "err.log", "rc.txt", "gate", "--",
                sys.executable, "-c", child_code,
                env={**os.environ, "WSMCP_TEST_FAIL_ACTIVE_PROC_ADD": "1"},
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(res.returncode, 125, res.stderr)
            self.assertLess(elapsed, 5.0)
            if pid_file.exists():
                cpid = int(pid_file.read_text().strip())
                with self.assertRaises(ProcessLookupError):
                    os.kill(cpid, 0)

        # (b) stop_observer_bounded strictly respects WSMCP_CLEANUP_DEADLINE_MONO (0.4s ahead -> < 1.2s).
        tok = f"tok-s3-clamp-{os.getpid()}-{time.time_ns()}"
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-clamp-") as td:
            ev = pathlib.Path(td) / "evidence"
            write_test_evidence_identity(ev)
            ev_pid_file = ev / "events-pid.txt"
            stop_json = ev / "observer-stop.json"
            obs = subprocess.Popen(
                [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
                env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": tok},
            )
            try:
                start = qv.read_proc_stat(obs.pid)[1]
                ev_pid_file.write_text(f"{obs.pid} {start}\n")
                deadline_mono = f"{time.monotonic() + 0.4:.6f}"
                driver = pathlib.Path(td) / "clamp.sh"
                driver.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
export WSMCP_CLEANUP_DEADLINE_MONO="{deadline_mono}"
VALIDATOR_BIN="{VALIDATOR}"
EVIDENCE_DIR="{ev}"
EVENTS_PID_FILE="{ev_pid_file}"
RUN_TOKEN="{tok}"
EVENTS_PID="{obs.pid}"
OBSERVER_STOP_ATTEMPTED=0
{stop_fn}
rc=0
stop_observer_bounded "{stop_json}" || rc=$?
exit 0
""")
                driver.chmod(0o700)
                t0 = time.monotonic()
                subprocess.run([str(driver)], capture_output=True, text=True, timeout=5)
                self.assertLess(time.monotonic() - t0, 1.2)
            finally:
                obs.kill()
                obs.wait(5)

        # (c) Shared already-expired WSMCP_CLEANUP_DEADLINE_MONO fails cleanup closed.
        expired_mono = f"{time.monotonic() - 1.0:.6f}"
        rc_exp, doc_exp, _, _ = self._run_cleanup_env(
            [], extra_env={"WSMCP_CLEANUP_DEADLINE_MONO": expired_mono}
        )
        self.assertNotEqual(rc_exp, 0)
        self.assertEqual(doc_exp["status"], "FAIL")
        self.assertIs(doc_exp["cleanup_timed_out"], True)
        self.assertIs(doc_exp["final_quiescence_verified"], False)

        # (d) Final quiescence detects a token-bearing creator appearing during cleanup final check.
        fq_tok = f"tok-s3-fq-{os.getpid()}-{time.time_ns()}"
        late_proc = None
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-fq-") as td:
            ev = pathlib.Path(td) / "evidence"
            write_test_evidence_identity(ev)
            (ev / "owned-instances.txt").write_text("q12345678-g2\n")
            (ev / "auxiliary-instances.txt").write_text("")
            (ev / "owned-containers.txt").write_text("")
            (ev / "active-procs.jsonl").write_text("")
            (ev / "events-pid.txt").write_text("")
            state = pathlib.Path(td) / "state.json"
            state.write_text("[]")
            mock_podman = pathlib.Path(td) / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            old_state = os.environ.get("MOCK_PODMAN_STATE")
            old_stab = os.environ.get("WSMCP_CLEANUP_STABILITY_SEC")
            os.environ["MOCK_PODMAN_STATE"] = str(state)
            os.environ["WSMCP_CLEANUP_STABILITY_SEC"] = "0.05"
            # Wrap pathlib.Path.iterdir on /proc to spawn the late process only on the final quiescence scan.
            orig_iterdir = pathlib.Path.iterdir
            proc_scans = {"n": 0}
            def patched_iterdir(self_path):
                nonlocal late_proc
                if str(self_path) == "/proc":
                    proc_scans["n"] += 1
                    if proc_scans["n"] == 4 and late_proc is None:
                        late_proc = subprocess.Popen(
                            [sys.executable, "-c", "import time; time.sleep(60)"],
                            env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": fq_tok},
                        )
                return orig_iterdir(self_path)
            pathlib.Path.iterdir = patched_iterdir
            try:
                rc_fq = qv.cmd_cleanup(
                    str(ev), str(mock_podman), str(REPO), "",
                    "q12345678", fq_tok, str(os.getpid()), str(ev / "events-pid.txt"),
                )
            finally:
                pathlib.Path.iterdir = orig_iterdir
                if late_proc is not None:
                    late_proc.kill()
                    late_proc.wait(5)
                if old_state is None:
                    os.environ.pop("MOCK_PODMAN_STATE", None)
                else:
                    os.environ["MOCK_PODMAN_STATE"] = old_state
                if old_stab is None:
                    os.environ.pop("WSMCP_CLEANUP_STABILITY_SEC", None)
                else:
                    os.environ["WSMCP_CLEANUP_STABILITY_SEC"] = old_stab
            doc_fq = json.loads((ev / "cleanup-status.json").read_text())
            self.assertNotEqual(rc_fq, 0)
            self.assertEqual(doc_fq["status"], "FAIL")
            self.assertIs(doc_fq["final_quiescence_verified"], False)
            self.assertGreaterEqual(doc_fq["final_quiescence_remaining_pids"], 1)

        # (e) check_manifest rejects final_quiescence_verified: False.
        manifest_helper = ResourceAndManifestTests()
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-man-") as td:
            root = pathlib.Path(td) / "run1"
            manifest_helper._build_valid_evidence_dir(root)
            cdoc = json.loads((root / "cleanup-status.json").read_text())
            cdoc["final_quiescence_verified"] = False
            (root / "cleanup-status.json").write_text(json.dumps(cdoc))
            self.assertEqual(run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA).returncode, 1)

    def test_focus_s4_anchored_writes_worktree_and_producer_scratch_replacement(self):
        import measure_idle

        # Static checks: zero shutil.rmtree, zero git worktree remove, zero pathname redirections, zero assert.
        mi_text = (SCRIPTS / "measure_idle.py").read_text()
        qv_text = VALIDATOR.read_text()
        sh_text = RUNBOOK.read_text()
        self.assertNotIn("shutil.rmtree", mi_text)
        self.assertNotIn("worktree remove", qv_text)
        self.assertIsNone(re.search(r'>\s*"\$EVIDENCE_DIR', sh_text))
        for path in (SCRIPTS / "measure_idle.py", VALIDATOR):
            tree = ast.parse(path.read_text(), filename=str(path))
            self.assertFalse(any(isinstance(n, ast.Assert) for n in ast.walk(tree)), str(path))

        # (a) Ancestor replacement immediately before anchored CLI commands leaves decoy sentinel untouched.
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4-cli-") as td:
            base = pathlib.Path(td)
            anc = base / "anc"
            anc.mkdir(mode=0o700)
            ev = anc / "evidence"
            write_test_evidence_identity(ev)
            src_bin = base / "src.bin"
            src_bin.write_bytes(b"binary-payload")
            mock_podman = base / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = base / "state.json"
            state.write_text("[]")
            decoy = base / "decoy"
            decoy_ev = decoy / "evidence"
            (decoy_ev / "bin").mkdir(parents=True)
            sentinel = decoy_ev / "sentinel.txt"
            sentinel.write_text("DO-NOT-TOUCH")
            anc_moved = base / "anc-moved"
            os.rename(anc, anc_moved)
            os.symlink(decoy, anc)
            try:
                env = {**os.environ, "MOCK_PODMAN_STATE": str(state)}
                self.assertNotEqual(run_validator("write-ev", str(ev), "sentinel.txt", env=env).returncode, 0)
                self.assertNotEqual(run_validator("append-ev", str(ev), "sentinel.txt", "extra", env=env).returncode, 0)
                self.assertNotEqual(run_validator("capture-inventory", str(ev), str(mock_podman), "sentinel.txt", env=env).returncode, 0)
                self.assertNotEqual(run_validator("retain-bin", str(ev), str(src_bin), "retained", env=env).returncode, 0)
                self.assertNotEqual(
                    run_validator("run-supervised", str(ev), "5", "sentinel.txt", "e.log", "r.txt", "gate", "--", "true", env=env).returncode,
                    0,
                )
                self.assertEqual(sentinel.read_text(), "DO-NOT-TOUCH")
                self.assertFalse((decoy_ev / "bin" / "retained").exists())
            finally:
                os.unlink(anc)
                os.rename(anc_moved, anc)

        # (b) Symlinked .git inside worktree refuses anchored worktree removal.
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4-wt-") as td:
            base = pathlib.Path(td)
            ev = base / "evidence"
            write_test_evidence_identity(ev)
            outside = base / "outside"
            outside.mkdir()
            wt_sentinel = outside / "keep.txt"
            wt_sentinel.write_text("KEEP")
            wt = ev / "worktree"
            wt.mkdir(mode=0o700)
            os.symlink(wt_sentinel, wt / ".git")
            (ev / "owned-instances.txt").write_text("")
            (ev / "auxiliary-instances.txt").write_text("")
            (ev / "owned-containers.txt").write_text("")
            (ev / "active-procs.jsonl").write_text("")
            (ev / "events-pid.txt").write_text("")
            state = base / "state.json"
            state.write_text("[]")
            mock_podman = base / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            res_wt = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), str(wt),
                "q12345678", "tok-wt", str(os.getpid()), str(ev / "events-pid.txt"),
                env={**os.environ, "MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05"},
            )
            self.assertNotEqual(res_wt.returncode, 0)
            wt_doc = json.loads((ev / "cleanup-status.json").read_text())
            self.assertIs(wt_doc["worktree_removed"], False)
            self.assertEqual(wt_sentinel.read_text(), "KEEP")

        # (c) measure_idle._make_scratch / _remove_scratch: normal cleanup + internal symlink + idempotence.
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4-mi-") as td:
            base = pathlib.Path(td)
            scratch_base = base / "sbase"
            outside = base / "outside"
            outside.mkdir()
            out_target = outside / "target.txt"
            out_target.write_text("SAFE")
            sroot = measure_idle._make_scratch(str(scratch_base), "wsmcp-t-")
            nested = sroot / "a" / "b"
            nested.mkdir(parents=True)
            (nested / "f.txt").write_text("temp")
            os.symlink(out_target, nested / "link")
            self.assertTrue(measure_idle._remove_scratch(sroot))
            self.assertFalse(sroot.exists())
            self.assertEqual(out_target.read_text(), "SAFE")
            self.assertTrue(measure_idle._remove_scratch(sroot))

            # (d) Ancestor replacement immediately before _remove_scratch fails closed.
            anc_base = base / "anc-sbase"
            sroot2 = measure_idle._make_scratch(str(anc_base), "wsmcp-t-")
            moved_base = base / "anc-sbase-moved"
            decoy_base = base / "decoy-sbase"
            decoy_leaf = decoy_base / sroot2.name
            decoy_leaf.mkdir(parents=True)
            decoy_file = decoy_leaf / "keep.txt"
            decoy_file.write_text("DECOY-ANC")
            os.rename(anc_base, moved_base)
            os.symlink(decoy_base, anc_base)
            try:
                self.assertFalse(measure_idle._remove_scratch(sroot2))
                self.assertEqual(decoy_file.read_text(), "DECOY-ANC")
            finally:
                os.unlink(anc_base)
                os.rename(moved_base, anc_base)
                self.assertTrue(measure_idle._remove_scratch(sroot2))

            # (e) Leaf swap immediately before _remove_scratch fails closed.
            leaf_base = base / "leaf-sbase"
            sroot3 = measure_idle._make_scratch(str(leaf_base), "wsmcp-t-")
            moved_leaf = base / "moved-leaf"
            os.rename(sroot3, moved_leaf)
            sroot3.mkdir(mode=0o700)
            leaf_file = sroot3 / "keep.txt"
            leaf_file.write_text("DECOY-LEAF")
            self.assertFalse(measure_idle._remove_scratch(sroot3))
            self.assertEqual(leaf_file.read_text(), "DECOY-LEAF")
            os.unlink(leaf_file)
            sroot3.rmdir()
            os.rename(moved_leaf, sroot3)
            self.assertTrue(measure_idle._remove_scratch(sroot3))


class TestS2InventoryStrictHardening(unittest.TestCase):
    def test_s2_duplicate_json_members_and_duplicate_ownership_keys_rejected(self):
        # Duplicate top-level Id member (owned overwritten by foreign).
        dup_id = (
            '[{"Id": "' + CID_OWNED + '", "Id": "' + CID_UNREL_PLAIN + '", '
            '"Names": ["wsmcp-foreign"], "Labels": {}}]'
        )
        rc, msg, matched = qv.reconcile_inventory_strict(
            dup_id, "final-inventory", forbidden_instances={"q1-g2"}, forbidden_cids={CID_OWNED}
        )
        self.assertEqual(rc, 1)
        self.assertIsNone(matched)
        self.assertIn("duplicate JSON key", msg)

        # Duplicate Labels member.
        dup_labels_member = (
            '[{"Id": "' + CID_UNREL_PLAIN + '", "Names": ["w"], '
            '"Labels": {"io.workspaces-mcp.instance": "q1-g2"}, "Labels": {}}]'
        )
        rc2, msg2, matched2 = qv.reconcile_inventory_strict(
            dup_labels_member, "final-inventory", forbidden_instances={"q1-g2"}
        )
        self.assertEqual(rc2, 1)
        self.assertIsNone(matched2)
        self.assertIn("duplicate JSON key", msg2)

        # Duplicate ownership keys in both orders.
        for pair in (
            '"io.workspaces-mcp.instance": "q1-g2", "io.workspaces-mcp.instance": "foreign"',
            '"io.workspaces-mcp.instance": "foreign", "io.workspaces-mcp.instance": "q1-g2"',
        ):
            raw = '[{"Id": "' + CID_UNREL_PLAIN + '", "Names": ["w"], "Labels": {' + pair + '}}]'
            rc3, msg3, matched3 = qv.reconcile_inventory_strict(
                raw, "final-inventory", forbidden_instances={"q1-g2"}
            )
            self.assertEqual(rc3, 1)
            self.assertIsNone(matched3)
            self.assertIn("duplicate JSON key", msg3)

    def test_s2_truncated_missing_malformed_and_late_containers(self):
        # Truncated JSON mid-name, mid-label, incomplete array.
        for bad in (
            '[{"Id": "' + CID_OWNED + '", "Names": ["wsmcp-tru',
            '[{"Id": "' + CID_OWNED + '", "Names": ["w"], "Labels": {"io.worksp',
            '[{"Id": "' + CID_UNREL_PLAIN + '", "Names": ["w"], "Labels": {}}',
            "",
        ):
            rc, _, matched = qv.reconcile_inventory_strict(bad, "final-inventory", forbidden_instances={"q1-g2"})
            self.assertEqual(rc, 1)
            self.assertIsNone(matched)

        # Missing Labels field rejected.
        missing_labels = json.dumps([{"Id": CID_UNREL_PLAIN, "Names": ["w"]}])
        rc, msg, matched = qv.reconcile_inventory_strict(missing_labels, "final-inventory", forbidden_instances={"q1-g2"})
        self.assertEqual(rc, 1)
        self.assertIsNone(matched)
        self.assertIn("Labels", msg)

        # Registered CID carrying empty, null, or foreign labels still rejected.
        for labels in ({}, None, {"io.workspaces-mcp.instance": "foreign-run"}):
            raw = json.dumps([{"Id": CID_OWNED, "Names": ["renamed"], "Labels": labels}])
            rc, _, matched = qv.reconcile_inventory_strict(
                raw, "final-inventory", forbidden_instances={"q1-g2"}, forbidden_cids={CID_OWNED}
            )
            self.assertEqual(rc, 1)
            self.assertEqual(matched, {CID_OWNED})

        # Late-arriving owned container (unregistered CID with matching instance).
        late = json.dumps([{
            "Id": CID_LATE,
            "Names": ["late-worker"],
            "Labels": {"io.workspaces-mcp.instance": "q1-g2", "io.workspaces-mcp.workspace": "alpha"},
        }])
        rc, _, matched = qv.reconcile_inventory_strict(
            late, "final-inventory", forbidden_instances={"q1-g2"}, forbidden_cids={CID_OWNED}
        )
        self.assertEqual(rc, 1)
        self.assertEqual(matched, {CID_LATE})

        # Ownership-key lookalikes rejected; benign prefixed foreign key allowed and preserved.
        for lookalike in (
            "IO.WORKSPACES-MCP.INSTANCE",
            "io.workspaces-mcp.instance ",
            "io.workspaces-mcp.instance\u200b",
            "Io.Workspaces-Mcp.Workspace",
            "io.workspaces-mcp.worker\t",
        ):
            raw = json.dumps([{"Id": CID_UNREL_PLAIN, "Names": ["w"], "Labels": {lookalike: "q1-g2"}}])
            rc, msg, matched = qv.reconcile_inventory_strict(raw, "final-inventory", forbidden_instances={"q1-g2"})
            self.assertEqual(rc, 1, lookalike)
            self.assertIsNone(matched, lookalike)
            self.assertIn("lookalike", msg)

        benign = json.dumps([{
            "Id": CID_UNREL_PLAIN,
            "Names": ["unrelated"],
            "Labels": {"com.example.io.workspaces-mcp.instance": "q1-g2", "io.workspaces-mcp.instance-note": "q1-g2"},
        }])
        rc, msg, matched = qv.reconcile_inventory_strict(benign, "final-inventory", forbidden_instances={"q1-g2"})
        self.assertEqual(rc, 0, msg)
        self.assertEqual(matched, set())

        # Malformed inventory records (non-array, non-object, bad Id, bad Names, non-string label value, NaN).
        for raw in (
            "{}",
            '["not-an-obj"]',
            json.dumps([{"Id": "short", "Names": ["w"], "Labels": {}}]),
            json.dumps([{"Id": CID_UNREL_PLAIN, "Names": ["has space"], "Labels": {}}]),
            json.dumps([{"Id": CID_UNREL_PLAIN, "Names": [], "Labels": {}}]),
            json.dumps([{"Id": CID_UNREL_PLAIN, "Names": ["w"], "Labels": {"k": 123}}]),
            '[{"Id": "' + CID_UNREL_PLAIN + '", "Names": ["w"], "Labels": {}, "Extra": NaN}]',
            '[{"Id": "' + CID_UNREL_PLAIN + '", "Names": ["w"], "Labels": {}, "Extra": Infinity}]',
        ):
            rc, _, matched = qv.reconcile_inventory_strict(raw, "final-inventory", forbidden_instances={"q1-g2"})
            self.assertEqual(rc, 1, raw)
            self.assertIsNone(matched, raw)

    def test_s2_duplicate_keys_rejected_by_load_json_and_jsonl_strict(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s2-dup-") as td:
            p = pathlib.Path(td) / "dup.json"
            p.write_text('{"a": 1, "a": 2}\n')
            data, err = qv.load_json_result(p)
            self.assertIsNone(data)
            self.assertEqual(err[0], 1)
            self.assertIn("duplicate JSON key", err[1])

            pl = pathlib.Path(td) / "dup.jsonl"
            pl.write_text('{"ok": true}\n{"k": 1, "k": 2}\n')
            rows, err = qv.load_jsonl_strict(pl)
            self.assertIsNone(rows)
            self.assertEqual(err[0], 1)
            self.assertIn("duplicate JSON key", err[1])


class TestS3ObserverAndGateShutdown(unittest.TestCase):
    def _setup_ev_and_podman(self, base):
        ev = base / "ev"
        write_test_evidence_identity(ev)
        (ev / "owned-instances.txt").write_text("q12345678-g2\n")
        (ev / "auxiliary-instances.txt").write_text("q12345678-probe\n")
        (ev / "owned-containers.txt").write_text("")
        (ev / "active-procs.jsonl").write_text("")
        state = base / "state.json"
        state.write_text("[]")
        mock_podman = base / "mock-podman"
        mock_podman.write_text(MOCK_PODMAN)
        mock_podman.chmod(0o700)
        return ev, state, mock_podman

    def test_s3_registration_failure_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-reg-") as td:
            base = pathlib.Path(td)
            ev, _, _ = self._setup_ev_and_podman(base)
            marker = base / "should-not-exist"
            # (a) Mismatched run token in exec-observer.
            res = run_validator(
                "exec-observer", str(ev), "obs.out", "obs.err", "expected-tok",
                "--", sys.executable, "-c", f"open({str(marker)!r}, 'w').write('bad')",
                env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": "wrong-tok"},
            )
            self.assertEqual(res.returncode, 125)
            self.assertFalse(marker.exists())
            self.assertFalse((ev / "observer-ready.txt").exists())

            # (b) Missing observer executable fails before writing observer-ready.txt.
            res2 = run_validator(
                "exec-observer", str(ev), "obs.out", "obs.err", "expected-tok",
                "--", str(base / "nonexistent-binary"),
                env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": "expected-tok"},
            )
            self.assertEqual(res2.returncode, 125)
            self.assertFalse((ev / "observer-ready.txt").exists())

            # (c) run-supervised registration failure terminates launched child and exits 125.
            pid_file = base / "child.pid"
            res3 = run_validator(
                "run-supervised", str(ev), "5", "g.out", "g.err", "g.rc", "gate",
                "--", sys.executable, "-c",
                f"import os,time; open({str(pid_file)!r},'w').write(str(os.getpid())); time.sleep(30)",
                env={**os.environ, "WSMCP_TEST_FAIL_ACTIVE_PROC_ADD": "1"},
            )
            self.assertEqual(res3.returncode, 125)
            if pid_file.exists():
                cpid = int(pid_file.read_text().strip())
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    try:
                        os.kill(cpid, 0)
                        time.sleep(0.02)
                    except ProcessLookupError:
                        break
                with self.assertRaises(ProcessLookupError):
                    os.kill(cpid, 0)

    def test_s3_pidfd_open_failure_fails_closed_and_cleans_up(self):
        import errno as _errno
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-pidfd-") as td:
            base = pathlib.Path(td)
            ev, _, _ = self._setup_ev_and_podman(base)
            orig_pidfd = os.pidfd_open

            def fail_pidfd(_pid, _flags=0):
                raise OSError(_errno.EMFILE, "injected pidfd failure")

            with mock.patch.object(os, "pidfd_open", side_effect=fail_pidfd):
                rc = qv.cmd_run_supervised([
                    str(ev), "5", "g.out", "g.err", "g.rc", "gate", "--", "sleep", "30",
                ])
            self.assertEqual(rc, 125)
            self.assertIs(os.pidfd_open, orig_pidfd)

    def test_s3_interrupted_launch_terminates_unready_observer(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-int-") as td:
            base = pathlib.Path(td)
            ev, _, _ = self._setup_ev_and_podman(base)
            obs_env = {**os.environ, "WSMCP_QUAL_RUN_TOKEN": "tok-int"}
            obs = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                env=obs_env,
                start_new_session=True,
            )
            try:
                waiter = subprocess.Popen(
                    [sys.executable, str(VALIDATOR), "wait-observer-ready", str(ev), str(obs.pid), "tok-int", "10"],
                    env=obs_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                deadline = time.monotonic() + 5.0
                sigterm_bit = 1 << (signal.SIGTERM - 1)
                caught = False
                while time.monotonic() < deadline:
                    try:
                        status_txt = pathlib.Path(f"/proc/{waiter.pid}/status").read_text()
                        for ln in status_txt.splitlines():
                            if ln.startswith("SigCgt:"):
                                if int(ln.split(":", 1)[1].strip(), 16) & sigterm_bit:
                                    caught = True
                                break
                    except OSError:
                        break
                    if caught:
                        break
                    time.sleep(0.01)
                self.assertTrue(caught, "wait-observer-ready did not install SIGTERM handler")
                waiter.send_signal(signal.SIGTERM)
                w_rc = waiter.wait(timeout=5)
                self.assertEqual(w_rc, 128 + signal.SIGTERM)
                obs_rc = obs.wait(timeout=5)
                self.assertNotEqual(obs_rc, 0)
            finally:
                for stream in (waiter.stdout, waiter.stderr):
                    if stream is not None:
                        stream.close()
                if obs.poll() is None:
                    obs.kill()
                    obs.wait(timeout=2)

    def test_s3_exhausted_shutdown_deadline_fails_closed_promptly(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-dl-") as td:
            base = pathlib.Path(td)
            ev, state, mock_podman = self._setup_ev_and_podman(base)
            began = time.monotonic()
            res = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), "",
                "q12345678", "tok-dl", str(os.getpid()), str(ev / "events-pid.txt"),
                env={
                    **os.environ,
                    "MOCK_PODMAN_STATE": str(state),
                    "WSMCP_CLEANUP_DEADLINE_MONO": str(time.monotonic() - 1.0),
                    "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                },
            )
            elapsed = time.monotonic() - began
            self.assertNotEqual(res.returncode, 0)
            self.assertLess(elapsed, 2.0)
            doc = json.loads((ev / "cleanup-status.json").read_text())
            self.assertEqual(doc["status"], "FAIL")
            self.assertIs(doc["cleanup_timed_out"], True)

    def test_s3_child_surviving_termination_retains_active_procs_entry(self):
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-surv-") as td:
            base = pathlib.Path(td)
            ev, _, _ = self._setup_ev_and_podman(base)
            spawned = []
            orig_terminate = qv._terminate_via_pidfd

            def pretend_unconfirmed(pidfd, proc, expected_start, overall_dl):
                spawned.append(proc)
                return False

            try:
                with mock.patch.object(qv, "_terminate_via_pidfd", side_effect=pretend_unconfirmed):
                    rc = qv.cmd_run_supervised([
                        str(ev), "0.1", "g.out", "g.err", "g.rc", "gate", "--", "sleep", "30",
                    ])
                self.assertEqual(rc, 125)
                self.assertEqual((ev / "g.rc").read_text().strip(), "125")
                self.assertEqual(len(spawned), 1)
                proc = spawned[0]
                self.assertIsNone(proc.poll())
                rows, err = qv.load_jsonl_strict(ev / "active-procs.jsonl")
                self.assertIsNone(err)
                self.assertTrue(any(r.get("pid") == proc.pid for r in rows))
            finally:
                self.assertIs(qv._terminate_via_pidfd, orig_terminate)
                for p in spawned:
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=2)

    def test_s3_registry_lock_contention_times_out_bounded(self):
        import fcntl as _fcntl

        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-lock-") as td:
            base = pathlib.Path(td)
            ev, _, _ = self._setup_ev_and_podman(base)
            lock_path = ev / "active-procs.jsonl.lock"
            with open(lock_path, "a") as held:
                _fcntl.flock(held.fileno(), _fcntl.LOCK_EX)
                began = time.monotonic()
                res = run_validator(
                    "active-proc-add", str(ev / "active-procs.jsonl"), str(os.getpid()), "gate",
                    env={**os.environ, "WSMCP_CLEANUP_DEADLINE_MONO": str(time.monotonic() + 0.25)},
                )
                elapsed = time.monotonic() - began
                self.assertEqual(res.returncode, 125)
                self.assertLess(elapsed, 2.0)
                self.assertIn("lock timed out", res.stderr)

    def test_s3_creator_exits_after_late_container_quiescence_before_inventory(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-late-") as td:
            base = pathlib.Path(td)
            ev, state, mock_podman = self._setup_ev_and_podman(base)
            creator = subprocess.run(
                [
                    sys.executable, "-c",
                    "import json, pathlib, sys; "
                    "p = pathlib.Path(sys.argv[1]); "
                    "p.write_text(json.dumps([{'id': sys.argv[2], 'name': 'late-c', 'instance': 'q12345678-g2', 'workspace': 'alpha'}]))",
                    str(state), CID_LATE,
                ],
                env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": "tok-late"},
                check=True,
            )
            self.assertEqual(creator.returncode, 0)
            res = run_validator(
                "cleanup", str(ev), str(mock_podman), str(REPO), "",
                "q12345678", "tok-late", str(os.getpid()), str(ev / "events-pid.txt"),
                env={**os.environ, "MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05"},
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            doc = json.loads((ev / "cleanup-status.json").read_text())
            self.assertEqual(doc["status"], "PASS")
            self.assertIs(doc["final_quiescence_verified"], True)
            self.assertGreaterEqual(doc["final_inventory_captured_at_ns"], doc["final_quiescence_verified_at_ns"])
            self.assertGreaterEqual(doc["removed_owned_containers_count"], 1)
            self.assertEqual(doc["final_inventory_owned_containers_count"], 0)
            self.assertEqual(json.loads(state.read_text()), [])

    def test_s3_failed_termination_followed_by_successful_cleanup_retry(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-retry-") as td:
            base = pathlib.Path(td)
            ev, state, mock_podman = self._setup_ev_and_podman(base)
            tok = "tok-retry-s3"
            child = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": tok},
                start_new_session=True,
            )
            try:
                add_res = run_validator(
                    "active-proc-add", str(ev / "active-procs.jsonl"), str(child.pid), "gate",
                )
                self.assertEqual(add_res.returncode, 0, add_res.stderr)

                # First cleanup has an exhausted deadline: fails closed and retains active-procs.jsonl.
                res1 = run_validator(
                    "cleanup", str(ev), str(mock_podman), str(REPO), "",
                    "q12345678", tok, str(os.getpid()), str(ev / "events-pid.txt"),
                    env={
                        **os.environ,
                        "MOCK_PODMAN_STATE": str(state),
                        "WSMCP_CLEANUP_DEADLINE_MONO": str(time.monotonic() - 1.0),
                        "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                    },
                )
                self.assertNotEqual(res1.returncode, 0)
                doc1 = json.loads((ev / "cleanup-status.json").read_text())
                self.assertEqual(doc1["status"], "FAIL")
                self.assertIsNone(child.poll())
                rows1, err1 = qv.load_jsonl_strict(ev / "active-procs.jsonl")
                self.assertIsNone(err1)
                self.assertTrue(any(r.get("pid") == child.pid for r in rows1))

                # Retry cleanup with fresh budget: terminates retained child, prunes entry, and passes.
                clean_env = {k: v for k, v in os.environ.items() if k != "WSMCP_CLEANUP_DEADLINE_MONO"}
                clean_env.update({"MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05"})
                res2 = run_validator(
                    "cleanup", str(ev), str(mock_podman), str(REPO), "",
                    "q12345678", tok, str(os.getpid()), str(ev / "events-pid.txt"),
                    env=clean_env,
                )
                self.assertEqual(res2.returncode, 0, res2.stderr)
                doc2 = json.loads((ev / "cleanup-status.json").read_text())
                self.assertEqual(doc2["status"], "PASS")
                self.assertEqual(doc2["remaining_owned_pids_count"], 0)
                self.assertIs(doc2["final_quiescence_verified"], True)
                self.assertNotEqual(child.wait(timeout=5), None)
                rows2, err2 = qv.load_jsonl_strict(ev / "active-procs.jsonl")
                self.assertIsNone(err2)
                self.assertEqual(rows2, [])
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=2)


class TestS4EvidenceContainmentHardening(unittest.TestCase):
    def test_s4_no_worktree_prune_in_validator(self):
        code_lines = [ln for ln in VALIDATOR.read_text().splitlines() if not ln.lstrip().startswith("#")]
        code = "\n".join(code_lines)
        self.assertNotIn("worktree prune", code)
        self.assertNotIn('"prune"', code)

    def test_s4_replacement_before_artifact_creation_and_copying(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4-art-") as td:
            base = pathlib.Path(td)
            anc = base / "anc"
            anc.mkdir(mode=0o700)
            ev = anc / "evidence"
            write_test_evidence_identity(ev)
            (ev / "bin" / "mock_worker").write_bytes(b"mock-elf")
            wt = ev / "worktree"
            wt.mkdir(mode=0o700)
            (wt / ".git").write_text("gitdir: /nonexistent/worktrees/run\n")
            (wt / ".mock-image.iid").write_text(IMG_MOCK + "\n")
            self.assertEqual(run_validator("record-worktree-identity", str(ev), "worktree").returncode, 0)

            # Build decoy tree with external canary files.
            decoy = base / "decoy"
            decoy_ev = decoy / "evidence"
            decoy_dest = decoy_ev / "worktree" / "target" / "x86_64-unknown-linux-musl" / "release" / "examples"
            decoy_dest.mkdir(parents=True)
            (decoy_ev / "bin").mkdir(parents=True)
            canary_art = decoy_ev / "g2-mock-image.iid"
            canary_art.write_text("CANARY-IID\n")
            canary_mock = decoy_dest / "mock_worker"
            canary_mock.write_bytes(b"CANARY-MOCK")
            canary_iid = decoy_ev / "worktree" / ".mock-image.iid"
            canary_iid.write_text("CANARY-SRC-IID\n")

            anc_moved = base / "anc-moved"
            os.rename(anc, anc_moved)
            os.symlink(decoy, anc)
            try:
                self.assertNotEqual(run_validator("write-ev", str(ev), "g2-mock-image.iid").returncode, 0)
                self.assertNotEqual(run_validator("stage-worktree-mock", str(ev), "worktree").returncode, 0)
                self.assertNotEqual(
                    run_validator("capture-worktree-iid", str(ev), "worktree", ".mock-image.iid", "g2-mock-image.iid").returncode,
                    0,
                )
                self.assertNotEqual(run_validator("unstage-worktree-mock", str(ev), "worktree").returncode, 0)
                self.assertEqual(canary_art.read_text(), "CANARY-IID\n")
                self.assertEqual(canary_mock.read_bytes(), b"CANARY-MOCK")
                self.assertEqual(canary_iid.read_text(), "CANARY-SRC-IID\n")
            finally:
                os.unlink(anc)
                os.rename(anc_moved, anc)

            # Verify valid dirfd-anchored artifact staging, iid capture, and unstaging succeed cleanly.
            self.assertEqual(run_validator("stage-worktree-mock", str(ev), "worktree").returncode, 0)
            self.assertEqual(
                (wt / "target" / "x86_64-unknown-linux-musl" / "release" / "examples" / "mock_worker").read_bytes(),
                b"mock-elf",
            )
            self.assertEqual(
                run_validator("capture-worktree-iid", str(ev), "worktree", ".mock-image.iid", "g2-mock-image.iid").returncode,
                0,
            )
            self.assertEqual((ev / "g2-mock-image.iid").read_text().strip(), IMG_MOCK)
            self.assertFalse((wt / ".mock-image.iid").exists())
            self.assertEqual(run_validator("unstage-worktree-mock", str(ev), "worktree").returncode, 0)
            self.assertFalse(
                (wt / "target" / "x86_64-unknown-linux-musl" / "release" / "examples" / "mock_worker").exists()
            )

    def test_s4_replacement_before_producer_scratch_ops_and_deletion(self):
        import measure_idle

        with tempfile.TemporaryDirectory(prefix="wsmcp-s4-prod-") as td:
            base = pathlib.Path(td)
            sbase = base / "sbase"
            sroot = measure_idle._make_scratch(str(sbase), "wsmcp-p-")
            measure_idle._scratch_mkdir(sroot, "google", mode=0o700)
            measure_idle._scratch_write_text(sroot, "google/flag", "orig", mode=0o600)

            decoy_base = base / "decoy-sbase"
            decoy_leaf = decoy_base / sroot.name / "google"
            decoy_leaf.mkdir(parents=True)
            canary = decoy_leaf / "flag"
            canary.write_text("CANARY-KEEP")

            moved = base / "sbase-moved"
            os.rename(sbase, moved)
            os.symlink(decoy_base, sbase)
            try:
                with self.assertRaises(OSError):
                    measure_idle._scratch_write_text(sroot, "google/flag", "overwrite")
                with self.assertRaises(OSError):
                    measure_idle._scratch_open_write(sroot, "log")
                with self.assertRaises(OSError):
                    measure_idle._scratch_mkdir(sroot, "sub")
                with self.assertRaises(OSError):
                    measure_idle._scratch_touch(sroot, "google/newflag")
                with self.assertRaises(OSError):
                    measure_idle._scratch_unlink(sroot, "google/flag")
                with self.assertRaises(OSError):
                    measure_idle._scratch_read_text(sroot, "google/flag")
                self.assertFalse(measure_idle._remove_scratch(sroot))
                self.assertEqual(canary.read_text(), "CANARY-KEEP")
                self.assertFalse((decoy_base / sroot.name / "log").exists())
                self.assertFalse((decoy_base / sroot.name / "google" / "newflag").exists())
            finally:
                os.unlink(sbase)
                os.rename(moved, sbase)
                self.assertTrue(measure_idle._remove_scratch(sroot))

    def test_s4_targeted_worktree_cleanup_preserves_unrelated_stale_registration_and_canaries(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4-gitwt-") as td:
            base = pathlib.Path(td)
            repo = base / "repo"
            repo.mkdir(mode=0o700)
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "README.md").write_text("hi\n")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
            sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Create an unrelated stale worktree registration that MUST survive cleanup.
            stale_reg = repo / ".git" / "worktrees" / "unrelated-stale"
            stale_reg.mkdir(parents=True)
            (stale_reg / "gitdir").write_text("/nonexistent/other-session/worktree/.git\n")

            ev = base / "evidence"
            write_test_evidence_identity(ev)
            (ev / "owned-instances.txt").write_text("")
            (ev / "auxiliary-instances.txt").write_text("")
            (ev / "owned-containers.txt").write_text("")
            (ev / "active-procs.jsonl").write_text("")
            (ev / "events-pid.txt").write_text("")
            state = base / "state.json"
            state.write_text("[]")
            mock_podman = base / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)

            wt = ev / "worktree"
            subprocess.run(["git", "-C", str(repo), "worktree", "add", "--detach", "-q", str(wt), sha], check=True)
            self.assertEqual(run_validator("record-worktree-identity", str(ev), "worktree").returncode, 0)
            orig_gitdir_line = (wt / ".git").read_text().strip()
            run_reg = pathlib.Path(orig_gitdir_line[len("gitdir: "):])
            self.assertTrue(run_reg.is_dir())

            # (a) Forged .git pointer pointing at unrelated-stale must be refused without deleting either.
            canary_file = base / "canary.txt"
            canary_file.write_text("KEEP-ME")
            (wt / ".git").write_text(f"gitdir: {stale_reg}\n")
            res_bad = run_validator(
                "cleanup", str(ev), str(mock_podman), str(repo), str(wt),
                "q12345678", "tok-wt2", str(os.getpid()), str(ev / "events-pid.txt"),
                env={**os.environ, "MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05"},
            )
            self.assertNotEqual(res_bad.returncode, 0)
            bad_doc = json.loads((ev / "cleanup-status.json").read_text())
            self.assertIs(bad_doc["worktree_removed"], False)
            self.assertTrue(wt.is_dir())
            self.assertTrue(stale_reg.is_dir())
            self.assertEqual(canary_file.read_text(), "KEEP-ME")

            # (b) Restore real pointer: cleanup removes ONLY run's worktree + registration; unrelated-stale survives.
            (wt / ".git").write_text(orig_gitdir_line + "\n")
            res_ok = run_validator(
                "cleanup", str(ev), str(mock_podman), str(repo), str(wt),
                "q12345678", "tok-wt2", str(os.getpid()), str(ev / "events-pid.txt"),
                env={**os.environ, "MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05"},
            )
            ok_doc = json.loads((ev / "cleanup-status.json").read_text())
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr + json.dumps(ok_doc, indent=1))
            self.assertEqual(ok_doc["status"], "PASS")
            self.assertIs(ok_doc["worktree_removed"], True)
            self.assertFalse(wt.exists())
            self.assertFalse(run_reg.exists())
            self.assertTrue(stale_reg.is_dir())
            self.assertEqual((stale_reg / "gitdir").read_text(), "/nonexistent/other-session/worktree/.git\n")
            self.assertEqual(canary_file.read_text(), "KEEP-ME")


class TestS4ContainmentCoverageExtension(unittest.TestCase):
    """Deterministic S4.2/S4.4/S4.7/S4.8/S4.9/S4.10 regressions (synthetic fixtures only)."""

    @staticmethod
    def _code_lines(path):
        return [ln for ln in pathlib.Path(path).read_text().splitlines() if not ln.lstrip().startswith("#")]

    def test_s4_7_no_global_worktree_prune_in_shell_or_python(self):
        for path in (SCRIPTS / "qualify_p70.sh", VALIDATOR, SCRIPTS / "measure_idle.py"):
            code = "\n".join(self._code_lines(path))
            self.assertNotIn("worktree prune", code, str(path))
            self.assertIsNone(re.search(r"\bgit\b[^\n]*\bprune\b", code), str(path))
            self.assertNotIn('"prune"', code, str(path))
            self.assertNotIn("'prune'", code, str(path))

    def _ev(self, base):
        ev = base / "anc" / "evidence"
        ev.parent.mkdir(mode=0o700)
        write_test_evidence_identity(ev)
        return ev

    def test_s4_2_s4_4_leaf_symlink_and_name_escape_cannot_redirect_writes(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4x-leaf-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            canary = base / "outside-canary.txt"
            canary.write_text("CANARY\n")
            os.symlink(canary, ev / "owned-instances.txt")
            os.symlink(canary, ev / "g0-report.txt")
            r1 = run_validator("append-ev", str(ev), "owned-instances.txt", "inst-x")
            self.assertNotEqual(r1.returncode, 0)
            r2 = subprocess.run([sys.executable, str(VALIDATOR), "write-ev", str(ev), "g0-report.txt"],
                                input="EVIL\n", capture_output=True, text=True)
            self.assertNotEqual(r2.returncode, 0)
            for bad in ("../escape.txt", "sub/x.txt", "..", ".", ""):
                r3 = subprocess.run([sys.executable, str(VALIDATOR), "write-ev", str(ev), bad],
                                    input="EVIL\n", capture_output=True, text=True)
                self.assertNotEqual(r3.returncode, 0, bad)
                r4 = run_validator("append-ev", str(ev), bad, "EVIL")
                self.assertNotEqual(r4.returncode, 0, bad)
            self.assertEqual(canary.read_text(), "CANARY\n")
            self.assertFalse((ev.parent / "escape.txt").exists())
            self.assertTrue(os.path.islink(ev / "owned-instances.txt"))

    def test_s4_9_retain_bin_contained_against_bin_and_ancestor_replacement(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4x-bin-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            src = base / "src-bin"
            src.write_bytes(b"\x7fELF-synthetic")
            # Success: retained copy is byte-identical, 0700, regular, and leaves no temp entries.
            self.assertEqual(run_validator("retain-bin", str(ev), str(src), "mock_worker").returncode, 0)
            kept = ev / "bin" / "mock_worker"
            self.assertEqual(kept.read_bytes(), src.read_bytes())
            self.assertEqual(stat.S_IMODE(os.lstat(kept).st_mode), 0o700)
            self.assertEqual(sorted(os.listdir(ev / "bin")), ["mock_worker"])
            # Destination name escapes refused.
            for bad in ("../x", "a/b", "..", ""):
                self.assertNotEqual(run_validator("retain-bin", str(ev), str(src), bad).returncode, 0, bad)
            # Non-regular destination (symlink leaf) refused; outside target untouched.
            canary = base / "canary-bin"
            canary.write_bytes(b"CANARY")
            os.symlink(canary, ev / "bin" / "linked")
            self.assertNotEqual(run_validator("retain-bin", str(ev), str(src), "linked").returncode, 0)
            self.assertEqual(canary.read_bytes(), b"CANARY")
            # bin/ replaced by a symlink to a decoy directory: refused, decoy untouched.
            decoy = base / "decoy-bin"
            decoy.mkdir()
            os.rename(ev / "bin", base / "bin-moved")
            os.symlink(decoy, ev / "bin")
            try:
                self.assertNotEqual(run_validator("retain-bin", str(ev), str(src), "mock_worker2").returncode, 0)
                self.assertEqual(os.listdir(decoy), [])
            finally:
                os.unlink(ev / "bin")
                os.rename(base / "bin-moved", ev / "bin")
            # Ancestor replacement: refused, decoy tree untouched.
            anc = ev.parent
            decoy_anc = base / "decoy-anc"
            (decoy_anc / "evidence" / "bin").mkdir(parents=True)
            os.rename(anc, base / "anc-moved")
            os.symlink(decoy_anc, anc)
            try:
                self.assertNotEqual(run_validator("retain-bin", str(ev), str(src), "mock_worker3").returncode, 0)
                self.assertEqual(os.listdir(decoy_anc / "evidence" / "bin"), [])
            finally:
                os.unlink(anc)
                os.rename(base / "anc-moved", anc)

    def test_s4_9_s4_10_inventory_capture_contained_and_fails_closed_with_diagnostics(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4x-inv-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            failing = base / "failing-podman"
            failing.write_text("#!/bin/sh\necho 'synthetic podman failure' >&2\nexit 125\n")
            failing.chmod(0o700)
            res = run_validator("capture-inventory", str(ev), str(failing), "baseline-inventory.txt")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("UNAVAILABLE", (ev / "baseline-inventory.txt").read_text())
            self.assertIn("synthetic podman failure", (ev / "baseline-inventory.txt.stderr.log").read_text())
            # Malformed (non-JSON) inventory is retained verbatim but never treated as a pass.
            garbage = base / "garbage-podman"
            garbage.write_text("#!/bin/sh\necho 'not-json'\n")
            garbage.chmod(0o700)
            res2 = run_validator("capture-inventory", str(ev), str(garbage), "post-inventory.txt")
            self.assertNotEqual(res2.returncode, 0)
            self.assertEqual((ev / "post-inventory.txt").read_text().strip(), "not-json")
            # Ancestor replacement before capture: refused, decoy untouched.
            ok = base / "ok-podman"
            ok.write_text("#!/bin/sh\necho '[]'\n")
            ok.chmod(0o700)
            anc = ev.parent
            decoy_anc = base / "decoy-anc"
            (decoy_anc / "evidence").mkdir(parents=True)
            os.rename(anc, base / "anc-moved")
            os.symlink(decoy_anc, anc)
            try:
                self.assertNotEqual(run_validator("capture-inventory", str(ev), str(ok), "final-inventory.txt").returncode, 0)
                self.assertEqual(os.listdir(decoy_anc / "evidence"), [])
            finally:
                os.unlink(anc)
                os.rename(base / "anc-moved", anc)
            self.assertEqual(run_validator("capture-inventory", str(ev), str(ok), "final-inventory.txt").returncode, 0)
            self.assertEqual((ev / "final-inventory.txt").read_text().strip(), "[]")

    def test_s4_8_scratch_creation_rejects_symlinked_or_unsafe_base_and_removal_is_confined(self):
        import measure_idle

        with tempfile.TemporaryDirectory(prefix="wsmcp-s4x-scr-") as td:
            base = pathlib.Path(td)
            real = base / "real-base"
            real.mkdir(mode=0o700)
            link = base / "link-base"
            os.symlink(real, link)
            with self.assertRaises(OSError):
                measure_idle._make_scratch(str(link), "wsmcp-p-")
            self.assertEqual(os.listdir(real), [])
            loose = base / "loose-base"
            loose.mkdir()
            loose.chmod(0o777)
            with self.assertRaises(OSError):
                measure_idle._make_scratch(str(loose), "wsmcp-p-")
            self.assertEqual(os.listdir(loose), [])
            # Leaf replacement after creation: removal refuses and leaves the substituted target intact.
            sbase = base / "sbase"
            sroot = measure_idle._make_scratch(str(sbase), "wsmcp-p-")
            self.assertEqual(stat.S_IMODE(os.lstat(sbase / sroot.name).st_mode), 0o700)
            measure_idle._scratch_write_text(sroot, "keep", "x", mode=0o600)
            victim = base / "victim"
            victim.mkdir()
            (victim / "precious").write_text("KEEP")
            os.rename(sbase / sroot.name, base / "moved-leaf")
            os.symlink(victim, sbase / sroot.name)
            try:
                self.assertFalse(measure_idle._remove_scratch(sroot))
                self.assertEqual((victim / "precious").read_text(), "KEEP")
            finally:
                os.unlink(sbase / sroot.name)
                os.rename(base / "moved-leaf", sbase / sroot.name)
            self.assertTrue(measure_idle._remove_scratch(sroot))
            self.assertFalse((sbase / sroot.name).exists())
            self.assertTrue(sbase.is_dir())


class TestS5NativeRecoveryCoverage(unittest.TestCase):
    def test_s5_recovery_scenarios_and_replacement_call(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s5-rec-") as td:
            root = pathlib.Path(td)
            state_path = root / "state.json"
            rm_log = root / "rm.log"
            mock = root / "mock-podman"
            mock.write_text(f"""#!/usr/bin/env python3
import json, os, pathlib, sys
state_file = pathlib.Path({str(state_path)!r})
rm_log = pathlib.Path({str(rm_log)!r})
args = sys.argv[1:]
items = json.loads(state_file.read_text())
if args[0] == "ps":
    filters = [a.split("=", 1)[1] for a in args if a.startswith("--filter=")]
    for c in items:
        ok = True
        for f in filters:
            _, kv = f.split("=", 1)
            k, v = kv.split("=", 1)
            if k == "io.workspaces-mcp.instance" and c["ps_instance"] != v: ok = False
            if k == "io.workspaces-mcp.workspace" and c["ps_workspace"] != v: ok = False
            if k == "io.workspaces-mcp.worker" and c["ps_worker"] != v: ok = False
        if ok:
            print(c["id"])
    sys.exit(0)
if args[0] == "inspect":
    t = args[-1]
    if os.environ.get("MOCK_VANISH_BEFORE_INSPECT") == "1":
        state_file.write_text(json.dumps([c for c in items if c["id"] != t]))
        sys.exit(1)
    for c in items:
        if c["id"] == t:
            labels = {{
                "io.workspaces-mcp.instance": c["inspect_instance"],
                "io.workspaces-mcp.workspace": c["inspect_workspace"],
                "io.workspaces-mcp.worker": c["inspect_worker"],
            }}
            print(json.dumps([{{
                "Id": c["id"],
                "Name": "/" + c["inspect_name"],
                "Config": {{"Labels": labels}},
            }}]))
            sys.exit(0)
    sys.exit(1)
if args[0] == "rm":
    t = args[-1]
    with open(rm_log, "a") as fh:
        fh.write(t + "\\n")
    if os.environ.get("MOCK_VANISH_BEFORE_RM") == "1":
        state_file.write_text(json.dumps([c for c in items if c["id"] != t]))
        sys.exit(1)
    new_items = [c for c in items if c["id"] != t]
    state_file.write_text(json.dumps(new_items))
    sys.exit(0 if len(new_items) < len(items) else 1)
if args[0] == "container" and args[1] == "exists":
    t = args[2]
    sys.exit(0 if any(c["id"] == t for c in items) else 1)
sys.exit(2)
""")
            mock.chmod(0o700)

            def mk_item(cid, name, inst, ws, wname, ins_inst=None, ins_ws=None, ins_wname=None, ins_name=None):
                return {
                    "id": cid,
                    "ps_instance": inst,
                    "ps_workspace": ws,
                    "ps_worker": wname,
                    "inspect_instance": inst if ins_inst is None else ins_inst,
                    "inspect_workspace": ws if ins_ws is None else ins_ws,
                    "inspect_worker": wname if ins_wname is None else ins_wname,
                    "inspect_name": name if ins_name is None else ins_name,
                }

            # (1) Same-name foreign container replacement refused; container untouched.
            foreign = mk_item(CID_UNREL_LABELED, "wsmcp-inst-account-1-a", "other-inst", "account-1", "wsmcp-inst-account-1-a")
            state_path.write_text(json.dumps([foreign]))
            ok, msg = check_native.remove_verified_worker_by_id(str(mock), "inst", "account-1", "wsmcp-inst-account-1-a")
            self.assertFalse(ok)
            self.assertIn("found 0", msg)
            self.assertFalse(rm_log.exists())

            # (2) Mismatched ownership labels (instance, workspace, worker) refused; container untouched.
            for field, val in (("ins_inst", "other"), ("ins_ws", "other-ws"), ("ins_wname", "other-worker")):
                kwargs = {field: val}
                bad = mk_item(CID_A, "wsmcp-inst-account-1-a", "inst", "account-1", "wsmcp-inst-account-1-a", **kwargs)
                state_path.write_text(json.dumps([bad]))
                ok, _ = check_native.remove_verified_worker_by_id(str(mock), "inst", "account-1", "wsmcp-inst-account-1-a")
                self.assertFalse(ok, field)
                self.assertFalse(rm_log.exists())

            # (3) Container disappearance during removal (vanish before inspect and before rm) fails without name rm.
            vanish = mk_item(CID_A, "wsmcp-inst-account-1-a", "inst", "account-1", "wsmcp-inst-account-1-a")
            state_path.write_text(json.dumps([vanish]))
            old_env = os.environ.get("MOCK_VANISH_BEFORE_INSPECT")
            os.environ["MOCK_VANISH_BEFORE_INSPECT"] = "1"
            try:
                ok, _ = check_native.remove_verified_worker_by_id(str(mock), "inst", "account-1", "wsmcp-inst-account-1-a")
                self.assertFalse(ok)
            finally:
                if old_env is None:
                    os.environ.pop("MOCK_VANISH_BEFORE_INSPECT", None)
                else:
                    os.environ["MOCK_VANISH_BEFORE_INSPECT"] = old_env
            self.assertFalse(rm_log.exists())

            state_path.write_text(json.dumps([vanish]))
            old_env2 = os.environ.get("MOCK_VANISH_BEFORE_RM")
            os.environ["MOCK_VANISH_BEFORE_RM"] = "1"
            try:
                ok, _ = check_native.remove_verified_worker_by_id(str(mock), "inst", "account-1", "wsmcp-inst-account-1-a")
                self.assertFalse(ok)
            finally:
                if old_env2 is None:
                    os.environ.pop("MOCK_VANISH_BEFORE_RM", None)
                else:
                    os.environ["MOCK_VANISH_BEFORE_RM"] = old_env2
            self.assertEqual(rm_log.read_text(), f"{CID_A}\n")

            # (4) Successful recovery removal followed by a replacement worker call (new CID & name) leaves foreign untouched.
            old_w = mk_item(CID_A, "wsmcp-inst-account-1-old", "inst", "account-1", "wsmcp-inst-account-1-old")
            unrelated = mk_item(CID_UNREL_PLAIN, "unrelated-svc", "other-inst", "other", "unrelated-svc")
            state_path.write_text(json.dumps([old_w, unrelated]))
            ok1, det1 = check_native.remove_verified_worker_by_id(str(mock), "inst", "account-1", "wsmcp-inst-account-1-old")
            self.assertTrue(ok1, det1)
            self.assertEqual(det1, CID_A)
            # Replacement worker starts with a distinct CID and name.
            repl_w = mk_item(CID_B, "wsmcp-inst-account-1-new", "inst", "account-1", "wsmcp-inst-account-1-new")
            cur = json.loads(state_path.read_text())
            cur.append(repl_w)
            state_path.write_text(json.dumps(cur))
            ok2, det2 = check_native.remove_verified_worker_by_id(str(mock), "inst", "account-1", "wsmcp-inst-account-1-new")
            self.assertTrue(ok2, det2)
            self.assertEqual(det2, CID_B)
            remaining = json.loads(state_path.read_text())
            self.assertEqual([c["id"] for c in remaining], [CID_UNREL_PLAIN])


class TestS6EvidenceIntegrity(unittest.TestCase):
    def _manifest_rc(self, mutate_fn):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ResourceAndManifestTests()._build_valid_evidence_dir(root)
            mutate_fn(root)
            return run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)

    def test_s6_1_timing_sampling_and_numeric_rejection(self):
        sec = 1_000_000_000
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "res.json"
            valid = make_resource_doc("q12345678-g3", "synthetic-mock")
            args = (
                "resource", str(p), COMMIT, "3" * 64, "3000000", "krun",
                IMG_MOCK, "synthetic-mock", "q12345678-g3", "/evidence/bin/workspaces-mcp",
            )
            p.write_text(json.dumps(valid))
            self.assertEqual(run_validator(*args).returncode, 0)

            def write_mut(fn, want_rc, label):
                doc = json.loads(json.dumps(valid))
                fn(doc)
                p.write_text(json.dumps(doc))
                res = run_validator(*args)
                self.assertEqual(res.returncode, want_rc, f"{label}: {res.stdout}")

            # Missing sample_timestamps_ns -> PARTIAL (2)
            write_mut(lambda d: d["cold"].pop("sample_timestamps_ns"), 2, "missing_sample_ts")
            # Forged short wall-clock window
            write_mut(
                lambda d: d["cold"].update(window_finished_ns=d["cold"]["window_started_ns"] + 800_000),
                1,
                "forged_short_window",
            )
            # Duplicate sample timestamps
            write_mut(
                lambda d: d["cold"]["sample_timestamps_ns"].__setitem__(5, d["cold"]["sample_timestamps_ns"][4]),
                1,
                "duplicate_sample_ts",
            )
            # Reversed/non-monotonic sample timestamps
            write_mut(
                lambda d: d["cold"]["sample_timestamps_ns"].__setitem__(5, d["cold"]["sample_timestamps_ns"][3]),
                1,
                "reversed_sample_ts",
            )
            # Bunched samples (span < 165s)
            write_mut(
                lambda d: d["cold"].update(
                    sample_timestamps_ns=[d["cold"]["window_started_ns"] + i * 500_000_000 for i in range(1, 181)]
                ),
                1,
                "bunched_samples",
            )
            # Large sampling gap (> 15s)
            def make_gap(d):
                ts = list(d["cold"]["sample_timestamps_ns"])
                ts[100:] = [t + 16 * sec for t in ts[100:]]
                d["cold"]["sample_timestamps_ns"] = ts
                d["cold"]["window_finished_ns"] = ts[-1] + sec
                d["cold"]["elapsed_seconds"] = 196.0
                d["cold"]["cpu_percent_of_one_core"] = 0.0
            write_mut(make_gap, 1, "large_sample_gap")
            # Insufficient sample count
            write_mut(
                lambda d: d["cold"].update(
                    sample_count=179,
                    sample_timestamps_ns=d["cold"]["sample_timestamps_ns"][:179],
                ),
                1,
                "insufficient_samples",
            )
            # Short settle duration (< 28.5s)
            write_mut(
                lambda d: d["cold"].update(
                    settle_elapsed_seconds=5.0,
                    settle_finished_ns=d["cold"]["settle_started_ns"] + 5 * sec,
                ),
                1,
                "short_settle",
            )
            # Negative duration & boolean numeric field
            write_mut(lambda d: d.update(shutdown_duration_ms=-1.0), 1, "negative_duration")
            write_mut(lambda d: d["cold"].update(settle_elapsed_seconds=True), 1, "bool_settle")

            # Raw non-finite numeric literals (NaN, Infinity, -Infinity)
            for token in ("NaN", "Infinity", "-Infinity"):
                raw = json.dumps(valid).replace('"elapsed_seconds": 180.0', f'"elapsed_seconds": {token}', 1)
                p.write_text(raw)
                self.assertEqual(run_validator(*args).returncode, 1, token)

    def test_s6_1_measure_idle_sample_emits_required_fields(self):
        import measure_idle
        res = measure_idle.sample(os.getpid(), 0, 2)
        for key in ("settle_started_ns", "settle_finished_ns", "settle_elapsed_seconds", "sample_timestamps_ns"):
            self.assertIn(key, res)
        self.assertGreaterEqual(res["settle_finished_ns"], res["settle_started_ns"])
        self.assertGreaterEqual(res["settle_elapsed_seconds"], 0.0)
        ts = res["sample_timestamps_ns"]
        self.assertEqual(len(ts), 2)
        self.assertLess(ts[0], ts[1])
        self.assertGreaterEqual(ts[0], res["window_started_ns"])
        self.assertLessEqual(ts[1], res["window_finished_ns"])

    def test_s6_2_and_s6_3_manifest_rejects_integrity_violations(self):
        def dup_json_key(path, k, v):
            text = path.read_text().strip()
            assert_prefix = text[:-1]
            path.write_text(f'{assert_prefix}, "{k}": {json.dumps(v)}}}\n')

        cases = [
            ("dup_key_provenance", lambda r: dup_json_key(r / "g0-provenance.json", "commit", COMMIT)),
            ("dup_key_resource", lambda r: dup_json_key(r / "g3-idle-synthetic.json", "cycles", 100)),
            ("dup_key_cleanup", lambda r: dup_json_key(r / "cleanup-status.json", "status", "PASS")),
            ("nonzero_worktree_exit", lambda r: (r / "g0-worktree.exitcode").write_text("128\n")),
            ("nonzero_probe_create_exit", lambda r: (r / "g0-probe-create.exitcode").write_text("1\n")),
            ("nonzero_barrier_exit", lambda r: (r / "observer-barrier.exitcode").write_text("1\n")),
            ("nonzero_g1_test_exit", lambda r: (r / "g1-test.exitcode").write_text("101\n")),
            ("missing_worktree_exit", lambda r: (r / "g0-worktree.exitcode").unlink()),
            ("missing_barrier_stderr", lambda r: (r / "observer-barrier.stderr.log").unlink()),
            ("missing_barrier_exit", lambda r: (r / "observer-barrier.exitcode").unlink()),
            ("missing_probe_create_exit", lambda r: (r / "g0-probe-create.exitcode").unlink()),
            ("missing_g1_build_stderr", lambda r: (r / "g1-build.stderr.log").unlink()),
            (
                "g1_build_metadata_mismatch",
                lambda r: (lambda d: (d.update(build_command="cargo build"), (r / "g1-binary-metadata.json").write_text(json.dumps(d))))(
                    json.loads((r / "g1-binary-metadata.json").read_text())
                ),
            ),
            (
                "mock_image_missing_pull_never",
                lambda r: (r / "g2-build-mock-image.args.txt").write_text(
                    (r / "g2-build-mock-image.args.txt").read_text().replace("--pull=never ", "")
                ),
            ),
            (
                "mock_worker_missing_musl",
                lambda r: (r / "g2-build-mock-worker.args.txt").write_text(
                    "cargo build --release --locked --example mock_worker\n"
                ),
            ),
            (
                "g3_wrong_binary_arg",
                lambda r: (r / "g3-idle-synthetic.args.txt").write_text(
                    (r / "g3-idle-synthetic.args.txt").read_text().replace(str(r / "bin" / "workspaces-mcp"), "/wrong/bin")
                ),
            ),
            (
                "g3_wrong_cycles_arg",
                lambda r: (r / "g3-idle-synthetic.args.txt").write_text(
                    (r / "g3-idle-synthetic.args.txt").read_text().replace("--cycles 100", "--cycles 10")
                ),
            ),
            ("inconsistent_mock_iid", lambda r: (r / "g2-mock-image.iid").write_text(IMG_WRONG + "\n")),
            (
                "missing_cleanup_timestamps",
                lambda r: (lambda d: (d.pop("final_quiescence_verified_at_ns"), (r / "cleanup-status.json").write_text(json.dumps(d))))(
                    json.loads((r / "cleanup-status.json").read_text())
                ),
            ),
            (
                "reversed_quiescence_inventory_timestamps",
                lambda r: (lambda d: (d.update(final_inventory_captured_at_ns=d["final_quiescence_verified_at_ns"] - 1), (r / "cleanup-status.json").write_text(json.dumps(d))))(
                    json.loads((r / "cleanup-status.json").read_text())
                ),
            ),
            (
                "contradictory_cleanup_quiescence",
                lambda r: (lambda d: (d.update(final_quiescence_verified=False), (r / "cleanup-status.json").write_text(json.dumps(d))))(
                    json.loads((r / "cleanup-status.json").read_text())
                ),
            ),
            (
                "contradictory_cleanup_final_count",
                lambda r: (lambda d: (d.update(final_inventory_owned_containers_count=1), (r / "cleanup-status.json").write_text(json.dumps(d))))(
                    json.loads((r / "cleanup-status.json").read_text())
                ),
            ),
            (
                "foreign_img_prov_run_id",
                lambda r: (lambda d: (d.update(run_id="q99999999"), (r / "image-provenance.json").write_text(json.dumps(d))))(
                    json.loads((r / "image-provenance.json").read_text())
                ),
            ),
            (
                "foreign_observer_run_id",
                lambda r: (lambda d: (d.update(run_id="q99999999"), (r / "observer-status.json").write_text(json.dumps(d))))(
                    json.loads((r / "observer-status.json").read_text())
                ),
            ),
            (
                "foreign_cleanup_run_id",
                lambda r: (lambda d: (d.update(run_id="q99999999"), (r / "cleanup-status.json").write_text(json.dumps(d))))(
                    json.loads((r / "cleanup-status.json").read_text())
                ),
            ),
            (
                "foreign_owned_containers_instance",
                lambda r: (r / "owned-containers.txt").write_text(
                    (r / "owned-containers.txt").read_text() + f"{CID_UNREL_PLAIN} foreign-inst other\n"
                ),
            ),
        ]
        for label, mutate in cases:
            res = self._manifest_rc(mutate)
            self.assertNotEqual(res.returncode, 0, f"manifest must reject {label}: {res.stdout}")



class TestS3RemediationDeadlineAndRegistry(unittest.TestCase):
    """S3 remediation: floored absolute-deadline observer limits and exact confirmed-gone registry pruning."""

    def _setup(self, base):
        return TestS3ObserverAndGateShutdown._setup_ev_and_podman(self, base)

    def _cleanup(self, ev, state, mock_podman, tok):
        env = {k: v for k, v in os.environ.items() if k != "WSMCP_CLEANUP_DEADLINE_MONO"}
        env.update({"MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                    "WSMCP_CLEANUP_DEADLINE_SEC": "8"})
        res = run_validator("cleanup", str(ev), str(mock_podman), str(REPO), "", "q12345678", tok,
                            str(os.getpid()), str(ev / "events-pid.txt"), env=env)
        text = (ev / "cleanup-status.json").read_text()
        self.assertNotIn(tok, text)
        return res, json.loads(text)

    def test_s3_observer_stop_limits_never_exceed_remaining_budget(self):
        for rem in (-1.0, 0.0, 0.001, 0.02, 0.021, 0.022, 0.05, 0.051, 0.0516, 0.0999, 0.25, 1.0, 2.3456, 15.0, 60.0):
            tl, ka = qv.compute_observer_stop_limits(rem)
            self.assertIsInstance(tl, int)
            self.assertIsInstance(ka, int)
            if tl == 0:
                self.assertEqual(ka, 0, rem)
                continue
            self.assertGreaterEqual(ka, 1, rem)
            self.assertLessEqual(tl + ka + 20, math.floor(rem * 1000), rem)
            self.assertLessEqual(tl + ka, 15000, rem)
        self.assertEqual(qv.compute_observer_stop_limits(float("nan")), (0, 0))
        self.assertEqual(qv.compute_observer_stop_limits(float("inf")), (0, 0))

    def test_s3_observer_stop_limits_cli_floors_against_absolute_deadline(self):
        for rem in (0.051, 0.0516, 0.3, 2.3456):
            deadline = time.monotonic() + rem
            res = run_validator("observer-stop-limits", f"{deadline:.6f}")
            self.assertEqual(res.returncode, 0, res.stderr)
            tl_s, ka_s = res.stdout.split()
            total = float(tl_s) + float(ka_s)
            self.assertLessEqual(total, rem, (rem, res.stdout))
        res = run_validator("observer-stop-limits", f"{time.monotonic() - 1:.6f}")
        self.assertEqual(res.stdout.split(), ["0", "0"])
        res = run_validator("bounded-seconds", f"{time.monotonic() + 0.0519:.6f}", "2.0")
        self.assertLessEqual(float(res.stdout), 0.0519)

    def test_s3_shell_observer_shutdown_has_no_floor_or_fixed_kill_after_overrun(self):
        body = (REPO / "scripts" / "qualify_p70.sh").read_text()
        fn = body[body.index("stop_observer_bounded() {"):body.index("cleanup_trap() {")]
        self.assertNotIn("max(0.05", fn)
        self.assertNotIn("max(0.2", fn)
        self.assertNotIn("--kill-after=2", fn)
        self.assertIn("observer-stop-limits", fn)
        self.assertIn("bounded-seconds", fn)

    def test_s3_retry_prunes_exact_confirmed_gone_registry_entry(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-gone-") as td:
            base = pathlib.Path(td)
            ev, state, mock_podman = self._setup(base)
            tok = "tok-gone-s3"
            child = subprocess.Popen([sys.executable, "-c", "pass"], env={**os.environ, "WSMCP_QUAL_RUN_TOKEN": tok})
            add = run_validator("active-proc-add", str(ev / "active-procs.jsonl"), str(child.pid), "gate")
            self.assertEqual(add.returncode, 0, add.stderr)
            child.wait(timeout=5)  # exited and reaped: exact entry is confirmed gone
            other = {"pid": 2 ** 22 + 7, "starttime": "1", "role": "unrelated-keep"}
            rows0, _ = qv.load_jsonl_strict(ev / "active-procs.jsonl")
            with open(ev / "active-procs.jsonl", "a") as fh:
                fh.write(json.dumps(other) + "\n")
            _res, doc = self._cleanup(ev, state, mock_podman, tok)
            rows, err = qv.load_jsonl_strict(ev / "active-procs.jsonl")
            self.assertIsNone(err)
            self.assertFalse(any(r.get("pid") == child.pid for r in rows), rows)
            # Nonexistent PID entry is also confirmed gone and pruned exactly; nothing else touched.
            self.assertEqual(rows, [])
            self.assertEqual(doc["pruned_confirmed_gone_registry_entries_count"], len(rows0) + 1)

    def test_s3_retry_retains_ambiguous_recycled_registry_entry(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-ambig-") as td:
            base = pathlib.Path(td)
            ev, state, mock_podman = self._setup(base)
            tok = "tok-ambig-s3"
            live = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                rec = {"pid": live.pid, "starttime": "1", "role": "gate"}  # starttime mismatch => recycled
                (ev / "active-procs.jsonl").write_text(json.dumps(rec) + "\n")
                _res, doc = self._cleanup(ev, state, mock_podman, tok)
                self.assertGreaterEqual(doc["stale_or_recycled_pids_skipped"], 1)
                rows, err = qv.load_jsonl_strict(ev / "active-procs.jsonl")
                self.assertIsNone(err)
                self.assertEqual(rows, [rec])
                self.assertEqual(doc["retained_ambiguous_registry_entries_count"], 1)
                self.assertEqual(doc["pruned_confirmed_gone_registry_entries_count"], 0)
                self.assertIsNone(live.poll())  # never signalled an unverified process
            finally:
                live.kill()
                live.wait(timeout=5)

    def test_s3_sweep_fails_closed_on_own_unreadable_candidate_with_safe_diagnostics(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-unread-") as td:
            base = pathlib.Path(td)
            ev, state, mock_podman = self._setup(base)
            tok = "tok-unread-s3"
            code = ("import ctypes, sys, time; ctypes.CDLL(None).prctl(4, 0, 0, 0, 0); "
                    "sys.stdout.write('r\\n'); sys.stdout.flush(); time.sleep(30)")
            cand = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE,
                                    env={**os.environ, "SECRET_PROBE": "do-not-log-" + tok})
            try:
                self.assertEqual(cand.stdout.readline().strip(), b"r")
                try:
                    pathlib.Path(f"/proc/{cand.pid}/environ").read_bytes()
                    self.skipTest("non-dumpable candidate environ still readable in this context")
                except PermissionError:
                    pass
                res, doc = self._cleanup(ev, state, mock_podman, tok)
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(doc["status"], "FAIL")
                self.assertGreaterEqual(doc["unreadable_proc_metadata_count"], 1)
                mine = [d for d in doc["unreadable_proc_metadata_details"] if d.get("pid") == cand.pid]
                self.assertTrue(mine, doc["unreadable_proc_metadata_details"])
                self.assertEqual(mine[0]["field"], "environ")
                self.assertEqual(mine[0]["errno"], "EACCES")
                for d in doc["unreadable_proc_metadata_details"]:
                    self.assertLessEqual(set(d), {"stage", "pid", "comm", "field", "errno"})
                self.assertNotIn("do-not-log", (ev / "cleanup-status.json").read_text())
                self.assertIsNone(cand.poll())
            finally:
                cand.kill()
                cand.wait(timeout=5)
                cand.stdout.close()


_NONDUMPABLE_CODE = (
    "import ctypes, sys, time; ctypes.CDLL(None).prctl(4, 0, 0, 0, 0); "
    "sys.stdout.write('r\\n'); sys.stdout.flush(); time.sleep(60)"
)

# Runs the validator as a child of a fresh "runner" process whose starttime is the run-start anchor.
# Argument "@SELF@" is replaced with the launcher's own pid (a verified strict ancestor of the validator).
_RUNNER_LAUNCHER = (
    "import os, subprocess, sys; "
    "args = [str(os.getpid()) if a == '@SELF@' else a for a in sys.argv[1:]]; "
    "p = subprocess.run(args, capture_output=True, text=True); "
    "sys.stderr.write(p.stderr); sys.exit(p.returncode)"
)


class TestS3PredatingUnreadableAnchor(unittest.TestCase):
    """S3 remediation: verified run-start anchor for EACCES /proc/<pid>/environ in the unscoped sweep."""

    TOK = "tok-anchor-s3-SECRETVALUE"

    def _setup(self, base):
        ev, state, mock_podman = TestS3ObserverAndGateShutdown._setup_ev_and_podman(self, base)
        (ev / "events-pid.txt").write_text("")
        return ev, state, mock_podman

    def _env(self, state):
        env = {k: v for k, v in os.environ.items() if k != "WSMCP_CLEANUP_DEADLINE_MONO"}
        env.update({"MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                    "WSMCP_CLEANUP_DEADLINE_SEC": "20"})
        return env

    def _spawn_nondumpable(self):
        cand = subprocess.Popen([sys.executable, "-c", _NONDUMPABLE_CODE], stdout=subprocess.PIPE,
                                env={**os.environ, "SECRET_PROBE": "do-not-log-" + self.TOK})
        self.assertEqual(cand.stdout.readline().strip(), b"r")
        try:
            pathlib.Path(f"/proc/{cand.pid}/environ").read_bytes()
        except PermissionError:
            return cand
        self._reap(cand)
        self.fail("non-dumpable same-UID candidate environ must be EACCES on this host")

    @staticmethod
    def _reap(proc):
        proc.kill()
        proc.wait(timeout=5)
        if proc.stdout:
            proc.stdout.close()

    def _wait_next_jiffy(self, ref_start):
        """Spawn nothing until the kernel starttime clock has strictly advanced past ref_start."""
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            probe = subprocess.run([sys.executable, "-c", "import os;print(open('/proc/self/stat').read().rsplit(') ',1)[1].split()[19])"],
                                   capture_output=True, text=True)
            if int(probe.stdout.strip()) > int(ref_start):
                return
            time.sleep(0.02)
        self.fail("kernel starttime clock did not advance")

    def _launch_cleanup(self, ev, state, mock_podman, runner_arg="@SELF@"):
        args = [sys.executable, "-c", _RUNNER_LAUNCHER, sys.executable, str(VALIDATOR), "cleanup",
                str(ev), str(mock_podman), str(REPO), "", "q12345678", self.TOK, runner_arg,
                str(ev / "events-pid.txt")]
        res = subprocess.run(args, capture_output=True, text=True, env=self._env(state))
        text = (ev / "cleanup-status.json").read_text()
        return res, json.loads(text), text

    def _assert_no_leak(self, text):
        self.assertNotIn(self.TOK, text)
        self.assertNotIn("SECRETVALUE", text)
        self.assertNotIn("do-not-log", text)
        self.assertNotIn("SECRET_PROBE", text)

    def _assert_bounded(self, doc):
        self.assertLessEqual(len(doc["predating_unreadable_skipped_details"]), 32)
        for d in doc["predating_unreadable_skipped_details"]:
            self.assertEqual(set(d), {"pid", "field", "errno", "starttime_relation"})
            self.assertEqual(d["field"], "environ")
            self.assertIn(d["errno"], ("EACCES", "EPERM"))
            self.assertEqual(d["starttime_relation"], "lt_run_start_anchor")
        for d in doc["unreadable_proc_metadata_details"]:
            self.assertLessEqual(set(d), {"stage", "pid", "comm", "field", "errno"})

    def test_s3_anchor_predating_unregistered_unreadable_is_skipped_and_reported(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-anc-pre-") as td:
            ev, state, mock_podman = self._setup(pathlib.Path(td))
            cand = self._spawn_nondumpable()
            try:
                cand_start = qv.read_proc_stat(cand.pid)[1]
                self._wait_next_jiffy(cand_start)
                res, doc, text = self._launch_cleanup(ev, state, mock_podman)
                self.assertEqual(doc["run_start_anchor_status"], "verified", res.stderr)
                self.assertEqual(res.returncode, 0, (res.stderr, doc["unreadable_proc_metadata_details"]))
                self.assertEqual(doc["status"], "PASS")
                self.assertEqual(doc["unreadable_proc_metadata_count"], 0)
                mine = [d for d in doc["predating_unreadable_skipped_details"] if d["pid"] == cand.pid]
                self.assertEqual(len(mine), 1, doc["predating_unreadable_skipped_details"])
                self.assertEqual(mine[0]["errno"], "EACCES")
                self.assertGreaterEqual(doc["predating_unreadable_skipped_count"], 1)
                self._assert_bounded(doc)
                self._assert_no_leak(text)
                self.assertIsNone(cand.poll(), "predating unrelated process must never be signalled")
            finally:
                self._reap(cand)

    def test_s3_anchor_postdating_unreadable_still_fails_closed(self):
        # Real kernel ordering: candidate spawned AFTER the runner (anchor = this test process).
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-anc-post-") as td:
            ev, state, mock_podman = self._setup(pathlib.Path(td))
            cand = self._spawn_nondumpable()
            try:
                self.assertGreaterEqual(int(qv.read_proc_stat(cand.pid)[1]), int(qv.read_proc_stat(os.getpid())[1]))
                res = run_validator("cleanup", str(ev), str(mock_podman), str(REPO), "", "q12345678", self.TOK,
                                    str(os.getpid()), str(ev / "events-pid.txt"), env=self._env(state))
                text = (ev / "cleanup-status.json").read_text()
                doc = json.loads(text)
                self.assertEqual(doc["run_start_anchor_status"], "verified")
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(doc["status"], "FAIL")
                mine = [d for d in doc["unreadable_proc_metadata_details"] if d.get("pid") == cand.pid]
                self.assertTrue(mine)
                self.assertEqual((mine[0]["field"], mine[0]["errno"]), ("environ", "EACCES"))
                self.assertFalse(any(d["pid"] == cand.pid for d in doc["predating_unreadable_skipped_details"]))
                self._assert_bounded(doc)
                self._assert_no_leak(text)
                self.assertIsNone(cand.poll())
            finally:
                self._reap(cand)

    def _inproc_cleanup_with_fake_start(self, ev, state, mock_podman, cand_pid, delta):
        """Deterministic same-jiffy boundary: report cand starttime == anchor + delta (anchor = our parent)."""
        anchor_pid = os.getppid()
        anchor_start = int(qv.read_proc_stat(anchor_pid)[1])
        orig = qv._read_proc_stat_strict

        def fake(pid):
            k, v = orig(pid)
            if pid == cand_pid and k == "ok":
                return k, (v[0], str(anchor_start + delta), v[2])
            return k, v

        saved = {k: os.environ.get(k) for k in ("MOCK_PODMAN_STATE", "WSMCP_CLEANUP_STABILITY_SEC",
                                                "WSMCP_CLEANUP_DEADLINE_SEC", "WSMCP_CLEANUP_DEADLINE_MONO")}
        os.environ.update({"MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                           "WSMCP_CLEANUP_DEADLINE_SEC": "20"})
        os.environ.pop("WSMCP_CLEANUP_DEADLINE_MONO", None)
        qv._read_proc_stat_strict = fake
        try:
            rc = qv.cmd_cleanup(str(ev), str(mock_podman), str(REPO), "", "q12345678", self.TOK,
                                str(anchor_pid), str(ev / "events-pid.txt"))
        finally:
            qv._read_proc_stat_strict = orig
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        text = (ev / "cleanup-status.json").read_text()
        return rc, json.loads(text), text

    def test_s3_anchor_same_jiffy_and_later_unreadable_fail_closed_strict_less_than(self):
        for delta, expect_pass in ((0, False), (1, False), (-1, True)):
            with self.subTest(delta=delta), tempfile.TemporaryDirectory(prefix="wsmcp-s3-anc-jiffy-") as td:
                ev, state, mock_podman = self._setup(pathlib.Path(td))
                cand = self._spawn_nondumpable()
                try:
                    rc, doc, text = self._inproc_cleanup_with_fake_start(ev, state, mock_podman, cand.pid, delta)
                    self.assertEqual(doc["run_start_anchor_status"], "verified")
                    skipped = any(d["pid"] == cand.pid for d in doc["predating_unreadable_skipped_details"])
                    flagged = any(d.get("pid") == cand.pid for d in doc["unreadable_proc_metadata_details"])
                    if expect_pass:
                        self.assertTrue(skipped and not flagged, doc)
                    else:
                        self.assertNotEqual(rc, 0)
                        self.assertEqual(doc["status"], "FAIL")
                        self.assertTrue(flagged and not skipped, doc)
                    self._assert_bounded(doc)
                    self._assert_no_leak(text)
                    self.assertIsNone(cand.poll())
                finally:
                    self._reap(cand)

    def test_s3_anchor_registered_predating_unreadable_still_fails_closed(self):
        for where in ("active-procs.jsonl", "events-pid.txt"):
            with self.subTest(registry=where), tempfile.TemporaryDirectory(prefix="wsmcp-s3-anc-reg-") as td:
                ev, state, mock_podman = self._setup(pathlib.Path(td))
                cand = self._spawn_nondumpable()
                try:
                    cand_start = qv.read_proc_stat(cand.pid)[1]
                    if where == "active-procs.jsonl":
                        (ev / where).write_text(json.dumps({"pid": cand.pid, "starttime": cand_start, "role": "gate"}) + "\n")
                    else:
                        (ev / where).write_text(f"{cand.pid} {cand_start}\n")
                    self._wait_next_jiffy(cand_start)
                    res, doc, text = self._launch_cleanup(ev, state, mock_podman)
                    self.assertEqual(doc["run_start_anchor_status"], "verified")
                    self.assertNotEqual(res.returncode, 0)
                    self.assertEqual(doc["status"], "FAIL")
                    self.assertFalse(any(d["pid"] == cand.pid for d in doc["predating_unreadable_skipped_details"]))
                    self.assertGreaterEqual(doc["unreadable_proc_metadata_count"] + doc["unresolved_observer_records_count"], 1)
                    self._assert_bounded(doc)
                    self._assert_no_leak(text)
                    self.assertIsNone(cand.poll())
                finally:
                    self._reap(cand)

    def test_s3_anchor_unverified_runner_never_exempts_predating_unreadable(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s3-anc-bad-") as td0:
            sibling = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            try:
                cases = (("missing", ""), ("garbage", "abc"), ("zero", "0"), ("init", "1"),
                         ("nonexistent", str(2 ** 22 + 11)), ("non_ancestor_live", str(sibling.pid)))
                for label, runner_arg in cases:
                    with self.subTest(runner=label):
                        base = pathlib.Path(td0) / label
                        base.mkdir()
                        ev, state, mock_podman = self._setup(base)
                        cand = self._spawn_nondumpable()
                        try:
                            self._wait_next_jiffy(qv.read_proc_stat(cand.pid)[1])
                            res, doc, text = self._launch_cleanup(ev, state, mock_podman, runner_arg=runner_arg)
                            self.assertNotEqual(doc["run_start_anchor_status"], "verified")
                            self.assertNotEqual(res.returncode, 0)
                            self.assertEqual(doc["status"], "FAIL")
                            self.assertEqual(doc["predating_unreadable_skipped_count"], 0)
                            self.assertEqual(doc["predating_unreadable_skipped_details"], [])
                            self.assertTrue(any(d.get("pid") == cand.pid for d in doc["unreadable_proc_metadata_details"]))
                            self._assert_no_leak(text)
                            self.assertIsNone(cand.poll())
                        finally:
                            self._reap(cand)
                self.assertIsNone(sibling.poll())
            finally:
                sibling.kill()
                sibling.wait(timeout=5)

    def test_s3_anchor_unreadable_runner_or_candidate_stat_fails_closed(self):
        anchor_pid = os.getppid()
        orig = qv._read_proc_stat_strict
        # (a) anchor stat unreadable => no anchor; (b) candidate stat unreadable => fail closed.
        for label in ("runner_stat", "candidate_stat", "candidate_uid"):
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="wsmcp-s3-anc-stat-") as td:
                ev, state, mock_podman = self._setup(pathlib.Path(td))
                cand = self._spawn_nondumpable()
                orig_uid = qv._read_proc_uid_strict
                try:
                    if label == "runner_stat":
                        qv._read_proc_stat_strict = lambda pid: ("unreadable", None) if pid == anchor_pid else orig(pid)
                        r = qv._verify_run_start_anchor(anchor_pid, os.getuid())
                        self.assertEqual(r[0], "runner_stat_unreadable")
                    elif label == "candidate_stat":
                        qv._read_proc_stat_strict = lambda pid: ("unreadable", None) if pid == cand.pid else orig(pid)
                    else:
                        qv._read_proc_uid_strict = lambda pid: ("unreadable", None) if pid == cand.pid else orig_uid(pid)
                    saved = {k: os.environ.get(k) for k in ("MOCK_PODMAN_STATE", "WSMCP_CLEANUP_STABILITY_SEC", "WSMCP_CLEANUP_DEADLINE_MONO")}
                    os.environ.update({"MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.05"})
                    os.environ.pop("WSMCP_CLEANUP_DEADLINE_MONO", None)
                    try:
                        rc = qv.cmd_cleanup(str(ev), str(mock_podman), str(REPO), "", "q12345678", self.TOK,
                                            str(anchor_pid), str(ev / "events-pid.txt"))
                    finally:
                        for k, v in saved.items():
                            if v is None:
                                os.environ.pop(k, None)
                            else:
                                os.environ[k] = v
                finally:
                    qv._read_proc_stat_strict = orig
                    qv._read_proc_uid_strict = orig_uid
                text = (ev / "cleanup-status.json").read_text()
                doc = json.loads(text)
                try:
                    self.assertNotEqual(rc, 0)
                    self.assertEqual(doc["status"], "FAIL")
                    self.assertFalse(any(d["pid"] == cand.pid for d in doc["predating_unreadable_skipped_details"]))
                    self._assert_no_leak(text)
                finally:
                    self._reap(cand)

    def test_s3_anchor_exemption_is_opt_in_only_for_unscoped_sweep(self):
        cand = self._spawn_nondumpable()
        try:
            start = qv.read_proc_stat(cand.pid)[1]
            kind, _ = qv._pidfd_check_target(cand.pid, start, os.getuid(), b"t", {0, 1})
            self.assertEqual(kind, "unreadable")
            kind, h = qv._pidfd_check_target(cand.pid, "", os.getuid(), b"t", {0, 1}, allow_environ_denied=True)
            self.assertEqual(kind, "environ_denied")
            os.close(h[0])
            self.assertEqual((h[1], h[2]), (start, "EACCES"))
        finally:
            self._reap(cand)


class TestS4RetainBinAnchoredMetadata(unittest.TestCase):
    """S4: retain-bin metadata comes from anchored fds and fails closed on swaps."""

    def _ev(self, base):
        ev = base / "anc" / "evidence"
        ev.parent.mkdir(mode=0o700)
        write_test_evidence_identity(ev)
        return ev

    def _call(self, ev, src, name, strip=False, hook=None):
        import contextlib, io
        out, errb = io.StringIO(), io.StringIO()
        old = qv._RETAIN_BIN_RACE_HOOK
        qv._RETAIN_BIN_RACE_HOOK = hook
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errb):
                rc = qv.cmd_retain_bin(str(ev), str(src), name, do_strip=strip)
        finally:
            qv._RETAIN_BIN_RACE_HOOK = old
        return rc, out.getvalue(), errb.getvalue()

    def test_s4_retain_bin_plain_json_matches_bytes(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4m-plain-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            src = base / "src"
            payload = os.urandom(200000) + b"\x7fELF-synthetic"
            src.write_bytes(payload)
            r = run_validator("retain-bin", str(ev), str(src), "mock_worker")
            self.assertEqual(r.returncode, 0, r.stderr)
            meta = json.loads(r.stdout)
            kept = (ev / "bin" / "mock_worker").read_bytes()
            want = hashlib.sha256(payload).hexdigest()
            self.assertEqual(meta["source_sha256"], want)
            self.assertEqual(meta["source_bytes"], len(payload))
            self.assertEqual(meta["retained_sha256"], hashlib.sha256(kept).hexdigest())
            self.assertEqual(meta["retained_sha256"], want)
            self.assertEqual(meta["retained_bytes"], len(kept))
            self.assertEqual(meta["dest_name"], "mock_worker")
            self.assertIs(meta["stripped"], False)
            self.assertEqual(sorted(os.listdir(ev / "bin")), ["mock_worker"])

    def test_s4_retain_bin_strip_json_matches_stripped_bytes(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4m-strip-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            src = base / "elf"
            src.write_bytes(pathlib.Path(sys.executable).resolve().read_bytes())
            r = run_validator("retain-bin", "--strip", str(ev), str(src), "workspaces-mcp")
            self.assertEqual(r.returncode, 0, r.stderr)
            meta = json.loads(r.stdout)
            kept = (ev / "bin" / "workspaces-mcp").read_bytes()
            self.assertEqual(meta["source_sha256"], sha256_of(src))
            self.assertEqual(meta["source_bytes"], src.stat().st_size)
            self.assertEqual(meta["retained_sha256"], hashlib.sha256(kept).hexdigest())
            self.assertEqual(meta["retained_bytes"], len(kept))
            self.assertIs(meta["stripped"], True)
            self.assertEqual(stat.S_IMODE(os.lstat(ev / "bin" / "workspaces-mcp").st_mode), 0o700)
            self.assertEqual(sorted(os.listdir(ev / "bin")), ["workspaces-mcp"])

    def _race(self, stage, action, check, strip=False):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4m-race-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            src = base / "src"
            if strip:
                src.write_bytes(pathlib.Path(sys.executable).resolve().read_bytes())
            else:
                src.write_bytes(b"\x7fELF-genuine-payload")
            decoy = base / "decoy"
            ctx = {"ev": ev, "base": base, "decoy": decoy}

            def hook(st, bin_fd, name):
                if st == stage:
                    action(ctx, bin_fd, name)

            rc, out, err = self._call(ev, src, "workspaces-mcp", strip=strip, hook=hook)
            self.assertNotEqual(rc, 0)
            self.assertEqual(out, "", "no metadata may be emitted on failure")
            self.assertIn("FAIL", err)
            check(ctx)

    @staticmethod
    def _swap_bin(ctx, bin_fd, name):
        ev = ctx["ev"]
        os.rename(ev / "bin", ctx["base"] / "bin-moved")
        (ev / "bin").mkdir()
        ctx["swapped_bin"] = True

    @staticmethod
    def _swap_ancestor(ctx, bin_fd, name):
        base = ctx["base"]
        (ctx["decoy"] / "evidence" / "bin").mkdir(parents=True)
        os.rename(base / "anc", base / "anc-moved")
        os.symlink(ctx["decoy"], base / "anc")

    @staticmethod
    def _swap_leaf(ctx, bin_fd, name):
        os.unlink(name, dir_fd=bin_fd)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700, dir_fd=bin_fd)
        os.write(fd, b"FORGED")
        os.close(fd)

    def test_s4_retain_bin_bin_swap_pre_and_post_replace_rejected(self):
        for stage in ("pre_replace", "post_replace"):
            for strip in (False, True):
                with self.subTest(stage=stage, strip=strip):
                    def check(ctx):
                        self.assertEqual(os.listdir(ctx["ev"] / "bin"), [])
                        self.assertEqual(os.listdir(ctx["base"] / "bin-moved"), [])
                    self._race(stage, self._swap_bin, check, strip=strip)

    def test_s4_retain_bin_ancestor_swap_pre_and_post_replace_rejected(self):
        for stage in ("pre_replace", "post_replace"):
            for strip in (False, True):
                with self.subTest(stage=stage, strip=strip):
                    def check(ctx):
                        self.assertEqual(os.listdir(ctx["decoy"] / "evidence" / "bin"), [])
                        self.assertFalse((ctx["decoy"] / "evidence" / "workspaces-mcp").exists())
                    self._race(stage, self._swap_ancestor, check, strip=strip)

    def test_s4_retain_bin_leaf_swap_pre_and_post_replace_rejected(self):
        for stage in ("pre_replace", "post_replace"):
            for strip in (False, True):
                with self.subTest(stage=stage, strip=strip):
                    def check(ctx):
                        left = os.listdir(ctx["ev"] / "bin")
                        self.assertNotIn("workspaces-mcp", left)
                        for n in left:
                            self.assertNotEqual((ctx["ev"] / "bin" / n).read_bytes(), b"\x7fELF-genuine-payload")
                    self._race(stage, self._swap_leaf, check, strip=strip)

    def test_s4_qualify_p70_g1_metadata_has_no_pathname_bin_reads(self):
        text = (SCRIPTS / "qualify_p70.sh").read_text()
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        for pat in (
            r"\bstat\b[^\n]*\$\{?STRIPPED_BIN",
            r"sha256sum[^\n]*\$\{?STRIPPED_BIN",
            r"sha256sum[^\n]*\$\{?RELEASE_BIN",
            r"\bstat\b[^\n]*\$\{?RELEASE_BIN",
            r"\bstat\b[^\n]*\$\{?EVIDENCE_DIR\}?/bin",
            r"sha256sum[^\n]*\$\{?EVIDENCE_DIR\}?/bin",
            r"wc -c[^\n]*\$\{?(STRIPPED_BIN|EVIDENCE_DIR\}?/bin)",
        ):
            self.assertIsNone(re.search(pat, code), pat)
        self.assertRegex(code, r'RETAIN_JSON=\$\(python3 "\$VALIDATOR_BIN" retain-bin --strip')
        blk = code[code.index("RETAIN_JSON="):code.index('write_ev_file "g1-binary-metadata.json"')]
        self.assertIn('"$RETAIN_JSON"', blk)


def _s4_extract_retain_fields_snippet():
    text = RUNBOOK.read_text()
    m = re.search(r"RETAIN_FIELDS=\$\(python3 -c '\n(.*?)\n' \"\$RETAIN_JSON\"\)", text, flags=re.S)
    if m is None:
        raise AssertionError("retain-bin RETAIN_FIELDS inline snippet not found in qualify_p70.sh")
    return m.group(1)


class TestS4RetainFieldsOptimizedValidation(unittest.TestCase):
    """S4: inline retain-bin JSON validation must not rely on assert (holds under -OO)."""

    GOOD = {
        "stripped": True,
        "dest_name": "workspaces-mcp",
        "source_sha256": "a" * 64,
        "retained_sha256": "b" * 64,
        "source_bytes": 1234,
        "retained_bytes": 1000,
    }

    def _run(self, payload):
        snippet = _s4_extract_retain_fields_snippet()
        env = dict(os.environ)
        env["PYTHONOPTIMIZE"] = "2"
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        return subprocess.run(
            [sys.executable, "-OO", "-c", snippet, raw],
            capture_output=True, text=True, env=env, timeout=30,
        )

    def test_s4_retain_fields_snippet_has_no_assert(self):
        tree = ast.parse(_s4_extract_retain_fields_snippet())
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.Assert)

    def test_s4_retain_fields_accepts_valid_under_OO(self):
        res = self._run(self.GOOD)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), ["a" * 64, "b" * 64, "1000"])

    def test_s4_retain_fields_rejects_invalid_under_OO(self):
        cases = {
            "stripped_false": dict(self.GOOD, stripped=False),
            "stripped_truthy": dict(self.GOOD, stripped=1),
            "stripped_missing": {k: v for k, v in self.GOOD.items() if k != "stripped"},
            "dest_name": dict(self.GOOD, dest_name="mock_worker"),
            "src_sha_nonhex": dict(self.GOOD, source_sha256="z" * 64),
            "ret_sha_upper": dict(self.GOOD, retained_sha256="B" * 64),
            "ret_sha_short": dict(self.GOOD, retained_sha256="b" * 63),
            "ret_sha_trailing_nl": dict(self.GOOD, retained_sha256="b" * 64 + "\n"),
            "src_sha_int": dict(self.GOOD, source_sha256=7),
            "src_bytes_str": dict(self.GOOD, source_bytes="1234"),
            "src_bytes_zero": dict(self.GOOD, source_bytes=0),
            "ret_bytes_bool": dict(self.GOOD, retained_bytes=True),
            "ret_bytes_float": dict(self.GOOD, retained_bytes=10.0),
            "ret_bytes_neg": dict(self.GOOD, retained_bytes=-5),
        }
        for label, payload in cases.items():
            with self.subTest(label=label):
                res = self._run(payload)
                self.assertNotEqual(res.returncode, 0, f"{label} accepted under -OO: {res.stdout!r}")
                self.assertEqual(res.stdout, "")
                self.assertIn("retain-bin JSON validation failed", res.stderr)
        for label, raw in (("malformed", "{not json"), ("array", "[1, 2]"), ("empty", "")):
            with self.subTest(label=label):
                res = self._run(raw)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertEqual(res.stdout, "")
                self.assertIn("retain-bin JSON validation failed", res.stderr)


class TestS4ManifestContinuousContainment(unittest.TestCase):
    """S4: check_manifest reads every artifact through held, re-verified ev_fd/bin_fd anchors."""

    def _ev(self, base):
        ev = base / "anc" / "evidence"
        ev.parent.mkdir(mode=0o700)
        ResourceAndManifestTests()._build_valid_evidence_dir(ev)
        return ev

    def _manifest(self, ev, hook=None):
        old = qv._CHECK_MANIFEST_RACE_HOOK
        qv._CHECK_MANIFEST_RACE_HOOK = hook
        try:
            return qv.check_manifest(str(ev), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
        finally:
            qv._CHECK_MANIFEST_RACE_HOOK = old

    def test_s4_manifest_hook_defaults_none_and_not_env_driven(self):
        self.assertIsNone(qv._CHECK_MANIFEST_RACE_HOOK)
        src = VALIDATOR.read_text()
        self.assertIsNone(re.search(r"environ[^\n]*_CHECK_MANIFEST_RACE_HOOK", src))
        assigns = re.findall(r"(?m)^\s*(?:qv\.)?_CHECK_MANIFEST_RACE_HOOK\s*=.*$", src)
        self.assertEqual([a.strip() for a in assigns], ["_CHECK_MANIFEST_RACE_HOOK = None"])

    def test_s4_manifest_valid_passes_in_process_and_cli(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4cm-ok-") as td:
            ev = self._ev(pathlib.Path(td))
            stages = []
            rc, msg = self._manifest(ev, hook=lambda stage, ev_fd, bin_fd: stages.append(stage))
            self.assertEqual(rc, 0, msg)
            self.assertIn("(37/37 gates passed", msg)
            for st in ("start", "before_binaries", "after_binaries", "before_json_gates", "before_workers", "before_return"):
                self.assertIn(st, stages)
            res = run_validator("manifest", str(ev), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_s4_manifest_has_no_raw_pathname_artifact_reads(self):
        src = VALIDATOR.read_text()
        a = src.index("def check_manifest(")
        b = src.index("\ndef main():")
        seg = src[a:b]
        for bad in (".read_text()", ".exists()", ".is_symlink()", ".is_file()", "sha256_file(", ".stat()", "open(root", "load_json_result(root", "load_jsonl_strict(root"):
            self.assertNotIn(bad, seg, f"raw pathname access {bad!r} inside check_manifest")
        self.assertIsNone(re.search(r"root / (?!'(?:baseline|final)-inventory\.txt'|\"bin\" / \"workspaces-mcp\")", seg))

    def test_s4_manifest_leaf_symlinks_rejected_fail_closed(self):
        targets = (
            "g0-provenance.json",
            "g1-binary-metadata.json",
            "bin/workspaces-mcp",
            "bin/mock_worker",
            "cleanup-status.json",
            "owned-containers.txt",
            "g2-microvm.json",
            "podman-events.jsonl",
            "worker-registry.jsonl",
            "execution-order.jsonl",
            "g0-storage.txt",
            "g2-mock-readelf-h.stdout.log",
            "g2-mock-image-inspect.json",
            "g0-kvm.stdout.log",
            "g1-fmt.args.txt",
            "g2-microvm.post-inventory.txt",
            "baseline-inventory.txt.stderr.log",
            "g3-idle-synthetic.json",
        )
        for rel in targets:
            with self.subTest(rel=rel), tempfile.TemporaryDirectory(prefix="wsmcp-s4cm-sym-") as td:
                base = pathlib.Path(td)
                ev = self._ev(base)
                victim = ev / rel
                self.assertTrue(victim.is_file(), rel)
                outside = base / "outside"
                outside.mkdir(exist_ok=True)
                moved = outside / victim.name
                os.rename(victim, moved)
                os.symlink(moved, victim)
                rc, msg = self._manifest(ev)
                self.assertEqual(rc, 1, f"{rel}: {msg}")
                self.assertTrue(msg.startswith("FAIL"), msg)
                res = run_validator("manifest", str(ev), COMMIT, SCRIPT_SHA, VALIDATOR_SHA) if rel in ("bin/workspaces-mcp", "g2-microvm.json") else None
                if res is not None:
                    self.assertEqual(res.returncode, 1, res.stdout + res.stderr)

    def test_s4_manifest_dangling_symlink_and_fifo_rejected(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4cm-fifo-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            (ev / "g0-libkrun.txt").unlink()
            os.symlink(base / "does-not-exist", ev / "g0-libkrun.txt")
            rc, msg = self._manifest(ev)
            self.assertEqual(rc, 1, msg)
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4cm-fifo-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            (ev / "g0-kvm.stderr.log").unlink()
            os.mkfifo(ev / "g0-kvm.stderr.log", 0o600)
            rc, msg = self._manifest(ev)
            self.assertEqual(rc, 1, msg)

    def test_s4_manifest_genuinely_missing_stays_partial(self):
        for rel in ("g0-krun-path.txt", "bin/mock_worker", "bin/workspaces-mcp", "owned-containers.txt", "g4-google-worker.stderr.log"):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory(prefix="wsmcp-s4cm-miss-") as td:
                ev = self._ev(pathlib.Path(td))
                (ev / rel).unlink()
                rc, msg = self._manifest(ev)
                self.assertEqual(rc, 2, msg)

    def test_s4_manifest_bin_dir_symlink_or_missing_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4cm-bindir-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            os.rename(ev / "bin", base / "bin-real")
            os.symlink(base / "bin-real", ev / "bin")
            rc, msg = self._manifest(ev)
            self.assertEqual(rc, 1, msg)

    def _race(self, mutate, at_stage):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4cm-race-") as td:
            base = pathlib.Path(td)
            ev = self._ev(base)
            fired = []

            def hook(stage, ev_fd, bin_fd):
                if stage == at_stage and not fired:
                    fired.append(stage)
                    mutate(base, ev)

            rc, msg = self._manifest(ev, hook=hook)
            self.assertEqual(fired, [at_stage])
            return rc, msg

    def test_s4_manifest_mid_run_ancestor_replacement_fails_closed(self):
        import shutil

        def swap_ancestor(base, ev):
            os.rename(base / "anc", base / "anc-old")
            shutil.copytree(base / "anc-old", base / "anc", symlinks=True)

        def move_ancestor(base, ev):
            os.rename(base / "anc", base / "anc-moved")

        for stage in ("after_binaries", "before_json_gates", "before_workers", "before_return"):
            for mut in (swap_ancestor, move_ancestor):
                with self.subTest(stage=stage, mut=mut.__name__):
                    rc, msg = self._race(mut, stage)
                    self.assertEqual(rc, 1, msg)
                    self.assertIn("FAIL", msg)

    def test_s4_manifest_mid_run_bin_replacement_fails_closed(self):
        import shutil

        def swap_bin(base, ev):
            os.rename(ev / "bin", ev / "bin-old")
            shutil.copytree(ev / "bin-old", ev / "bin")
            os.chmod(ev / "bin", 0o700)

        def symlink_bin(base, ev):
            os.rename(ev / "bin", base / "bin-elsewhere")
            os.symlink(base / "bin-elsewhere", ev / "bin")

        for stage in ("start", "before_binaries", "after_binaries", "before_workers", "before_return"):
            for mut in (swap_bin, symlink_bin):
                with self.subTest(stage=stage, mut=mut.__name__):
                    rc, msg = self._race(mut, stage)
                    self.assertEqual(rc, 1, msg)
                    self.assertIn("FAIL", msg)

    def test_s4_manifest_mid_run_leaf_swap_to_symlink_fails_closed(self):
        def swap_leaf(base, ev):
            victim = ev / "podman-events.jsonl"
            os.rename(victim, base / "events-outside.jsonl")
            os.symlink(base / "events-outside.jsonl", victim)

        rc, msg = self._race(swap_leaf, "before_workers")
        self.assertEqual(rc, 1, msg)

    def test_s4_subvalidator_cli_paths_still_work(self):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4cm-cli-") as td:
            ev = self._ev(pathlib.Path(td))
            res = run_validator("microvm", str(ev / "g2-microvm.json"))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            res = run_validator(
                "workers", str(ev / "worker-registry.jsonl"), str(ev / "podman-events.jsonl"),
                str(ev / "gate-expectations.json"), str(ev),
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


_S4_FIFO_TIMEOUT = 5


class TestS4FifoFailClosed(unittest.TestCase):
    """S4: a FIFO planted at any manifest/retain-bin artifact fails closed within a bounded timeout."""

    def _ev(self, base):
        ev = base / "anc" / "evidence"
        ev.parent.mkdir(mode=0o700)
        ResourceAndManifestTests()._build_valid_evidence_dir(ev)
        return ev

    def _run(self, *args):
        try:
            return subprocess.run([sys.executable, *args], capture_output=True, text=True,
                                  timeout=_S4_FIFO_TIMEOUT, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            self.fail(f"hung > {_S4_FIFO_TIMEOUT}s (FIFO not fail-closed): {exc.cmd}")

    def _fifo_manifest(self, rel):
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4fifo-") as td:
            ev = self._ev(pathlib.Path(td))
            victim = ev / rel
            self.assertTrue(victim.is_file(), rel)
            victim.unlink()
            os.mkfifo(victim, 0o600)
            t0 = time.monotonic()
            r = self._run(str(VALIDATOR), "manifest", str(ev), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertLess(time.monotonic() - t0, _S4_FIFO_TIMEOUT)
            self.assertEqual(r.returncode, 1, f"{rel}: {r.stdout}{r.stderr}")
            self.assertIn("FAIL", r.stdout + r.stderr)

    def test_s4_fifo_evidence_identity_fails_closed(self):
        self._fifo_manifest("evidence-identity.json")

    def test_s4_fifo_bin_workspaces_mcp_fails_closed(self):
        self._fifo_manifest("bin/workspaces-mcp")

    def test_s4_fifo_bin_mock_worker_fails_closed(self):
        self._fifo_manifest("bin/mock_worker")

    def test_s4_fifo_g0_provenance_fails_closed(self):
        self._fifo_manifest("g0-provenance.json")

    def test_s4_fifo_retain_bin_post_replace_race_fails_closed(self):
        driver = (
            "import os, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import qualify_validate as qv\n"
            "def hook(stage, bin_fd, name):\n"
            "    if stage == 'post_replace':\n"
            "        os.unlink(name, dir_fd=bin_fd)\n"
            "        os.mkfifo(name, 0o600, dir_fd=bin_fd)\n"
            "qv._RETAIN_BIN_RACE_HOOK = hook\n"
            "sys.exit(qv.cmd_retain_bin(sys.argv[2], sys.argv[3], 'mock_worker'))\n"
        )
        with tempfile.TemporaryDirectory(prefix="wsmcp-s4fifo-rb-") as td:
            base = pathlib.Path(td)
            ev = base / "anc" / "evidence"
            ev.parent.mkdir(mode=0o700)
            write_test_evidence_identity(ev)
            src = base / "src"
            src.write_bytes(os.urandom(4096))
            r = self._run("-c", driver, str(SCRIPTS), str(ev), str(src))
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertNotIn("retained_sha256", r.stdout)

    def test_s4_all_artifact_read_opens_are_nonblocking(self):
        for path in (VALIDATOR, SCRIPTS / "measure_idle.py"):
            for line in path.read_text().splitlines():
                if "os.open(" in line and "O_RDONLY" in line and "O_DIRECTORY" not in line:
                    self.assertIn("O_NONBLOCK", line, f"{path.name}: {line.strip()}")
        src = VALIDATOR.read_text()
        self.assertNotIn('_open_anchored_regular("workspaces-mcp"', src)
        self.assertNotIn('_open_anchored_regular("mock_worker"', src)
        self.assertIn('reader.open_regular("bin/workspaces-mcp")', src)
        self.assertIn('reader.open_regular("bin/mock_worker")', src)


if __name__ == "__main__":
    unittest.main()
