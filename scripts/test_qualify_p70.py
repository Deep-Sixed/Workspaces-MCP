#!/usr/bin/env python3
"""Synthetic-fixture regression tests for qualify_p70.sh, qualify_validate.py, and check_native.py.

Covers:
  - P1-04: Global-option-aware trace-podman, two-step create/inspect/exec start,
    no CLI fallback, exact Codex false-PASS case #1 rejected, container-ID-matched
    create+start+remove reconciliation, malformed event rejection, probe isolation.
  - P1-05: Ownership- & token-scoped cleanup across colliding names, failed creates,
    expired/recycled PIDs, separate-PGID descendants, late container creation on sweep 2,
    inventory/exists errors & timeouts, success, failure, timeout, and SIGTERM (143).
  - P1-07 (residual): Mandatory readelf verification rejecting missing/failing readelf,
    (NEEDED) entries, and INTERP program headers.
  - P1-08: Mandatory --sha and both script/validator SHA-256 values, symlink/mode/git-ignore
    evidence root checks, and zero Python assert statements.
  - P2-02: check_native.py outcome classification, crash timeout/malformed rejection,
    identity-bearing error rejection, and hyphenated foreign-leak detection.
  - P2-04: Workload-consistent worker accounting, discovery timestamp window, shutdown
    and provenance validation, and rejection of bool/NaN/Inf/negative numerics.
  - P2-05: Exact Codex false-PASS case #2 (marker-only manifest) rejected, full valid
    36-gate manifest accepted, and corruption/deletion of each artifact category rejected.
"""

import ast
import hashlib
import json
import os
import pathlib
import re
import signal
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
EXE_SHA = "3" * 64


def run_validator(*args, env=None):
    return subprocess.run(
        [sys.executable, str(VALIDATOR), *args],
        capture_output=True,
        text=True,
        env=env,
    )


def sha256_of(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def make_resource_doc(instance, workload, exe_bytes=3_000_000, cycles=100, workers_started=200, disc_ns=1_000_000):
    return {
        "commit": COMMIT,
        "uncommitted_changes": False,
        "toolchain": "rustc 1.90.0",
        "platform": "Linux-test",
        "kernel": "6.6.0-test",
        "machine": "x86_64",
        "podman": "podman",
        "runtime": "krun",
        "image": IMG_MOCK,
        "workload": workload,
        "instance": instance,
        "settle_seconds": 30,
        "sample_seconds": 180,
        "executable_path": "/evidence/bin/workspaces-mcp",
        "executable_bytes": exe_bytes,
        "executable_sha256": EXE_SHA,
        "executable_within_budget": True,
        "cold": {
            "host_cpu_busy_percent": 1.2,
            "peak_rss_bytes": 4_000_000,
            "cpu_percent_of_one_core": 0.0,
            "within_budget": True,
        },
        "after_cycles": {
            "host_cpu_busy_percent": 1.5,
            "peak_rss_bytes": 5_000_000,
            "cpu_percent_of_one_core": 0.02,
            "within_budget": True,
        },
        "discovery_started_ns": disc_ns - 1000,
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
        "workers_started": workers_started,
        "worker_start_ms_max": 250,
        "cold_call_ms_max": 300.5,
        "provider_connections": 0 if workload == "synthetic-mock" else workers_started,
    }


def make_microvm_doc():
    return {
        "separate_guest_kernels": True,
        "no_direct_network": True,
        "stalled_worker_outlives_crash": True,
        "restart_removes_leftovers": True,
        "works_after_restart": True,
        "clean_shutdown": True,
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
        },
        "worker_memory_limit_mib": 512,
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
        },
        "worker_memory_limit_mib": 512,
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

# Strip leading global flags like --runtime=krun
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
    for c in load():
        if filt and filt.startswith("label=io.workspaces-mcp.instance="):
            want = filt.split("=", 2)[2]
            if c.get("instance") != want:
                continue
        out_id = c["id"] if no_trunc else c["id"][:12]
        if quiet:
            print(out_id)
        else:
            print(f"{out_id} {c['name']} io.workspaces-mcp.instance={c.get('instance', '')}")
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
                "Image": c.get("image", "d" * 64),
                "OCIRuntime": "" if inspect_mode == "no_runtime" else c.get("oci_runtime", "krun"),
                "Config": {
                    "Labels": {
                        "io.workspaces-mcp.instance": "foreign-inst" if inspect_mode == "wrong_inst" else c.get("instance", ""),
                        "io.workspaces-mcp.workspace": c.get("workspace", ""),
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
    def test_parse_controller_global_option_ordering(self):
        g, sub, rest = qv.parse_podman_global_and_subcmd([
            "--runtime=krun", "run", "--rm", "--interactive", "--pull=never",
            "--name=wsmcp-alpha", "sha256:" + "d" * 64,
        ])
        self.assertEqual(g, ["--runtime=krun"])
        self.assertEqual(sub, "run")
        self.assertEqual(rest[0], "--rm")

        g2, sub2, _ = qv.parse_podman_global_and_subcmd(["--runtime", "krun", "--log-level", "debug", "container", "run", "img"])
        self.assertEqual(g2, ["--runtime", "krun", "--log-level", "debug"])
        self.assertEqual(sub2, "run")

        _, sub3, _ = qv.parse_podman_global_and_subcmd(["--runtime=krun", "ps", "--all"])
        self.assertEqual(sub3, "ps")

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
            env = {
                **os.environ,
                "MOCK_PODMAN_STATE": str(state),
                "MOCK_PODMAN_LOG": str(log),
                "WSMCP_REAL_PODMAN": str(mock_podman),
                "WSMCP_WORKER_REGISTRY": str(reg),
                "WSMCP_OWNED_CONTAINERS": str(owned),
                "WSMCP_ALLOWED_INSTANCES": str(allowed),
                "WSMCP_CURRENT_GATE": "g2",
                "WSMCP_CURRENT_REP": "1",
            }
            res = run_validator(
                "trace-podman", "--runtime=krun", "run", "--rm", "--interactive", "--pull=never",
                "--name=wsmcp-alpha", "--label=io.workspaces-mcp.instance=q12345678-g2",
                "--label=io.workspaces-mcp.workspace=alpha", IMG_MOCK,
                env=env,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(f"started:{CID_A}", res.stdout)
            calls = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual([c[1] for c in calls], ["create", "inspect", "start"])
            self.assertEqual(calls[2], ["--runtime=krun", "start", "--attach", "--interactive", CID_A])
            self.assertEqual(owned.read_text().strip(), f"{CID_A} q12345678-g2")
            rec = json.loads(reg.read_text().strip())
            self.assertEqual(rec["action"], "created")
            self.assertEqual(rec["container_id"], CID_A)
            self.assertEqual(rec["image_id"], IMG_MOCK)
            self.assertEqual(rec["oci_runtime"], "krun")

    def test_trace_podman_create_and_inspect_failures_do_not_register_name(self):
        for mode, env_extra, want_action in (
            ("create_fail", {"MOCK_PODMAN_FAIL_CREATE": "1"}, "create_failed"),
            ("inspect_fail", {"MOCK_PODMAN_INSPECT_MODE": "fail"}, "inspect_failed"),
            ("no_runtime", {"MOCK_PODMAN_INSPECT_MODE": "no_runtime"}, "inspect_failed"),
            ("wrong_inst", {"MOCK_PODMAN_INSPECT_MODE": "wrong_inst"}, "inspect_failed"),
        ):
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                mock_podman = root / "mock-podman"
                mock_podman.write_text(MOCK_PODMAN)
                mock_podman.chmod(0o700)
                state = root / "state.json"
                state.write_text("[]")
                reg = root / "worker-registry.jsonl"
                owned = root / "owned-containers.txt"
                allowed = root / "allowed.txt"
                allowed.write_text("q12345678-g2\n")
                env = {
                    **os.environ,
                    "MOCK_PODMAN_STATE": str(state),
                    "WSMCP_REAL_PODMAN": str(mock_podman),
                    "WSMCP_WORKER_REGISTRY": str(reg),
                    "WSMCP_OWNED_CONTAINERS": str(owned),
                    "WSMCP_ALLOWED_INSTANCES": str(allowed),
                    **env_extra,
                }
                res = run_validator(
                    "trace-podman", "--runtime=krun", "run", "--rm", "--interactive",
                    "--name=colliding-name", "--label=io.workspaces-mcp.instance=q12345678-g2",
                    "--label=io.workspaces-mcp.workspace=alpha", IMG_MOCK,
                    env=env,
                )
                self.assertNotEqual(res.returncode, 0, mode)
                self.assertFalse(owned.exists() and owned.read_text().strip(), mode)
                rec = json.loads(reg.read_text().strip())
                self.assertEqual(rec["action"], want_action, mode)

    def _base_expectations(self):
        return {
            "expected_runtime": "krun",
            "allowed_instances": ["q12345678-g2"],
            "probe_instances": ["q12345678-probe"],
            "probe_container_ids": [CID_PROBE],
            "gates": {
                "g2-microvm": {
                    "gate": "g2",
                    "repetition": "1",
                    "image_id": IMG_MOCK,
                    "instance": "q12345678-g2",
                    "min_workers": 1,
                    "resource_report": None,
                }
            },
        }

    def test_exact_codex_case1_false_pass_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            reg = root / "worker-registry.jsonl"
            ev = root / "podman-events.jsonl"
            exp = root / "exp.json"
            exp.write_text(json.dumps(self._base_expectations()))
            reg.write_text(json.dumps({
                "action": "created",
                "ts_ns": 2_000_000,
                "container_id": CID_A,
                "image_id": IMG_WRONG,
                "oci_runtime": "krun",
                "instance": "q12345678-g2",
                "workspace": "alpha",
                "gate": "bogus-gate",
                "repetition": "999",
            }) + "\n")
            ev.write_text("\n".join([
                json.dumps({"ID": CID_PROBE, "Status": "create", "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}}),
                json.dumps({"ID": CID_PROBE, "Status": "remove", "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}}),
                json.dumps({"ID": CID_B, "Status": "create", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}}),
                json.dumps({"ID": CID_B, "Status": "remove", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}}),
                json.dumps({"ID": CID_C, "Status": "create", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}}),
                json.dumps({"ID": CID_C, "Status": "remove", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}}),
            ]) + "\n")
            res = run_validator("workers", str(reg), str(ev), str(exp), str(root))
            self.assertEqual(res.returncode, 1, res.stdout)

    def test_workers_rejects_missing_start_unmatched_malformed_probe_image_runtime(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            exp = root / "exp.json"
            exp.write_text(json.dumps(self._base_expectations()))
            good_reg = {
                "action": "created",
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
                {"ID": CID_PROBE, "Status": "create", "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}},
                {"ID": CID_PROBE, "Status": "remove", "Attributes": {"io.workspaces-mcp.instance": "q12345678-probe"}},
                {"ID": CID_A, "Status": "create", "TimeNano": 2_000_000, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}},
                {"ID": CID_A, "Status": "start", "TimeNano": 2_000_100, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}},
                {"ID": CID_A, "Status": "remove", "TimeNano": 2_000_200, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}},
            ]
            reg = root / "reg.jsonl"
            ev = root / "ev.jsonl"
            reg.write_text(json.dumps(good_reg) + "\n")
            ev.write_text("\n".join(json.dumps(e) for e in good_evs) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 0)

            # Missing start event
            ev.write_text("\n".join(json.dumps(e) for e in good_evs if not (e["ID"] == CID_A and e["Status"] == "start")) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Unmatched create event
            ev.write_text("\n".join(json.dumps(e) for e in [*good_evs, {"ID": CID_B, "Status": "create", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}}]) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Malformed JSON event
            ev.write_text("\n".join(json.dumps(e) for e in good_evs) + "\n{corrupt\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Probe instance polluting worker registry
            ev.write_text("\n".join(json.dumps(e) for e in good_evs) + "\n")
            reg.write_text(json.dumps({**good_reg, "instance": "q12345678-probe"}) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Wrong image
            reg.write_text(json.dumps({**good_reg, "image_id": IMG_WRONG}) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)

            # Wrong runtime (crun)
            reg.write_text(json.dumps({**good_reg, "oci_runtime": "crun"}) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp), str(root)).returncode, 1)


class CleanupSafetyTests(unittest.TestCase):
    def _base_containers(self):
        return [
            {"id": CID_UNREL_LABELED, "name": "prod-worker", "instance": "unrelated-prod", "workspace": "prod"},
            {"id": CID_UNREL_PLAIN, "name": "other-app", "instance": "", "workspace": ""},
            {"id": CID_COLLIDE, "name": "wsmcp-q12345678-g2-collide", "instance": "unrelated-owner", "workspace": "other"},
            {"id": CID_OWNED, "name": "wsmcp-q12345678-g2-a", "instance": "q12345678-g2", "workspace": "alpha"},
        ]

    def _run_cleanup(self, containers, extra_env=None, owned_lines=None, active_procs=None, token="tok-abc123"):
        with tempfile.TemporaryDirectory(prefix="wsmcp-cleanup-") as td:
            root = pathlib.Path(td)
            ev = root / "evidence"
            ev.mkdir(mode=0o700)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = root / "state.json"
            state.write_text(json.dumps(containers))
            (ev / "owned-instances.txt").write_text("q12345678-g2\n")
            (ev / "auxiliary-instances.txt").write_text("")
            (ev / "owned-containers.txt").write_text("\n".join(owned_lines or []) + ("\n" if owned_lines else ""))
            (ev / "active-procs.jsonl").write_text("\n".join(json.dumps(p) for p in (active_procs or [])) + ("\n" if active_procs else ""))
            ev_pid_file = ev / "events-pid.txt"
            ev_pid_file.write_text("")
            env = {
                **os.environ,
                "MOCK_PODMAN_STATE": str(state),
                "WSMCP_CLEANUP_STABILITY_SEC": "0.1",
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

    def test_colliding_unrelated_container_and_name_entry_never_deleted(self):
        rc, doc, remaining = self._run_cleanup(
            self._base_containers(),
            owned_lines=[
                f"{CID_OWNED} q12345678-g2",
                "wsmcp-q12345678-g2-collide",
                f"{CID_COLLIDE} q12345678-g2",  # inspect reveals unrelated-owner!
            ],
        )
        self.assertNotEqual(rc, 0)
        self.assertEqual(doc["status"], "FAIL")
        self.assertGreaterEqual(doc["ownership_mismatches_count"], 2)
        self.assertEqual({c["id"] for c in remaining}, {CID_UNREL_LABELED, CID_UNREL_PLAIN, CID_COLLIDE})

    def test_recycled_or_invalid_pid_skipped_and_unrelated_survives(self):
        unrelated = subprocess.Popen(["sleep", "30"])
        try:
            rc, doc, remaining = self._run_cleanup(
                self._base_containers(),
                active_procs=[
                    {"pid": unrelated.pid, "starttime": "999999999", "role": "gate"},
                    {"pid": 999999, "starttime": "123", "role": "gate"},
                ],
                token="tok-recycled-test",
            )
            self.assertEqual(rc, 0)
            self.assertIsNone(unrelated.poll(), "unrelated process must not be killed")
            self.assertGreaterEqual(doc["stale_or_recycled_pids_skipped"], 1)
            self.assertEqual({c["id"] for c in remaining}, {CID_UNREL_LABELED, CID_UNREL_PLAIN, CID_COLLIDE})
        finally:
            unrelated.terminate()
            unrelated.wait(5)

    def test_separate_pgid_descendant_with_token_terminated(self):
        token = f"tok-desc-{os.getpid()}-{time.time_ns()}"
        desc = subprocess.Popen(
            ["python3", "-c", "import os, time; os.setpgrp(); time.sleep(30)"],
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
            self.assertIsNotNone(desc.wait(timeout=3), "separate-PGID token descendant must be stopped")
            self.assertIsNone(unrelated.poll(), "unrelated process must survive")
        finally:
            for p in (desc, unrelated):
                if p.poll() is None:
                    p.terminate()
                    p.wait(5)

    def test_late_container_creation_detected_on_sweep2(self):
        rc, doc, _ = self._run_cleanup(self._base_containers(), extra_env={"MOCK_PODMAN_LATE_INJECT": "1"})
        self.assertNotEqual(rc, 0)
        self.assertEqual(doc["status"], "FAIL")
        self.assertGreaterEqual(doc["late_containers_detected_count"], 1)

    def test_inventory_and_exists_errors_fail_closed(self):
        for label, extra, want_len in (
            ("ps_fail", {"MOCK_PODMAN_FAIL_PS": "1"}, 3),
            ("exists_err", {"MOCK_PODMAN_EXISTS_EXIT": "2"}, 4),
        ):
            rc, doc, remaining = self._run_cleanup(
                self._base_containers(),
                owned_lines=[f"{CID_OWNED} q12345678-g2"],
                extra_env=extra,
            )
            self.assertNotEqual(rc, 0, label)
            self.assertEqual(doc["inventory_status"], "UNAVAILABLE", label)
            self.assertEqual(doc["status"], "FAIL", label)
            self.assertEqual(len(remaining), want_len, label)
            self.assertTrue({CID_UNREL_LABELED, CID_UNREL_PLAIN, CID_COLLIDE}.issubset({c["id"] for c in remaining}), label)

    def test_container_exists_timeout_fails_closed(self):
        orig_run = qv.run_bounded

        def fake_run(cmd, timeout=30):
            if "container" in cmd and "exists" in cmd:
                return 124, "", "timed out", True
            return orig_run(cmd, timeout=timeout)

        with tempfile.TemporaryDirectory(prefix="wsmcp-timeout-") as td:
            root = pathlib.Path(td)
            ev = root / "evidence"
            ev.mkdir(mode=0o700)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state = root / "state.json"
            state.write_text(json.dumps(self._base_containers()))
            (ev / "owned-instances.txt").write_text("q12345678-g2\n")
            (ev / "auxiliary-instances.txt").write_text("")
            (ev / "owned-containers.txt").write_text(f"{CID_OWNED} q12345678-g2\n")
            (ev / "active-procs.jsonl").write_text("")
            (ev / "events-pid.txt").write_text("")
            old_state = os.environ.get("MOCK_PODMAN_STATE")
            old_stab = os.environ.get("WSMCP_CLEANUP_STABILITY_SEC")
            os.environ["MOCK_PODMAN_STATE"] = str(state)
            os.environ["WSMCP_CLEANUP_STABILITY_SEC"] = "0.0"
            qv.run_bounded = fake_run
            try:
                rc = qv.cmd_cleanup(
                    str(ev), str(mock_podman), str(REPO), str(ev / "no-wt"),
                    "q12345678", "tok-to", str(os.getpid()), str(ev / "events-pid.txt"),
                )
            finally:
                qv.run_bounded = orig_run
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
            self.assertEqual(doc["inventory_status"], "UNAVAILABLE")
            self.assertEqual(doc["status"], "FAIL")
            self.assertEqual(len(json.loads(state.read_text())), 4)

    def test_sigterm_failure_timeout_and_success_preserve_exit_codes(self):
        for scenario, want_rc in (("success", 0), ("failure", 7), ("timeout", 124), ("sigterm", 143)):
            with tempfile.TemporaryDirectory(prefix=f"wsmcp-trap-{scenario}-") as td:
                root = pathlib.Path(td)
                ev = root / "evidence"
                ev.mkdir(mode=0o700)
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
                env = {**os.environ, "MOCK_PODMAN_STATE": str(state), "WSMCP_CLEANUP_STABILITY_SEC": "0.1"}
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


class BootstrapAndElfTests(unittest.TestCase):
    def test_bash_syntax_and_zero_python_asserts(self):
        res = subprocess.run(["bash", "-n", str(RUNBOOK)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        tree = ast.parse(VALIDATOR.read_text(), filename=str(VALIDATOR))
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.Assert, "found assert in qualify_validate.py")
        blocks = re.findall(r"<<'PY'[^\n]*\n(.*?)\nPY", RUNBOOK.read_text(), flags=re.S)
        self.assertGreaterEqual(len(blocks), 6)
        for idx, block in enumerate(blocks, 1):
            bt = ast.parse(block, filename=f"qualify_p70.sh:block{idx}")
            for node in ast.walk(bt):
                self.assertNotIsInstance(node, ast.Assert, f"found assert in runbook block {idx}")

    def test_bootstrap_rejects_missing_sha_checksums_and_unsafe_evidence_root(self):
        s_sha = sha256_of(RUNBOOK)
        v_sha = sha256_of(VALIDATOR)
        for label, args in (
            ("no_args", []),
            ("short_sha", ["--sha", "deadbeef", "--expected-script-sha256", s_sha, "--expected-validator-sha256", v_sha]),
            ("missing_script_sha", ["--sha", COMMIT, "--expected-validator-sha256", v_sha]),
            ("missing_validator_sha", ["--sha", COMMIT, "--expected-script-sha256", s_sha]),
            ("bad_script_sha", ["--sha", COMMIT, "--expected-script-sha256", "0" * 64, "--expected-validator-sha256", v_sha]),
            ("bad_validator_sha", ["--sha", COMMIT, "--expected-script-sha256", s_sha, "--expected-validator-sha256", "0" * 64]),
        ):
            res = subprocess.run([str(RUNBOOK), *args], capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0, label)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            link = root / "link"
            link.symlink_to(real_dir)
            permissive = root / "open"
            permissive.mkdir(mode=0o777)
            permissive.chmod(0o777)
            for label, ev_root in (
                ("symlink", str(link)),
                ("symlink_slash", str(link) + "/"),
                ("mode_0777", str(permissive)),
                ("unignored_in_repo", str(REPO / "not-ignored-qual-dir")),
            ):
                res = subprocess.run(
                    [
                        str(RUNBOOK), "--sha", COMMIT,
                        "--expected-script-sha256", s_sha,
                        "--expected-validator-sha256", v_sha,
                        "--evidence-root", ev_root,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, label)

    def test_verify_elf_mandatory_checks(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fake_bin = root / "mock_worker"
            fake_bin.write_bytes(b"fake-elf")
            fake_readelf = root / "readelf"

            for label, script_body, want_rc in (
                ("clean_static", "#!/usr/bin/env bash\nif [ \"$1\" = -d ]; then echo 'Dynamic section empty'; else echo 'LOAD 0x0'; fi\n", 0),
                ("has_needed", "#!/usr/bin/env bash\nif [ \"$1\" = -d ]; then echo ' (NEEDED) Shared library: [libc.so.6]'; else echo 'LOAD 0x0'; fi\n", 1),
                ("has_interp", "#!/usr/bin/env bash\nif [ \"$1\" = -d ]; then echo 'ok'; else echo '  INTERP 0x200'; fi\n", 1),
                ("readelf_fails", "#!/usr/bin/env bash\nexit 1\n", 1),
            ):
                fake_readelf.write_text(script_body)
                fake_readelf.chmod(0o700)
                env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}"}
                res = run_validator(
                    "verify-elf", str(fake_bin),
                    str(root / f"{label}.d"), str(root / f"{label}.l"), str(root / f"{label}.json"),
                    env=env,
                )
                self.assertEqual(res.returncode, want_rc, f"{label}: {res.stdout} {res.stderr}")

            # Missing readelf entirely
            empty_path = root / "empty"
            empty_path.mkdir()
            res = run_validator(
                "verify-elf", str(fake_bin),
                str(root / "miss.d"), str(root / "miss.l"), str(root / "miss.json"),
                env={**os.environ, "PATH": str(empty_path)},
            )
            self.assertEqual(res.returncode, 1)


class NativeOutcomeAndIsolationTests(unittest.TestCase):
    def test_crash_outcomes_reject_timeouts_os_errors_and_malformed_json(self):
        self.assertEqual(check_native.classify_line("").kind, "eof")
        self.assertTrue(check_native.is_permitted_crash_outcome(check_native.classify_line("")))
        self.assertEqual(check_native.classify_socket_exception(ConnectionResetError("reset")).kind, "reset")
        self.assertTrue(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(ConnectionResetError("reset"))))
        self.assertEqual(check_native.classify_socket_exception(BrokenPipeError("pipe")).kind, "reset")
        self.assertTrue(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(BrokenPipeError("pipe"))))

        self.assertEqual(check_native.classify_socket_exception(TimeoutError("timed out")).kind, "timeout")
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(TimeoutError("timed out"))))
        self.assertEqual(check_native.classify_socket_exception(FuturesTimeoutError()).kind, "timeout")
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(FuturesTimeoutError())))
        self.assertEqual(check_native.classify_socket_exception(OSError("unrelated")).kind, "os_error")
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_socket_exception(OSError("unrelated"))))
        self.assertEqual(check_native.classify_line("{bad json").kind, "malformed")
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_line("{bad json")))
        self.assertEqual(check_native.classify_line('{"jsonrpc":"2.0","id":1,"error":{"code":"bad","message":"x"}}').kind, "malformed")
        self.assertFalse(check_native.is_permitted_crash_outcome(check_native.classify_line('{"result":{"content":[{"text":"ok"}]}}')))

    def test_positive_identity_rejects_errors_and_foreign_leaks(self):
        all_accts = ["account-1", "account-2", "account-7", "account-10"]
        err_is_error = check_native.classify_line(json.dumps({
            "jsonrpc": "2.0", "id": 1,
            "result": {"isError": True, "content": [{"text": "error for account-1@example.test"}]},
        }))
        self.assertEqual(err_is_error.kind, "app_error")
        self.assertEqual(check_native.matches_positive_identity("account-1", all_accts, "account-1@example.test", err_is_error), (False, []))

        rpc_err = check_native.classify_line(json.dumps({
            "jsonrpc": "2.0", "id": 1,
            "error": {"code": -32000, "message": "failed for account-1@example.test"},
        }))
        self.assertEqual(rpc_err.kind, "protocol_error")
        self.assertFalse(check_native.matches_positive_identity("account-1", all_accts, "account-1@example.test", rpc_err)[0])

        ok_clean = check_native.classify_line(json.dumps({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"text": '[{"id":"account-1@example.test"}]'}]},
        }))
        self.assertEqual(check_native.matches_positive_identity("account-1", all_accts, "account-1@example.test", ok_clean), (True, []))

        ok_hyphen_leak = check_native.classify_line(json.dumps({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"text": "account-1@example.test and account-2-event-1"}]},
        }))
        self.assertEqual(check_native.matches_positive_identity("account-1", all_accts, "account-1@example.test", ok_hyphen_leak), (False, ["account-2"]))

        ok_email_leak = check_native.classify_line(json.dumps({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"text": "account-1@example.test account-7@example.test"}]},
        }))
        self.assertEqual(check_native.matches_positive_identity("account-1", all_accts, "account-1@example.test", ok_email_leak), (False, ["account-7"]))

        self.assertEqual(check_native.foreign_leaks("account-1", all_accts, "account-10@example.test"), ["account-10"])
        self.assertEqual(check_native.foreign_leaks("account-10", all_accts, "account-10@example.test"), [])


class ResourceAndManifestTests(unittest.TestCase):
    def test_resource_accounting_provenance_and_numeric_checks(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "res.json"
            valid = make_resource_doc("q12345678-g3", "synthetic-mock")
            args = ("resource", str(p), COMMIT, EXE_SHA, "3000000", "krun", IMG_MOCK, "synthetic-mock", "q12345678-g3")
            p.write_text(json.dumps(valid))
            self.assertEqual(run_validator(*args).returncode, 0)

            for label, mutate, want_rc in (
                ("cycles_mismatch", lambda d: d.update(cycles=1000, workers_started=200), 1),
                ("bad_exit_code", lambda d: d.update(controller_exit_code=1), 1),
                ("worker_after_shutdown", lambda d: d.update(workers_after_shutdown=1), 1),
                ("worker_during_disc", lambda d: d.update(workers_started_during_discovery=1), 1),
                ("missing_kernel", lambda d: d.pop("kernel"), 2),
                ("sha_mismatch", lambda d: d.update(executable_sha256="9" * 64), 1),
                ("bool_rss", lambda d: d["cold"].update(peak_rss_bytes=True), 1),
                ("neg_cpu", lambda d: d["after_cycles"].update(cpu_percent_of_one_core=-0.1), 1),
                ("synthetic_conn", lambda d: d.update(provider_connections=1), 1),
            ):
                bad = json.loads(json.dumps(valid))
                mutate(bad)
                p.write_text(json.dumps(bad))
                self.assertEqual(run_validator(*args).returncode, want_rc, label)

            # Non-finite NaN JSON
            p.write_text(json.dumps(valid).replace("0.02", "NaN"))
            self.assertEqual(run_validator(*args).returncode, 1)

    def test_exact_codex_case2_marker_only_manifest_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            for gate in qv.EXPECTED_MANIFEST_GATES:
                (root / f"{gate}.validation.txt").write_text("PASS:\n")
            res = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertNotEqual(res.returncode, 0, res.stdout)

    def _build_valid_evidence_dir(self, root):
        run_id = "q12345678"
        (root / "baseline-inventory.txt").write_text("")
        (root / "baseline-inventory.txt.stderr.log").write_text("")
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
            "stripped_binary": "/ev/bin/workspaces-mcp",
            "stripped_binary_sha256": EXE_SHA,
            "stripped_binary_bytes": 3_000_000,
        }))
        (root / "g2-mock-binary.json").write_text(json.dumps({
            "status": "PASS",
            "binary_target": "x86_64-unknown-linux-musl",
            "binary_sha256": "5" * 64,
            "readelf_d_exit_code": 0,
            "readelf_l_exit_code": 0,
            "needed_count": 0,
            "interp_present": False,
        }))
        (root / "g2-mock-readelf-d.stdout.log").write_text("empty\n")
        (root / "g2-mock-readelf-l.stdout.log").write_text("LOAD\n")
        (root / "g2-mock-image.iid").write_text(IMG_MOCK + "\n")
        (root / "g4-google-image.iid").write_text(IMG_GOOGLE + "\n")
        (root / "image-provenance.json").write_text(json.dumps({
            "mock_image_tag": "localhost/mock:q1",
            "mock_image_id": IMG_MOCK,
            "mock_image_commit": COMMIT,
            "google_image_tag": "localhost/google:q1",
            "google_image_id": IMG_GOOGLE,
            "google_image_commit": COMMIT,
        }))
        (root / "observer-status.json").write_text(json.dumps({
            "status": "PASS",
            "event_logger": "journald",
            "probe_container_id": CID_PROBE,
            "probe_barrier_seen": True,
            "completion_container_id": CID_BARRIER,
            "completion_barrier_seen": True,
            "alive_before_stop": True,
            "stop_signal": "SIGTERM",
            "observer_exit_code": 143,
        }))
        (root / "cleanup-status.json").write_text(json.dumps({
            "run_id": run_id,
            "cleanup_exit_code": 0,
            "inventory_status": "OK",
            "remaining_owned_pids_count": 0,
            "remaining_owned_containers_count": 0,
            "late_containers_detected_count": 0,
            "ownership_mismatches_count": 0,
            "failed_removals_count": 0,
            "worktree_removed": True,
            "status": "PASS",
        }))
        (root / "g0-kvm.stdout.log").write_text("KVM functional: API version 12\n")
        (root / "g0-kvm.stderr.log").write_text("")
        (root / "g0-kvm.exitcode").write_text("0\n")
        (root / "g0-kvm.validation.txt").write_text("PASS: KVM\n")
        (root / "g0-probe-runtime.txt").write_text("probe_oci_runtime=krun\n")
        (root / "g0-probe-create.stdout.log").write_text(CID_PROBE + "\n")
        (root / "g0-probe-create.stderr.log").write_text("")
        (root / "g0-probe.stdout.log").write_text("")
        (root / "g0-probe.stderr.log").write_text("synthetic worker diagnostics\n")
        (root / "g0-probe.exitcode").write_text("0\n")
        (root / "g0-probe.validation.txt").write_text("PASS: probe\n")
        (root / "g0-probe-event.validation.txt").write_text("PASS: observed remove\n")
        (root / "observer-barrier-event.validation.txt").write_text("PASS: observed remove\n")
        (root / "g1-binary-size.validation.txt").write_text("PASS: size\n")

        for g in qv.EXPECTED_CMD_GATES:
            (root / f"{g}.args.txt").write_text("cmd arg\n")
            (root / f"{g}.stdout.log").write_text("ok\n")
            (root / f"{g}.stderr.log").write_text("")
            (root / f"{g}.exitcode").write_text("0\n")
            (root / f"{g}.validation.txt").write_text("PASS: cmd\n")

        order = [{"seq": i, "gate": g, "exit_code": 0} for i, g in enumerate(qv.EXPECTED_EXECUTION_ORDER, 1)]
        (root / "execution-order.jsonl").write_text("\n".join(json.dumps(r) for r in order) + "\n")

        gates = {}
        reg_lines = []
        ev_lines = [
            json.dumps({"ID": CID_PROBE, "Status": "create", "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-probe"}}),
            json.dumps({"ID": CID_PROBE, "Status": "remove", "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-probe"}}),
            json.dumps({"ID": CID_BARRIER, "Status": "create", "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-barrier"}}),
            json.dumps({"ID": CID_BARRIER, "Status": "remove", "Attributes": {"io.workspaces-mcp.instance": f"{run_id}-barrier"}}),
        ]
        counter = 1
        for gate, kind, extra in qv.EXPECTED_JSON_GATES:
            if gate == "g2-microvm":
                glabel, rep, inst, img, min_w, rrep, doc = "g2", "1", f"{run_id}-g2", IMG_MOCK, 1, None, make_microvm_doc()
                args_txt = f"python3 scripts/check_microvm.py --runtime krun --image {img} --instance {inst}\n"
            elif gate == "g3-idle-synthetic":
                glabel, rep, inst, img, min_w, rrep, doc = "g3", "1", f"{run_id}-g3", IMG_MOCK, 200, f"{gate}.json", make_resource_doc(f"{run_id}-g3", "synthetic-mock", cycles=100, workers_started=200)
                args_txt = f"python3 scripts/measure_idle.py --runtime krun --image {img} --instance {inst}\n"
            elif gate == "g4-google-worker":
                glabel, rep, inst, img, min_w, rrep, doc = "g4", "1", f"{run_id}-g4", IMG_GOOGLE, 2, None, make_google_worker_doc()
                args_txt = f"python3 scripts/check_google_worker.py --runtime krun --image {img} --instance {inst}\n"
            elif gate == "g7-idle-native-mock":
                glabel, rep, inst, img, min_w, rrep, doc = "g7", "1", f"{run_id}-g7", IMG_MOCK, 200, f"{gate}.json", make_resource_doc(f"{run_id}-g7", "native-mock-relay", cycles=100, workers_started=200)
                args_txt = f"python3 scripts/measure_idle.py --runtime krun --native --image {img} --instance {inst}\n"
            elif kind == "native" and extra == 2:
                idx = gate.split("run")[1]
                glabel, rep, inst, img, min_w, rrep, doc = "g5", idx, f"{run_id}-g5-r{idx}", IMG_GOOGLE, 2, None, make_native_doc(2)
                args_txt = f"python3 scripts/check_native.py --runtime krun --image {img} --accounts 2 --instance {inst}\n"
            else:
                idx = gate.split("run")[1]
                glabel, rep, inst, img, min_w, rrep, doc = "g6", idx, f"{run_id}-g6-r{idx}", IMG_GOOGLE, 6, None, make_native_doc(6)
                args_txt = f"python3 scripts/check_native.py --runtime krun --image {img} --accounts 6 --instance {inst}\n"

            gates[gate] = {"gate": glabel, "repetition": rep, "image_id": img, "instance": inst, "min_workers": min_w, "resource_report": rrep}
            (root / f"{gate}.args.txt").write_text(args_txt)
            (root / f"{gate}.json").write_text(json.dumps(doc))
            (root / f"{gate}.stderr.log").write_text("")
            (root / f"{gate}.exitcode").write_text("0\n")
            (root / f"{gate}.post-inventory.txt").write_text("")
            (root / f"{gate}.validation.txt").write_text("PASS: ok\n")
            for _ in range(min_w):
                cid = f"{counter:064x}"
                counter += 1
                ts_ns = 2_000_000 + counter
                reg_lines.append(json.dumps({
                    "action": "created",
                    "ts_ns": ts_ns,
                    "container_id": cid,
                    "image_id": img,
                    "oci_runtime": "krun",
                    "instance": inst,
                    "workspace": "alpha",
                    "gate": glabel,
                    "repetition": rep,
                }))
                for st in ("create", "start", "remove"):
                    ev_lines.append(json.dumps({
                        "ID": cid,
                        "Status": st,
                        "TimeNano": ts_ns,
                        "Attributes": {"io.workspaces-mcp.instance": inst},
                    }))

        (root / "gate-expectations.json").write_text(json.dumps({
            "expected_runtime": "krun",
            "allowed_instances": [spec["instance"] for spec in gates.values()],
            "probe_instances": [f"{run_id}-probe", f"{run_id}-barrier"],
            "probe_container_ids": [CID_PROBE, CID_BARRIER],
            "gates": gates,
        }))
        (root / "worker-registry.jsonl").write_text("\n".join(reg_lines) + "\n")
        (root / "podman-events.jsonl").write_text("\n".join(ev_lines) + "\n")
        (root / "worker-runtime-reconciliation.validation.txt").write_text("PASS: workers\n")

    def test_full_valid_manifest_passes_and_corrupting_each_category_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._build_valid_evidence_dir(root)
            res = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn(f"({len(qv.EXPECTED_MANIFEST_GATES)}/{len(qv.EXPECTED_MANIFEST_GATES)} gates passed", res.stdout)

        for rel in (
            "baseline-inventory.txt",
            "g0-provenance.json",
            "g2-mock-binary.json",
            "g2-mock-image.iid",
            "g4-google-image.iid",
            "g0-probe.stderr.log",
            "g0-probe-event.validation.txt",
            "observer-barrier-event.validation.txt",
            "image-provenance.json",
            "observer-status.json",
            "cleanup-status.json",
            "execution-order.jsonl",
            "g1-test.args.txt",
            "g1-test.exitcode",
            "g5-native-2-run10.post-inventory.txt",
            "g5-native-2-run10.json",
            "g7-idle-native-mock.args.txt",
            "worker-registry.jsonl",
            "podman-events.jsonl",
        ):
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                self._build_valid_evidence_dir(root)
                target = root / rel
                if rel == "g7-idle-native-mock.args.txt":
                    target.write_text(target.read_text().strip() + " --fake-google /x\n")
                else:
                    target.unlink()
                res = run_validator("manifest", str(root), COMMIT, SCRIPT_SHA, VALIDATOR_SHA)
                self.assertNotEqual(res.returncode, 0, f"manifest must fail when corrupt/missing {rel}")

    def test_remove_without_attributes_and_resource_discovery_reconciliation(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            exp_path = root / "exp.json"
            res_path = root / "g3.json"
            res_doc = make_resource_doc("q12345678-g3", "synthetic-mock", cycles=100, workers_started=1, disc_ns=1_000_000)
            res_path.write_text(json.dumps(res_doc))
            exp_path.write_text(json.dumps({
                "expected_runtime": "krun",
                "allowed_instances": ["q12345678-g3"],
                "probe_instances": [],
                "probe_container_ids": [],
                "gates": {
                    "g3-idle-synthetic": {
                        "gate": "g3",
                        "repetition": "1",
                        "image_id": IMG_MOCK,
                        "instance": "q12345678-g3",
                        "min_workers": 1,
                        "resource_report": "g3.json",
                    }
                },
            }))
            reg = root / "reg.jsonl"
            ev = root / "ev.jsonl"
            base_reg = {
                "action": "created",
                "ts_ns": 2_000_000,
                "container_id": CID_A,
                "image_id": IMG_MOCK,
                "oci_runtime": "krun",
                "instance": "q12345678-g3",
                "workspace": "alpha",
                "gate": "g3",
                "repetition": "1",
            }
            base_evs = [
                {"ID": CID_A, "Type": "container", "Status": "create", "TimeNano": 2_000_000, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g3"}},
                {"ID": CID_A, "Type": "container", "Status": "start", "TimeNano": 2_000_100, "Attributes": {"io.workspaces-mcp.instance": "q12345678-g3"}},
                # Omit Attributes on remove to verify fallback matching by immutable CID.
                {"ID": CID_A, "Type": "container", "Status": "remove", "TimeNano": 2_000_200},
                # Non-container event with same instance should be ignored cleanly.
                {"ID": "ignored", "Type": "image", "Status": "pull", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g3"}},
            ]
            reg.write_text(json.dumps(base_reg) + "\n")
            ev.write_text("\n".join(json.dumps(e) for e in base_evs) + "\n")
            ok = run_validator("workers", str(reg), str(ev), str(exp_path), str(root))
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

            # Trace ts_ns during discovery window must fail.
            reg.write_text(json.dumps({**base_reg, "ts_ns": 1_000_000}) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp_path), str(root)).returncode, 1)

            # Event TimeNano during discovery window must fail.
            reg.write_text(json.dumps(base_reg) + "\n")
            early_evs = [dict(e, TimeNano=999_999) if e["Status"] == "create" else e for e in base_evs]
            ev.write_text("\n".join(json.dumps(e) for e in early_evs) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp_path), str(root)).returncode, 1)

            # Missing timestamp on create event for resource gate must return PARTIAL (2).
            no_ts_evs = [{k: v for k, v in e.items() if k != "TimeNano"} if e["Status"] == "create" else e for e in base_evs]
            ev.write_text("\n".join(json.dumps(e) for e in no_ts_evs) + "\n")
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp_path), str(root)).returncode, 2)

            # Report workers_started mismatch against traced count must fail.
            ev.write_text("\n".join(json.dumps(e) for e in base_evs) + "\n")
            res_path.write_text(json.dumps({**res_doc, "workers_started": 2}))
            self.assertEqual(run_validator("workers", str(reg), str(ev), str(exp_path), str(root)).returncode, 1)

    def test_relative_evidence_root_and_pinned_worktree_mismatch_cleans_up(self):
        old_sha_res = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "--verify", "c91696d^{commit}"],
            capture_output=True,
            text=True,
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
            ev_rel = "rel-ev"
            before_wt = subprocess.run(
                ["git", "-C", str(REPO), "worktree", "list", "--porcelain"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            res = subprocess.run(
                [
                    str(RUNBOOK),
                    "--sha", old_sha,
                    "--expected-script-sha256", s_sha,
                    "--expected-validator-sha256", v_sha,
                    "--evidence-root", ev_rel,
                ],
                cwd=str(root),
                env={
                    **os.environ,
                    "PODMAN_BIN": str(mock_podman),
                    "MOCK_PODMAN_STATE": str(state),
                    "WSMCP_CLEANUP_STABILITY_SEC": "0.05",
                },
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("worktree qualify_p70.sh SHA-256", res.stderr)
            after_wt = subprocess.run(
                ["git", "-C", str(REPO), "worktree", "list", "--porcelain"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertEqual(after_wt, before_wt, "detached worktree must be cleaned up on checksum mismatch")


if __name__ == "__main__":
    unittest.main()
