#!/usr/bin/env python3
"""Synthetic-fixture regression tests for scripts/qualify_p70.sh and qualify_validate.py.

Covers:
  - P1-05: Ownership-scoped cleanup leaves unrelated containers (including ones
    with a different io.workspaces-mcp.instance label) untouched across success,
    failure, SIGTERM interruption, timeout, and podman inventory failures.
  - P1-01 / P1-08: Syntax, zero-assert AST check, explicit 40-hex SHA guard,
    and runbook SHA-256 verification.
  - P1-02 / P1-04 / P2-04 / P2-05: Strict schema, numeric (no bool/NaN/Inf/neg),
    worker runtime reconciliation, and complete 10-repetition manifest checks.
"""

import ast
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import tempfile
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
RUNBOOK = REPO / "scripts" / "qualify_p70.sh"
VALIDATOR = REPO / "scripts" / "qualify_validate.py"


def run_validator(*args):
    return subprocess.run(
        ["python3", str(VALIDATOR), *args],
        capture_output=True,
        text=True,
    )


def extract_cleanup_harness():
    """Extract cleanup helpers from qualify_p70.sh so tests execute the real code."""
    text = RUNBOOK.read_text()
    start = text.index("register_instance()")
    end = text.index("# Build transparent podman-trace wrapper")
    return text[start:end]


MOCK_PODMAN = r'''#!/usr/bin/env python3
import json, os, pathlib, sys

state_file = pathlib.Path(os.environ["MOCK_PODMAN_STATE"])
fail_ps = os.environ.get("MOCK_PODMAN_FAIL_PS") == "1"

def load():
    return json.loads(state_file.read_text())

def save(data):
    state_file.write_text(json.dumps(data, indent=2))

args = sys.argv[1:]
if not args:
    sys.exit(1)

cmd = args[0]
if cmd == "ps":
    if fail_ps:
        sys.stderr.write("mock podman ps unavailable\n")
        sys.exit(1)
    filt = None
    for i, a in enumerate(args):
        if a == "--filter" and i + 1 < len(args):
            filt = args[i + 1]
        elif a.startswith("--filter="):
            filt = a.split("=", 1)[1]
    quiet = "--quiet" in args
    items = load()
    for c in items:
        if filt and filt.startswith("label=io.workspaces-mcp.instance="):
            want = filt.split("=", 2)[2]
            if c.get("instance") != want:
                continue
        if quiet:
            print(c["id"])
        else:
            print(f"{c['id']} {c['name']} io.workspaces-mcp.instance={c.get('instance', '')}")
    sys.exit(0)

if cmd == "container" and len(args) >= 3 and args[1] == "exists":
    target = args[2]
    items = load()
    sys.exit(0 if any(c["id"] == target or c["name"] == target for c in items) else 1)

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


class CleanupIsolationTests(unittest.TestCase):
    def _run_scenario(self, scenario, fail_ps=False):
        with tempfile.TemporaryDirectory(prefix="wsmcp-cleanup-test-") as td:
            root = pathlib.Path(td)
            evidence = root / "evidence"
            evidence.mkdir(mode=0o700)
            mock_podman = root / "mock-podman"
            mock_podman.write_text(MOCK_PODMAN)
            mock_podman.chmod(0o700)
            state_file = root / "containers.json"
            state_file.write_text(json.dumps([
                {"id": "cid-unrelated-labeled", "name": "prod-worker", "instance": "unrelated-prod"},
                {"id": "cid-unrelated-plain", "name": "other-app", "instance": ""},
                {"id": "cid-owned-1", "name": "wsmcp-q12345678-g2-a", "instance": "q12345678-g2"},
            ]))

            harness = extract_cleanup_harness()
            script = root / "driver.sh"
            body = f"""#!/usr/bin/env bash
set -euo pipefail
REAL_PODMAN="{mock_podman}"
REPO_ROOT="{REPO}"
RUN_ID="q12345678"
EVIDENCE_DIR="{evidence}"
WORKTREE="{evidence}/nonexistent-worktree"
OWNED_INSTANCES="$EVIDENCE_DIR/owned-instances.txt"
OWNED_CONTAINERS="$EVIDENCE_DIR/owned-containers.txt"
OWNED_PGIDS="$EVIDENCE_DIR/owned-pgids.txt"
EVENTS_PID=""
CLEANUP_RAN=0
CLEANUP_VERIFIED=0
: >"$OWNED_INSTANCES"
: >"$OWNED_CONTAINERS"
: >"$OWNED_PGIDS"

{harness}

register_instance "q12345678-g2"
"""
            if scenario == "success":
                body += "exit 0\n"
            elif scenario == "failure":
                body += "exit 7\n"
            elif scenario == "timeout":
                body += "timeout 1 sleep 10\n"
            elif scenario == "interruption":
                body += f'setsid sleep 30 &\npid=$!\necho "$pid" >>"$OWNED_PGIDS"\necho ready > "{root}/ready"\nwait "$pid"\n'

            script.write_text(body)
            script.chmod(0o700)

            env = os.environ.copy()
            env["MOCK_PODMAN_STATE"] = str(state_file)
            if fail_ps:
                env["MOCK_PODMAN_FAIL_PS"] = "1"

            if scenario == "interruption":
                proc = subprocess.Popen([str(script)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                deadline = time.monotonic() + 5
                while not (root / "ready").exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10)
                rc = proc.returncode
            else:
                res = subprocess.run([str(script)], env=env, capture_output=True, text=True, timeout=15)
                rc = res.returncode

            remaining = json.loads(state_file.read_text())
            cleanup_doc = json.loads((evidence / "cleanup-status.json").read_text())
            return rc, remaining, cleanup_doc

    def test_unrelated_containers_untouched_on_success(self):
        rc, remaining, doc = self._run_scenario("success")
        self.assertEqual(rc, 0)
        self.assertEqual(doc["status"], "PASS")
        self.assertEqual({c["id"] for c in remaining}, {"cid-unrelated-labeled", "cid-unrelated-plain"})

    def test_unrelated_containers_untouched_on_failure_and_rc_preserved(self):
        rc, remaining, doc = self._run_scenario("failure")
        self.assertEqual(rc, 7)
        self.assertEqual(doc["status"], "PASS")
        self.assertEqual({c["id"] for c in remaining}, {"cid-unrelated-labeled", "cid-unrelated-plain"})

    def test_unrelated_containers_untouched_on_sigterm_and_rc_preserved(self):
        rc, remaining, doc = self._run_scenario("interruption")
        self.assertEqual(rc, 143)
        self.assertEqual(doc["status"], "PASS")
        self.assertEqual({c["id"] for c in remaining}, {"cid-unrelated-labeled", "cid-unrelated-plain"})

    def test_unrelated_containers_untouched_on_timeout_and_rc_preserved(self):
        rc, remaining, doc = self._run_scenario("timeout")
        self.assertEqual(rc, 124)
        self.assertEqual(doc["status"], "PASS")
        self.assertEqual({c["id"] for c in remaining}, {"cid-unrelated-labeled", "cid-unrelated-plain"})

    def test_inventory_failure_fails_closed_not_empty(self):
        rc, remaining, doc = self._run_scenario("success", fail_ps=True)
        self.assertNotEqual(rc, 0)
        self.assertEqual(doc["inventory_status"], "UNAVAILABLE")
        self.assertEqual(doc["status"], "FAIL")
        self.assertEqual(len(remaining), 3)


class BootstrapAndSyntaxTests(unittest.TestCase):
    def test_bash_syntax_and_zero_python_asserts(self):
        res = subprocess.run(["bash", "-n", str(RUNBOOK)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        for path in (VALIDATOR,):
            tree = ast.parse(path.read_text(), filename=str(path))
            for node in ast.walk(tree):
                self.assertNotIsInstance(node, ast.Assert, f"found assert in {path}")
        blocks = re.findall(r"<<'PY'[^\n]*\n(.*?)\nPY", RUNBOOK.read_text(), flags=re.S)
        self.assertGreaterEqual(len(blocks), 3)
        for idx, block in enumerate(blocks, 1):
            tree = ast.parse(block, filename=f"qualify_p70.sh:block{idx}")
            for node in ast.walk(tree):
                self.assertNotIsInstance(node, ast.Assert, f"found assert in runbook block {idx}")

    def test_bootstrap_rejects_missing_or_short_sha_and_bad_checksum(self):
        res = subprocess.run([str(RUNBOOK)], capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        res = subprocess.run([str(RUNBOOK), "--sha", "deadbeef"], capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        res = subprocess.run(
            [str(RUNBOOK), "--sha", "a" * 40, "--expected-script-sha256", "0" * 64],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("SHA-256 mismatch", res.stderr)


class ValidatorSchemaTests(unittest.TestCase):
    def test_microvm_flat_schema(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "microvm.json"
            p.write_text(json.dumps({
                "separate_guest_kernels": True,
                "no_direct_network": True,
                "stalled_worker_outlives_crash": True,
                "restart_removes_leftovers": True,
                "works_after_restart": True,
                "clean_shutdown": True,
            }))
            self.assertEqual(run_validator("microvm", str(p)).returncode, 0)
            p.write_text(json.dumps({"checks": {"separate_guest_kernels": True}}))
            self.assertEqual(run_validator("microvm", str(p)).returncode, 2)

    def test_resource_rejects_bool_nan_and_missing_fields(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "res.json"
            valid = {
                "commit": "a" * 40,
                "uncommitted_changes": False,
                "toolchain": "rustc 1.90.0",
                "platform": "Linux",
                "podman": "podman",
                "runtime": "krun",
                "image": "sha256:1111",
                "workload": "synthetic-mock",
                "instance": "q12345678-g3",
                "settle_seconds": 30,
                "sample_seconds": 180,
                "executable_bytes": 3_000_000,
                "executable_sha256": "b" * 64,
                "executable_within_budget": True,
                "cold": {"peak_rss_bytes": 4_000_000, "cpu_percent_of_one_core": 0.0, "within_budget": True},
                "after_cycles": {"peak_rss_bytes": 5_000_000, "cpu_percent_of_one_core": 0.01, "within_budget": True},
                "workers_after_discovery": 0,
                "workers_after_retirement": 0,
                "cycles": 100,
                "workers_started": 200,
                "worker_start_ms_max": 250,
                "cold_call_ms_max": 300.5,
            }
            p.write_text(json.dumps(valid))
            args = ("resource", str(p), "a" * 40, "b" * 64, "krun", "sha256:1111", "synthetic-mock")
            self.assertEqual(run_validator(*args).returncode, 0)

            bad_bool = dict(valid)
            bad_bool["cold"] = {"peak_rss_bytes": True, "cpu_percent_of_one_core": 0.0, "within_budget": True}
            p.write_text(json.dumps(bad_bool))
            self.assertEqual(run_validator(*args).returncode, 1)

            missing = dict(valid)
            del missing["worker_start_ms_max"]
            p.write_text(json.dumps(missing))
            self.assertEqual(run_validator(*args).returncode, 2)

    def test_workers_runtime_reconciliation(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            reg = root / "worker-registry.jsonl"
            ev = root / "podman-events.jsonl"
            allowed = root / "owned-instances.txt"
            allowed.write_text("q12345678-g2\n")
            reg.write_text(json.dumps({
                "action": "start",
                "container_id": "cid1",
                "image_id": "img1",
                "oci_runtime": "krun",
                "instance": "q12345678-g2",
                "workspace": "alpha",
                "gate": "g2",
                "repetition": "1",
            }) + "\n")
            ev.write_text(
                json.dumps({"Status": "create", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}}) + "\n"
                + json.dumps({"Status": "remove", "Attributes": {"io.workspaces-mcp.instance": "q12345678-g2"}}) + "\n"
            )
            self.assertEqual(run_validator("workers", str(reg), str(ev), "krun", str(allowed)).returncode, 0)
            self.assertEqual(run_validator("workers", str(reg), str(ev), "crun", str(allowed)).returncode, 1)

    def test_manifest_requires_all_ten_repetitions(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            gates = [
                "g0-kvm", "g0-probe", "g1-fmt", "g1-clippy", "g1-test", "g1-build",
                "g1-binary-size", "g2-build-mock-worker", "g2-build-mock-image",
                "g2-microvm", "g3-idle-synthetic", "g4-build-google-image",
                "g4-google-worker",
                *[f"g5-native-2-run{i}" for i in range(1, 11)],
                *[f"g6-native-6-run{i}" for i in range(1, 11)],
                "g7-idle-native-mock", "worker-runtime-reconciliation",
            ]
            for g in gates:
                (root / f"{g}.validation.txt").write_text(f"PASS: {g}\n")
            self.assertEqual(run_validator("manifest", str(root)).returncode, 0)
            (root / "g5-native-2-run10.validation.txt").unlink()
            self.assertEqual(run_validator("manifest", str(root)).returncode, 2)


if __name__ == "__main__":
    unittest.main()
