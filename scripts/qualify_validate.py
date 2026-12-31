#!/usr/bin/env python3
"""Strict qualification tracer, cleanup, report, worker, and manifest validator for P70.

Exit codes:
  0 -> PASS
  1 -> FAIL
  2 -> PARTIAL (missing mandatory measurement, schema field, or evidence)

Never uses Python `assert` statements for qualification decisions (P2-05).

Translated Podman invocation contract (P1-04):
  The controller invokes:
    podman --runtime=<rt> run --rm --interactive --pull=never ...
  `trace-podman` splits global options from `run` and translates it into:
    1. podman <global_args> create <sub_args>        (returns 64-hex container ID)
    2. podman <global_args> inspect --type container --format json <cid>
       (verifies Id, pinned Image digest, OCIRuntime, instance, workspace BEFORE start)
    3. exec podman <global_args> start --attach --interactive <cid>
       (inherits stdin/stdout/stderr streams directly, forwards EOF and exit status,
        uses Podman's default --sig-proxy behavior, and honors --rm removal on exit)
  Actual end-to-end krun compatibility of this translated sequence remains subject
  to a separately authorized disposable synthetic smoke test on P70.
"""

import datetime
import errno
import fcntl
import hashlib
import json
import math
import os
import pathlib
import re
import select
import shlex
import shutil
import signal
import stat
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

ANCILLARY_CONTAINER_STATUSES = {
    "attach",
    "init",
    "cleanup",
    "die",
    "died",
    "mount",
    "unmount",
    "stop",
    "kill",
    "exited",
    "sync",
    "checkpoint",
    "restore",
    "pause",
    "unpause",
    "oom",
}

PERMITTED_NON_CONTAINER_EVENT_TYPES = {"image", "network", "volume", "system", "pod"}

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

EXPECTED_CMD_EXACT_ARGS = {
    "g1-fmt": ["cargo", "fmt", "--check"],
    "g1-clippy": ["cargo", "clippy", "--all-targets", "--locked", "--", "-D", "warnings"],
    "g1-test": ["cargo", "test", "--locked", "--no-fail-fast"],
    "g1-script-tests": [
        "env",
        "-u", "WSMCP_REAL_PODMAN",
        "-u", "WSMCP_WORKER_REGISTRY",
        "-u", "WSMCP_OWNED_CONTAINERS",
        "-u", "WSMCP_ALLOWED_INSTANCES",
        "-u", "WSMCP_EXPECTED_RUNTIME",
        "-u", "WSMCP_EXPECTED_IMAGE",
        "-u", "WSMCP_EXPECTED_INSTANCE",
        "-u", "WSMCP_ALLOWED_WORKSPACES",
        "-u", "WSMCP_QUAL_RUN_TOKEN",
        "-u", "WSMCP_CURRENT_GATE",
        "-u", "WSMCP_CURRENT_REP",
        "python3", "-m", "unittest", "-v", "scripts/test_qualify_p70.py",
    ],
    "g1-build": ["cargo", "build", "--release", "--locked", "--bins", "--examples"],
    "g2-build-mock-worker": [
        "cargo", "build", "--release", "--locked",
        "--example", "mock_worker", "--target", "x86_64-unknown-linux-musl",
    ],
}

EXPECTED_JSON_SCRIPTS = {
    "microvm": "scripts/check_microvm.py",
    "resource": "scripts/measure_idle.py",
    "google-worker": "scripts/check_google_worker.py",
    "native": "scripts/check_native.py",
}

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
    "worker-runtime-reconciliation",
    "cleanup-verification",
]

EXPECTED_MANIFEST_GATES = list(EXPECTED_EXECUTION_ORDER)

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
    "event_logger",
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
    "effective_cargo_configs",
    "tool_identities",
    "external_build_inputs",
]

MAX_BINARY_BYTES = 10 * 1024 * 1024
MAX_IDLE_RSS_BYTES = 20 * 1024 * 1024
MAX_IDLE_CPU_PERCENT = 0.5
MIN_MEMORY_TOTAL_BYTES = 256 * 1024 * 1024

RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$")
RUSTC_VER_RE = re.compile(r"\brustc\s+\d+\.\d+(?:\.\d+)?")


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
    digest = raw[7:] if raw.startswith("sha256:") else raw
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


def build_canonical_plan(run_id, mock_img, google_img, probe_cid, barrier_cid):
    """Authoritative 37-gate qualification plan derived from pinned code and build identities."""
    mock_norm = normalize_image_id(mock_img)
    google_norm = normalize_image_id(google_img)
    gates = {
        "g2-microvm": {
            "gate": "g2",
            "repetition": "1",
            "image_id": mock_norm,
            "instance": f"{run_id}-g2",
            "min_workers": 4,
            "allowed_workspaces": ["alpha", "beta"],
            "resource_report": None,
        },
        "g3-idle-synthetic": {
            "gate": "g3",
            "repetition": "1",
            "image_id": mock_norm,
            "instance": f"{run_id}-g3",
            "min_workers": 200,
            "allowed_workspaces": ["alpha", "beta"],
            "resource_report": "g3-idle-synthetic.json",
        },
        "g4-google-worker": {
            "gate": "g4",
            "repetition": "1",
            "image_id": google_norm,
            "instance": f"{run_id}-g4",
            "min_workers": 2,
            "allowed_workspaces": ["alpha", "beta"],
            "resource_report": None,
        },
        **{
            f"g5-native-2-run{i}": {
                "gate": "g5",
                "repetition": str(i),
                "image_id": google_norm,
                "instance": f"{run_id}-g5-r{i}",
                "min_workers": 2,
                "allowed_workspaces": ["account-1", "account-2", "account-3"],
                "resource_report": None,
            }
            for i in range(1, 11)
        },
        **{
            f"g6-native-6-run{i}": {
                "gate": "g6",
                "repetition": str(i),
                "image_id": google_norm,
                "instance": f"{run_id}-g6-r{i}",
                "min_workers": 6,
                "allowed_workspaces": [f"account-{k}" for k in range(1, 8)],
                "resource_report": None,
            }
            for i in range(1, 11)
        },
        "g7-idle-native-mock": {
            "gate": "g7",
            "repetition": "1",
            "image_id": mock_norm,
            "instance": f"{run_id}-g7",
            "min_workers": 200,
            "allowed_workspaces": ["alpha", "beta"],
            "resource_report": "g7-idle-native-mock.json",
        },
    }
    return {
        "expected_runtime": "krun",
        "allowed_instances": [spec["instance"] for spec in gates.values()],
        "probe_instances": [f"{run_id}-probe", f"{run_id}-barrier"],
        "probe_container_ids": [probe_cid, barrier_cid],
        "gates": gates,
    }


OWNERSHIP_LABEL_KEYS = (
    "io.workspaces-mcp.instance",
    "io.workspaces-mcp.workspace",
    "io.workspaces-mcp.worker",
)
_LOOKALIKE_STRIP_RE = re.compile(r"[\s\x00-\x1f\u200b-\u200f\ufeff]")


def _reject_nonfinite(token):
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _strict_object_pairs_hook(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _json_loads_strict(text):
    return json.loads(
        text,
        object_pairs_hook=_strict_object_pairs_hook,
        parse_constant=_reject_nonfinite,
    )


def _is_ownership_label_lookalike(key):
    if key in OWNERSHIP_LABEL_KEYS:
        return False
    normalized = _LOOKALIKE_STRIP_RE.sub("", key).lower()
    return normalized in OWNERSHIP_LABEL_KEYS


def load_json_result(path, reader=None):
    try:
        if reader is not None:
            raw = reader.read_text(path)
            if raw is None:
                raise FileNotFoundError(errno.ENOENT, "missing evidence file", str(path))
        else:
            raw = pathlib.Path(path).read_text()
        data = _json_loads_strict(raw)
    except Exception as exc:
        return None, (1, f"FAIL: invalid or unreadable JSON in {path}: {exc}")
    if not isinstance(data, dict):
        return None, (1, f"FAIL: expected JSON object in {path}, got {type(data).__name__}")
    return data, None


def load_jsonl_strict(path, reader=None):
    if reader is not None:
        try:
            raw = reader.read_text(path)
        except Exception as exc:
            return None, (1, f"FAIL: unreadable JSONL file {path}: {exc}")
        if raw is None:
            return None, (2, f"PARTIAL: missing JSONL file {path}")
        lines = raw.splitlines()
    else:
        p = pathlib.Path(path)
        if not p.exists():
            return None, (2, f"PARTIAL: missing JSONL file {path}")
        try:
            lines = p.read_text().splitlines()
        except Exception as exc:
            return None, (1, f"FAIL: unreadable JSONL file {path}: {exc}")
    records = []
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            obj = _json_loads_strict(line)
        except Exception as exc:
            return None, (1, f"FAIL: malformed JSON at {path}:{lineno}: {exc}")
        if not isinstance(obj, dict):
            return None, (1, f"FAIL: non-object JSON at {path}:{lineno}: {type(obj).__name__}")
        records.append(obj)
    return records, None


DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def parse_inventory_strict(text, label):
    """Strictly parse `podman ps --all --no-trunc --format json` output."""
    if text is None:
        return 2, f"PARTIAL: missing {label}", None
    stripped = text.strip()
    if stripped.startswith("UNAVAILABLE"):
        return 1, f"FAIL: {label} unavailable: {stripped}", None
    if not stripped:
        return 1, f"FAIL: truncated or empty {label} (expected JSON array)", None
    try:
        data = _json_loads_strict(text)
    except Exception as exc:
        return 1, f"FAIL: malformed or truncated {label}: {exc}", None
    if not isinstance(data, list):
        return 1, f"FAIL: {label} must be a JSON array, got {type(data).__name__}", None
    records = []
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            return 1, f"FAIL: {label}[{idx}] must be a JSON object", None
        cid = item.get("Id")
        if not is_hex(cid, 64):
            return 1, f"FAIL: {label}[{idx}] missing valid 64-hex Id: {cid!r}", None
        if "Names" not in item:
            return 1, f"FAIL: {label}[{idx}] missing required Names field", None
        raw_names = item["Names"]
        if isinstance(raw_names, str):
            if not raw_names or any(ch.isspace() for ch in raw_names):
                return 1, f"FAIL: {label}[{idx}] invalid Names string: {raw_names!r}", None
            names = [raw_names]
        elif isinstance(raw_names, list) and raw_names:
            names = []
            for nm in raw_names:
                if not isinstance(nm, str) or not nm or any(ch.isspace() for ch in nm):
                    return 1, f"FAIL: {label}[{idx}] invalid Names entry: {nm!r}", None
                names.append(nm)
        else:
            return 1, f"FAIL: {label}[{idx}] invalid Names field: {raw_names!r}", None
        if "Labels" not in item:
            return 1, f"FAIL: {label}[{idx}] missing required Labels field", None
        raw_labels = item["Labels"]
        if raw_labels is None:
            labels = {}
        elif isinstance(raw_labels, dict):
            labels = {}
            for k, v in raw_labels.items():
                if not isinstance(k, str) or not k or not isinstance(v, str):
                    return 1, f"FAIL: {label}[{idx}] invalid Labels entry: {k!r}={v!r}", None
                if _is_ownership_label_lookalike(k):
                    return 1, f"FAIL: {label}[{idx}] ownership-key lookalike label rejected: {k!r}", None
                labels[k] = v
        else:
            return 1, f"FAIL: {label}[{idx}] Labels must be object or null, got {type(raw_labels).__name__}", None
        records.append({"id": cid, "names": names, "labels": labels})
    return 0, "", records


def reconcile_inventory_strict(text, label, forbidden_instances=None, forbidden_cids=None):
    """Validate structured inventory and report any matched forbidden container IDs or instances."""
    rc, msg, records = parse_inventory_strict(text, label)
    if rc != 0:
        return rc, msg, None
    matched_cids = set()
    for rec in records:
        cid = rec["id"]
        inst = rec["labels"].get("io.workspaces-mcp.instance")
        if forbidden_cids and cid in forbidden_cids:
            matched_cids.add(cid)
        elif forbidden_instances and isinstance(inst, str) and inst in forbidden_instances:
            matched_cids.add(cid)
    if matched_cids:
        return (
            1,
            f"FAIL: {label} still lists run-owned container IDs: {sorted(matched_cids)}",
            matched_cids,
        )
    return 0, "", set()


def _validate_single_entry_name(name):
    if not is_nonempty_str(name) or "/" in name or name in (".", "..") or "\x00" in name:
        raise ValueError(f"invalid single directory entry name: {name!r}")


def open_dir_nofollow_walk(abs_path):
    """Open abs_path by walking from '/' one component at a time with O_NOFOLLOW."""
    if not os.path.isabs(abs_path) or any(ch.isspace() for ch in abs_path):
        raise ValueError(f"path must be absolute without whitespace: {abs_path!r}")
    norm = os.path.normpath(abs_path)
    if norm != abs_path:
        raise ValueError(f"path is not normalized: {abs_path!r} != {norm!r}")
    parts = pathlib.Path(abs_path).parts[1:]
    if any(p in (".", "..") for p in parts):
        raise ValueError(f"path must not contain dot segments: {abs_path!r}")

    cur_fd = os.open("/", DIR_OPEN_FLAGS)
    cur_path = "/"
    chain = []
    try:
        root_st = os.fstat(cur_fd)
        chain.append({"path": "/", "dev": root_st.st_dev, "ino": root_st.st_ino})
        for part in parts:
            next_fd = os.open(part, DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            cur_path = os.path.join(cur_path, part)
            st = os.fstat(cur_fd)
            chain.append({"path": cur_path, "dev": st.st_dev, "ino": st.st_ino})
        actual = os.readlink(f"/proc/self/fd/{cur_fd}")
        if actual != abs_path:
            raise OSError(errno.ESTALE, f"resolved path mismatch: {actual!r} != {abs_path!r}")
        return cur_fd, chain
    except Exception:
        os.close(cur_fd)
        raise


def build_ancestor_chain(abs_path):
    """Return the verified full ancestor_chain list for abs_path."""
    fd, chain = open_dir_nofollow_walk(abs_path)
    os.close(fd)
    return chain


# Every read-only open of evidence/artifact files must be non-blocking so a FIFO or
# device planted at the leaf fails closed (fstat S_ISREG) instead of hanging in open(2).
_ARTIFACT_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC


def _read_text_nofollow_path(path):
    """Read a regular file without following a symlink at the final component."""
    try:
        fd = os.open(path, _ARTIFACT_READ_FLAGS)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"not a regular file: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = None
            return fh.read()
    finally:
        if fd is not None:
            os.close(fd)


def read_text_at(dir_fd, name):
    """Read a regular file directly inside dir_fd without following symlinks."""
    _validate_single_entry_name(name)
    try:
        fd = os.open(name, _ARTIFACT_READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"not a regular file: {name}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = None
            return fh.read()
    finally:
        if fd is not None:
            os.close(fd)


def write_file_at(dir_fd, name, text, mode=0o600, expected_canonical_path=None):
    """Atomically write a regular file inside dir_fd without following symlinks."""
    _validate_single_entry_name(name)
    try:
        existing = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise OSError(errno.ELOOP, f"refusing to replace non-regular entry: {name}")
    if expected_canonical_path is not None:
        actual = os.readlink(f"/proc/self/fd/{dir_fd}")
        if actual != expected_canonical_path:
            raise OSError(errno.ESTALE, f"directory moved: {actual!r} != {expected_canonical_path!r}")
    tmp_name = f".{name}.tmp.{os.getpid()}.{time.time_ns()}"
    tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC, mode, dir_fd=dir_fd)
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            tmp_fd = None
            fh.write(text)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        if expected_canonical_path is not None:
            actual = os.readlink(f"/proc/self/fd/{dir_fd}")
            if actual != expected_canonical_path:
                raise OSError(errno.ESTALE, f"directory moved: {actual!r} != {expected_canonical_path!r}")
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except Exception:
        if tmp_fd is not None:
            os.close(tmp_fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _default_lock_deadline(cap_sec=5.0):
    now = time.monotonic()
    raw = os.environ.get("WSMCP_CLEANUP_DEADLINE_MONO", "").strip()
    if raw:
        try:
            shared = float(raw)
        except ValueError:
            return now + min(cap_sec, 1.0)
        if not math.isfinite(shared):
            return now + min(cap_sec, 1.0)
        return min(shared, now + cap_sec)
    return now + cap_sec


def _acquire_flock_bounded(lock_fd, deadline_mono=None):
    dl = _default_lock_deadline() if deadline_mono is None else deadline_mono
    while True:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            rem = dl - time.monotonic()
            if rem <= 0:
                raise TimeoutError("registry lock acquisition exceeded deadline")
            time.sleep(min(0.02, rem))
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES):
                rem = dl - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("registry lock acquisition exceeded deadline") from exc
                time.sleep(min(0.02, rem))
                continue
            raise


def flock_append_at(dir_fd, name, line, deadline_mono=None):
    """Append a single line to a regular file inside dir_fd under bounded flock without following symlinks."""
    _validate_single_entry_name(name)
    lock_name = f"{name}.lock"
    lock_fd = os.open(lock_name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        lst = os.fstat(lock_fd)
        if not stat.S_ISREG(lst.st_mode):
            raise OSError(errno.EINVAL, f"lock file is not regular: {lock_name}")
        _acquire_flock_bounded(lock_fd, deadline_mono=deadline_mono)
        try:
            data_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=dir_fd)
            try:
                dst = os.fstat(data_fd)
                if not stat.S_ISREG(dst.st_mode):
                    raise OSError(errno.EINVAL, f"target file is not regular: {name}")
                payload = line.encode("utf-8")
                view = memoryview(payload)
                written = 0
                while written < len(view):
                    n = os.write(data_fd, view[written:])
                    written += n
                os.fsync(data_fd)
            finally:
                os.close(data_fd)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


def clear_dir_at(dir_fd, budget_ok_fn=None):
    """Recursively remove entries inside dir_fd without following symlinks or calling shutil.rmtree."""
    ok = True
    try:
        entries = list(os.listdir(dir_fd))
    except OSError:
        return False
    for entry in entries:
        if budget_ok_fn is not None and not budget_ok_fn():
            return False
        try:
            st = os.lstat(entry, dir_fd=dir_fd)
            if stat.S_ISDIR(st.st_mode):
                child_fd = os.open(entry, DIR_OPEN_FLAGS, dir_fd=dir_fd)
                try:
                    if not clear_dir_at(child_fd, budget_ok_fn):
                        ok = False
                finally:
                    os.close(child_fd)
                os.rmdir(entry, dir_fd=dir_fd)
            else:
                os.unlink(entry, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        except OSError:
            ok = False
    return ok


def open_verified_evidence_dir(evidence_dir, verify_subdirs=False):
    """Open evidence_dir via O_NOFOLLOW walk and verify identity, full ancestor chain, and mode."""
    abs_ev = os.path.abspath(evidence_dir)
    try:
        ev_fd, chain = open_dir_nofollow_walk(abs_ev)
    except (OSError, ValueError) as exc:
        return None, None, f"cannot walk evidence directory {abs_ev!r} without symlinks: {exc}"
    try:
        ev_st = os.fstat(ev_fd)
        my_uid = os.getuid()
        if ev_st.st_uid != my_uid or (ev_st.st_mode & 0o077) != 0:
            os.close(ev_fd)
            return None, None, f"insecure evidence directory ownership/mode ({oct(ev_st.st_mode & 0o777)})"
        try:
            raw = read_text_at(ev_fd, "evidence-identity.json")
        except OSError as exc:
            os.close(ev_fd)
            return None, None, f"cannot safely read evidence-identity.json: {exc}"
        if raw is None:
            os.close(ev_fd)
            return None, None, f"missing evidence-identity.json in {abs_ev}"
        try:
            ident = _json_loads_strict(raw)
        except Exception as exc:
            os.close(ev_fd)
            return None, None, f"invalid JSON in evidence-identity.json: {exc}"
        if not isinstance(ident, dict):
            os.close(ev_fd)
            return None, None, "evidence-identity.json must be a JSON object"
        actual_path = os.readlink(f"/proc/self/fd/{ev_fd}")
        if ident.get("canonical_path") != abs_ev or actual_path != abs_ev:
            os.close(ev_fd)
            return None, None, f"evidence-identity canonical_path mismatch: {ident.get('canonical_path')!r} vs {actual_path!r}"
        if ident.get("uid") != my_uid:
            os.close(ev_fd)
            return None, None, f"evidence-identity uid mismatch: {ident.get('uid')!r} != {my_uid}"
        if ident.get("dev") != ev_st.st_dev or ident.get("ino") != ev_st.st_ino:
            os.close(ev_fd)
            return None, None, "evidence directory device/inode mismatch (possible path replacement)"
        if len(chain) < 2 or ident.get("root_dev") != chain[-2]["dev"] or ident.get("root_ino") != chain[-2]["ino"]:
            os.close(ev_fd)
            return None, None, "evidence parent root device/inode mismatch (possible path replacement)"
        expected_chain = ident.get("ancestor_chain")
        if not isinstance(expected_chain, list) or not expected_chain or expected_chain != chain:
            os.close(ev_fd)
            return None, None, "evidence ancestor_chain mismatch (possible ancestor replacement)"
        if verify_subdirs:
            subdirs = ident.get("subdirs")
            if not isinstance(subdirs, dict):
                os.close(ev_fd)
                return None, None, "evidence-identity.json missing subdirs identity map"
            for sub_name, sub_meta in subdirs.items():
                if not isinstance(sub_meta, dict):
                    os.close(ev_fd)
                    return None, None, f"invalid subdirs metadata for {sub_name!r}"
                try:
                    sub_fd = os.open(sub_name, DIR_OPEN_FLAGS, dir_fd=ev_fd)
                except OSError as exc:
                    os.close(ev_fd)
                    return None, None, f"evidence subdir {sub_name!r} invalid or symlinked: {exc}"
                try:
                    sub_st = os.fstat(sub_fd)
                    if (
                        sub_st.st_uid != my_uid
                        or (sub_st.st_mode & 0o077) != 0
                        or sub_st.st_dev != sub_meta.get("dev")
                        or sub_st.st_ino != sub_meta.get("ino")
                    ):
                        os.close(ev_fd)
                        return None, None, f"evidence subdir {sub_name!r} identity/mode mismatch"
                finally:
                    os.close(sub_fd)
        return ev_fd, ident, None
    except Exception:
        os.close(ev_fd)
        raise


def cmd_verify_evidence_dir(evidence_dir):
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir, verify_subdirs=True)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    os.close(ev_fd)
    print(f"PASS: verified evidence directory {ident['canonical_path']}")
    return 0


def flock_append_line(path, line):
    abs_p = os.path.abspath(path)
    dfd = os.open(os.path.dirname(abs_p), DIR_OPEN_FLAGS)
    try:
        flock_append_at(dfd, os.path.basename(abs_p), line)
    finally:
        os.close(dfd)


def run_bounded(cmd, timeout=30):
    if timeout <= 0:
        return 124, "", "overall cleanup deadline exceeded", True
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


def read_lines_set(path, dir_fd=None):
    if dir_fd is not None:
        text = read_text_at(dir_fd, path)
        if text is None:
            return set()
        return {line.strip() for line in text.splitlines() if line.strip()}
    text = _read_text_nofollow_path(path)
    if text is None:
        return set()
    return {line.strip() for line in text.splitlines() if line.strip()}


def parse_owned_containers(path, all_owned_instances, dir_fd=None):
    """Parse '<64-hex-cid> <instance> <workspace>' entries into {cid: (instance, workspace)}."""
    if dir_fd is not None:
        text = read_text_at(dir_fd, path)
    else:
        text = _read_text_nofollow_path(path)
    mapping = {}
    invalid_count = 0
    if text is None:
        return mapping, invalid_count
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) != 3 or not is_hex(parts[0], 64) or parts[1] not in all_owned_instances or not parts[2]:
            invalid_count += 1
            continue
        cid, inst, ws = parts
        if cid in mapping and mapping[cid] != (inst, ws):
            invalid_count += 1
            continue
        mapping[cid] = (inst, ws)
    return mapping, invalid_count


def parse_inspect_object(stdout_text):
    try:
        data = _json_loads_strict(stdout_text)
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
    expected_runtime = os.environ.get("WSMCP_EXPECTED_RUNTIME", "")
    expected_image_raw = os.environ.get("WSMCP_EXPECTED_IMAGE", "")
    expected_instance = os.environ.get("WSMCP_EXPECTED_INSTANCE", "")
    expected_image = normalize_image_id(expected_image_raw)
    gate = os.environ.get("WSMCP_CURRENT_GATE", "")
    rep = os.environ.get("WSMCP_CURRENT_REP", "")
    allowed_ws_raw = os.environ.get("WSMCP_ALLOWED_WORKSPACES", "").strip()
    allowed_workspaces = {w.strip() for w in allowed_ws_raw.split(",") if w.strip()} if allowed_ws_raw else set()
    ev_dir_env = os.environ.get("WSMCP_EVIDENCE_DIR", "").strip()
    if not (
        real_podman
        and registry
        and owned_containers
        and allowed_file
        and is_nonempty_str(expected_runtime)
        and expected_image is not None
        and is_nonempty_str(expected_instance)
        and is_nonempty_str(gate)
        and is_nonempty_str(rep)
    ):
        sys.stderr.write("FAIL: missing or invalid WSMCP_* tracing/expectation environment variables\n")
        return 125

    global_args, subcmd, sub_args = parse_podman_global_and_subcmd(args)
    if subcmd != "run":
        try:
            os.execvp(real_podman, [real_podman, *args])
        except OSError as exc:
            sys.stderr.write(f"FAIL: exec {real_podman} failed: {exc}\n")
            return 127

    ev_fd = None
    canonical_ev = None
    if ev_dir_env:
        ev_fd, ev_ident, ev_err = open_verified_evidence_dir(ev_dir_env)
        if ev_err:
            sys.stderr.write(f"FAIL: trace-podman evidence directory identity check failed: {ev_err}\n")
            return 125
        canonical_ev = ev_ident["canonical_path"]

    def close_ev():
        nonlocal ev_fd
        if ev_fd is not None:
            os.close(ev_fd)
            ev_fd = None

    def append_reg(target_path, line):
        abs_t = os.path.abspath(target_path)
        if ev_fd is not None and os.path.dirname(abs_t) == canonical_ev:
            flock_append_at(ev_fd, os.path.basename(abs_t), line)
        else:
            flock_append_line(abs_t, line)

    try:
        try:
            abs_allowed = os.path.abspath(allowed_file)
            if ev_fd is not None and os.path.dirname(abs_allowed) == canonical_ev:
                allowed_instances = read_lines_set(os.path.basename(abs_allowed), dir_fd=ev_fd)
            else:
                allowed_instances = read_lines_set(abs_allowed)
        except OSError as exc:
            sys.stderr.write(f"FAIL: trace-podman cannot safely read allowed instances: {exc}\n")
            return 125
        if expected_instance not in allowed_instances:
            sys.stderr.write(f"FAIL: expected instance {expected_instance!r} not in allowed instances\n")
            return 125

        req_name = extract_requested_name(sub_args)
        create_started_ns = time.time_ns()
        create_cmd = [real_podman, *global_args, "create", *sub_args]
        c_rc, c_out, c_err, c_to = run_bounded(create_cmd, timeout=30)
        cid = c_out.strip()
        if c_to or c_rc != 0 or not is_hex(cid, 64):
            append_reg(
                registry,
                json.dumps({
                    "action": "create_failed",
                    "ts_utc": utc_now(),
                    "create_started_ns": create_started_ns,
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
        elif norm_img != expected_image:
            reason = f"image_mismatch:{norm_img!r}!={expected_image!r}"
        elif oci_runtime != expected_runtime:
            reason = f"runtime_mismatch:{oci_runtime!r}!={expected_runtime!r}"
        elif not isinstance(instance, str) or instance != expected_instance or instance not in allowed_instances:
            reason = f"instance_mismatch:{instance!r}!={expected_instance!r}"
        elif not is_nonempty_str(workspace):
            reason = "missing_workspace"
        elif allowed_workspaces and workspace not in allowed_workspaces:
            reason = f"unexpected_workspace:{workspace!r}"

        if reason is not None:
            append_reg(
                registry,
                json.dumps({
                    "action": "inspect_failed",
                    "ts_utc": utc_now(),
                    "create_started_ns": create_started_ns,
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
            # Only remove if exact ownership tuple was positively verified by inspect.
            if obj is not None and inspected_id == cid and isinstance(instance, str) and instance == expected_instance and instance in allowed_instances:
                run_bounded([real_podman, *global_args, "rm", "-f", "--time=0", cid], timeout=15)
            sys.stderr.write(f"FAIL: trace-podman inspect rejected {cid}: {reason}\n")
            return 124 if i_to else 125

        append_reg(owned_containers, f"{cid} {instance} {workspace}\n")
        append_reg(
            registry,
            json.dumps({
                "action": "created",
                "ts_utc": utc_now(),
                "create_started_ns": create_started_ns,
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
    except OSError as exc:
        sys.stderr.write(f"FAIL: trace-podman anchored I/O failed: {exc}\n")
        return 125
    finally:
        close_ev()

    try:
        os.execvp(real_podman, [real_podman, *global_args, "start", "--attach", "--interactive", cid])
    except OSError as exc:
        sys.stderr.write(f"FAIL: exec podman start failed for {cid}: {exc}\n")
        return 127


def _read_proc_stat_strict(pid):
    try:
        text = pathlib.Path(f"/proc/{pid}/stat").read_text()
        after = text.rsplit(") ", 1)[1].split()
        state = after[0]
        ppid = int(after[1])
        starttime = after[19]
        return "ok", (ppid, starttime, state)
    except (FileNotFoundError, ProcessLookupError):
        return "gone", None
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return "gone", None
        return "unreadable", None
    except (IndexError, ValueError):
        return "unreadable", None


def read_proc_stat(pid):
    st, val = _read_proc_stat_strict(pid)
    return val if st == "ok" else (None, None, None)


def _read_proc_uid_strict(pid):
    try:
        return "ok", os.stat(f"/proc/{pid}").st_uid
    except (FileNotFoundError, ProcessLookupError):
        return "gone", None
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return "gone", None
        return "unreadable", None


def _read_proc_environ_token_strict(pid, token_bytes):
    try:
        raw = pathlib.Path(f"/proc/{pid}/environ").read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return "gone", None
    except PermissionError as exc:
        # Kernel ptrace-mode access denial (non-dumpable / foreign creds). Reported distinctly so the
        # unscoped sweep MAY apply the verified run-start anchor; every other caller treats it as unreadable.
        return "denied", errno.errorcode.get(exc.errno, "EACCES")
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return "gone", None
        return "unreadable", None
    target = b"WSMCP_QUAL_RUN_TOKEN=" + token_bytes
    return "ok", (target in raw.split(b"\0"))


def compute_observer_stop_limits(remaining_sec, launch_margin_sec=0.02, cap_sec=15.0):
    """Return (term_limit, kill_after) in whole milliseconds, floored, with
    term_limit + kill_after + launch_margin_sec <= remaining_sec. (0, 0) means no budget."""
    try:
        rem_f = float(remaining_sec)
    except (TypeError, ValueError):
        return 0, 0
    if not math.isfinite(rem_f):
        return 0, 0
    rem_ms = math.floor(rem_f * 1000.0)
    budget_ms = min(int(cap_sec * 1000), rem_ms - int(math.ceil(launch_margin_sec * 1000)))
    if budget_ms < 2:
        return 0, 0
    ka_ms = min(1000, budget_ms // 4)
    if ka_ms < 1:
        ka_ms = 1
    tl_ms = budget_ms - ka_ms
    if tl_ms < 1:
        return 0, 0
    return tl_ms, ka_ms


def cmd_observer_stop_limits(deadline_mono_str):
    try:
        deadline = float(deadline_mono_str)
    except (TypeError, ValueError):
        print("0 0")
        return 1
    if not math.isfinite(deadline):
        print("0 0")
        return 1
    tl_ms, ka_ms = compute_observer_stop_limits(deadline - time.monotonic())
    if tl_ms == 0:
        print("0 0")
    else:
        print(f"{tl_ms // 1000}.{tl_ms % 1000:03d} {ka_ms // 1000}.{ka_ms % 1000:03d}")
    return 0


def cmd_bounded_seconds(deadline_mono_str, cap_str):
    """Floor min(cap, deadline - now) to milliseconds; never rounds up past the deadline."""
    try:
        deadline = float(deadline_mono_str)
        cap = float(cap_str)
        if not (math.isfinite(deadline) and math.isfinite(cap)):
            raise ValueError
    except (TypeError, ValueError):
        print("0.000")
        return 1
    ms = max(0, math.floor(min(cap, deadline - time.monotonic()) * 1000.0))
    print(f"{ms // 1000}.{ms % 1000:03d}")
    return 0


def _unreadable_reason(pid):
    """Diagnostic only: name the /proc field that is unreadable and its errno. Never returns contents."""
    for field in ("status", "stat", "environ"):
        try:
            with open(f"/proc/{pid}/{field}", "rb") as fh:
                fh.read(1)
        except OSError as exc:
            return field, (errno.errorcode.get(exc.errno, str(exc.errno)) if exc.errno else "EUNKNOWN")
    return "pidfd", "EUNKNOWN"


def _proc_comm_safe(pid):
    try:
        comm = pathlib.Path(f"/proc/{pid}/comm").read_text(errors="replace").strip()
    except OSError:
        return ""
    return "".join(ch for ch in comm[:16] if ch.isprintable())


def _pidfd_alive_same(fd, pid, start, my_uid):
    """Re-verify that pidfd fd still denotes the live (non-zombie) process pid with the same uid and starttime."""
    try:
        r, _, _ = select.select([fd], [], [], 0)
        if r:
            return False  # pidfd readable => the process has exited
        fdinfo = pathlib.Path(f"/proc/self/fdinfo/{fd}").read_text()
        pid_lines = [ln.split(":", 1)[1].strip() for ln in fdinfo.splitlines() if ln.startswith("Pid:")]
        if not pid_lines or pid_lines[0] != str(pid):
            return False
    except (OSError, ValueError):
        return False
    uid_st, uid = _read_proc_uid_strict(pid)
    if uid_st != "ok" or uid != my_uid:
        return False
    st_kind, st_val = _read_proc_stat_strict(pid)
    if st_kind != "ok" or st_val[2] == "Z" or st_val[1] != start:
        return False
    return True


def _pidfd_check_target(pid, expected_start, my_uid, token_bytes, skip_pids, allow_environ_denied=False):
    """Open a pidfd bound to a verified run-token-bearing process; never matches cmdline substrings.

    With allow_environ_denied=True (unscoped /proc sweep only), an EACCES/EPERM on environ for a process
    whose identity is re-verified through the still-open pidfd (fdinfo Pid, uid, starttime, liveness) is
    returned as ("environ_denied", (fd, starttime, errno_name)); the caller owns fd and decides. Without
    the flag such a process is "unreadable" (fail closed), exactly as before."""
    if not is_valid_int(pid, 2) or pid in skip_pids:
        return "skip", None
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return "unreadable", None
    try:
        fd = os.pidfd_open(pid, 0)
    except ProcessLookupError:
        return "gone", None
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return "gone", None
        return "unreadable", None

    try:
        try:
            fdinfo = pathlib.Path(f"/proc/self/fdinfo/{fd}").read_text()
            pid_lines = [ln.split(":", 1)[1].strip() for ln in fdinfo.splitlines() if ln.startswith("Pid:")]
            if not pid_lines or pid_lines[0] != str(pid):
                os.close(fd)
                return "recycled", None
        except OSError:
            os.close(fd)
            return "unreadable", None

        uid_st, uid = _read_proc_uid_strict(pid)
        if uid_st == "gone":
            os.close(fd)
            return "gone", None
        if uid_st != "ok":
            os.close(fd)
            return "unreadable", None
        if uid != my_uid:
            os.close(fd)
            return "recycled", None

        st_kind, st_val = _read_proc_stat_strict(pid)
        if st_kind == "gone":
            os.close(fd)
            return "gone", None
        if st_kind != "ok":
            os.close(fd)
            return "unreadable", None
        _, cur_start, cur_state = st_val
        if cur_state == "Z":
            os.close(fd)
            return "gone", None
        if expected_start and cur_start != expected_start:
            os.close(fd)
            return "recycled", None

        tok_st, has_tok = _read_proc_environ_token_strict(pid, token_bytes)
        if tok_st == "gone":
            os.close(fd)
            return "gone", None
        if tok_st == "denied" and allow_environ_denied:
            if not _pidfd_alive_same(fd, pid, cur_start, my_uid):
                os.close(fd)
                return "unreadable", None
            return "environ_denied", (fd, cur_start, has_tok if isinstance(has_tok, str) else "EACCES")
        if tok_st != "ok":
            os.close(fd)
            return "unreadable", None
        if not has_tok:
            os.close(fd)
            return "no_token", None
        return "ok", (fd, cur_start)
    except Exception:
        os.close(fd)
        raise


def _pidfd_state(fd, pid, expected_start, my_uid):
    """Return 'dead', 'alive', or 'unknown'; never conflate unreadable state with dead."""
    try:
        r, _, _ = select.select([fd], [], [], 0)
        if r:
            return "dead"
    except OSError:
        return "unknown"
    uid_st, uid = _read_proc_uid_strict(pid)
    if uid_st == "gone":
        return "dead"
    if uid_st != "ok":
        return "unknown"
    if uid != my_uid:
        return "dead"
    st_kind, st_val = _read_proc_stat_strict(pid)
    if st_kind == "gone":
        return "dead"
    if st_kind != "ok":
        return "unknown"
    _, cur_start, cur_state = st_val
    if cur_state == "Z" or cur_start != expected_start:
        return "dead"
    return "alive"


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


def _rewrite_active_procs_at(ev_fd, transform, expected_canonical_path=None, deadline_mono=None):
    lock_name = "active-procs.jsonl.lock"
    name = "active-procs.jsonl"
    if expected_canonical_path is not None:
        actual = os.readlink(f"/proc/self/fd/{ev_fd}")
        if actual != expected_canonical_path:
            raise OSError(errno.ESTALE, f"evidence dir moved: {actual!r} != {expected_canonical_path!r}")
    lock_fd = os.open(
        lock_name,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | _CLOEXEC,
        0o600,
        dir_fd=ev_fd,
    )
    try:
        lst = os.fstat(lock_fd)
        if not stat.S_ISREG(lst.st_mode):
            raise OSError(errno.EINVAL, "active-procs lock file is not regular")
        _acquire_flock_bounded(lock_fd, deadline_mono=deadline_mono)
        try:
            items = []
            text = read_text_at(ev_fd, name)
            if text:
                for line in text.splitlines():
                    if not line.strip():
                        continue
                    try:
                        obj = _json_loads_strict(line)
                        if isinstance(obj, dict):
                            items.append(obj)
                    except Exception:
                        continue
            updated = transform(items)
            payload = "".join(json.dumps(item) + "\n" for item in updated)
            write_file_at(ev_fd, name, payload, expected_canonical_path=expected_canonical_path)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


def _pidfd_dead(pidfd, pid, expected_start, my_uid):
    return _pidfd_state(pidfd, pid, expected_start, my_uid) == "dead"


def _terminate_via_pidfd(pidfd, proc, expected_start, overall_dl):
    """Terminate a child strictly via pidfd within overall_dl; never numeric kill or unbounded wait."""
    my_uid = os.getuid()
    now = time.monotonic()
    rem_total = max(0.0, overall_dl - now)
    if _pidfd_state(pidfd, proc.pid, expected_start, my_uid) == "dead":
        try:
            proc.wait(timeout=0)
        except subprocess.TimeoutExpired:
            pass
        return True
    if rem_total <= 0:
        return False
    term_grace = min(3.0, rem_total * 0.5)
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        return False
    term_dl = min(overall_dl, time.monotonic() + term_grace)
    while time.monotonic() < term_dl:
        if _pidfd_dead(pidfd, proc.pid, expected_start, my_uid):
            try:
                proc.wait(timeout=0)
            except subprocess.TimeoutExpired:
                pass
            return True
        slice_sec = min(0.05, max(0.0, term_dl - time.monotonic()))
        if slice_sec > 0:
            try:
                r, _, _ = select.select([pidfd], [], [], slice_sec)
                if r:
                    break
            except OSError:
                break
    state_after = _pidfd_state(pidfd, proc.pid, expected_start, my_uid)
    if state_after == "alive" and time.monotonic() < overall_dl:
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            return False
    while time.monotonic() < overall_dl:
        if _pidfd_dead(pidfd, proc.pid, expected_start, my_uid):
            break
        slice_sec = min(0.05, max(0.0, overall_dl - time.monotonic()))
        if slice_sec > 0:
            try:
                r, _, _ = select.select([pidfd], [], [], slice_sec)
                if r:
                    break
            except OSError:
                break
    if _pidfd_dead(pidfd, proc.pid, expected_start, my_uid):
        try:
            proc.wait(timeout=0)
        except subprocess.TimeoutExpired:
            pass
        return True
    return False


def cmd_write_ev(evidence_dir, name, subdir=None, mode=0o600):
    if subdir is not None and subdir != "bin":
        sys.stderr.write(f"FAIL: unsupported write-ev subdir {subdir!r}\n")
        return 1
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir, verify_subdirs=(subdir is not None))
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    sub_fd = None
    try:
        _validate_single_entry_name(name)
        canonical_ev = ident["canonical_path"]
        target_fd = ev_fd
        expected_path = canonical_ev
        if subdir is not None:
            sub_meta = (ident.get("subdirs") or {}).get(subdir)
            if not isinstance(sub_meta, dict):
                sys.stderr.write(f"FAIL: evidence-identity.json missing {subdir} metadata\n")
                return 1
            sub_fd = os.open(subdir, DIR_OPEN_FLAGS, dir_fd=ev_fd)
            sst = os.fstat(sub_fd)
            if sst.st_dev != sub_meta.get("dev") or sst.st_ino != sub_meta.get("ino"):
                sys.stderr.write(f"FAIL: evidence {subdir} dir identity mismatch\n")
                return 1
            if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev:
                sys.stderr.write(f"FAIL: evidence dir moved before write-ev {subdir}/{name}\n")
                return 1
            target_fd = sub_fd
            expected_path = os.path.join(canonical_ev, subdir)
        text = sys.stdin.read()
        write_file_at(target_fd, name, text, mode=mode, expected_canonical_path=expected_path)
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: anchored write-ev failed for {name!r}: {exc}\n")
        return 1
    finally:
        if sub_fd is not None:
            os.close(sub_fd)
        os.close(ev_fd)


def cmd_append_ev(evidence_dir, name, line, unique=False):
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    try:
        canonical_ev = ident["canonical_path"]
        actual = os.readlink(f"/proc/self/fd/{ev_fd}")
        if actual != canonical_ev:
            raise OSError(errno.ESTALE, f"evidence dir moved: {actual!r} != {canonical_ev!r}")
        if unique:
            existing = read_text_at(ev_fd, name)
            if existing and line in existing.splitlines():
                return 0
        flock_append_at(ev_fd, name, line + "\n")
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: anchored append-ev failed for {name!r}: {exc}\n")
        return 1
    finally:
        os.close(ev_fd)


# Test-only seam: tests may set this to a callable(stage, bin_fd, name) to inject
# deterministic races at "pre_replace" and "post_replace". Never set in production.
_RETAIN_BIN_RACE_HOOK = None


def _retain_bin_verify_anchors(ev_fd, bin_fd, canonical_ev, bin_meta):
    if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev:
        raise OSError(errno.ESTALE, "evidence dir moved during retain-bin")
    if os.readlink(f"/proc/self/fd/{bin_fd}") != os.path.join(canonical_ev, "bin"):
        raise OSError(errno.ESTALE, "evidence bin dir moved during retain-bin")
    bst = os.fstat(bin_fd)
    if bst.st_dev != bin_meta.get("dev") or bst.st_ino != bin_meta.get("ino"):
        raise OSError(errno.ESTALE, "evidence bin dir identity mismatch during retain-bin")


def _hash_fd(fd):
    """SHA-256 and byte count read through an already-open fd (no pathname access)."""
    h = hashlib.sha256()
    total = 0
    off = 0
    while True:
        chunk = os.pread(fd, 65536, off)
        if not chunk:
            break
        h.update(chunk)
        total += len(chunk)
        off += len(chunk)
    return h.hexdigest(), total


def _open_anchored_regular(name, bin_fd):
    fd = os.open(name, _ARTIFACT_READ_FLAGS, dir_fd=bin_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"retained entry is not a regular file: {name}")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def cmd_retain_bin(evidence_dir, src_path, dest_name, do_strip=False):
    """Copy src_path into the verified evidence bin/ via anchored fds.

    On success prints one JSON object on stdout with source/retained SHA-256 and
    byte counts computed from the copied stream and the anchored retained fd, so
    callers never need pathname-based stat/sha256sum reads of retained binaries.
    """
    try:
        _validate_single_entry_name(dest_name)
    except ValueError as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir, verify_subdirs=True)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    bin_fd = None
    tmp_name = f".{dest_name}.tmp.{os.getpid()}.{time.time_ns()}"
    stripped_tmp = f".{dest_name}.stripped.{os.getpid()}.{time.time_ns()}"
    try:
        canonical_ev = ident["canonical_path"]
        bin_meta = (ident.get("subdirs") or {}).get("bin")
        if not isinstance(bin_meta, dict):
            sys.stderr.write("FAIL: evidence-identity.json missing bin metadata\n")
            return 1
        bin_fd = os.open("bin", DIR_OPEN_FLAGS, dir_fd=ev_fd)
        bst = os.fstat(bin_fd)
        if bst.st_dev != bin_meta.get("dev") or bst.st_ino != bin_meta.get("ino"):
            sys.stderr.write("FAIL: evidence bin dir identity mismatch\n")
            return 1
        if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev:
            sys.stderr.write("FAIL: evidence dir moved before retain-bin\n")
            return 1
        try:
            _retain_bin_verify_anchors(ev_fd, bin_fd, canonical_ev, bin_meta)
        except OSError as exc:
            sys.stderr.write(f"FAIL: {exc}\n")
            return 1
        try:
            existing = os.lstat(dest_name, dir_fd=bin_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            sys.stderr.write(f"FAIL: refusing to overwrite non-regular entry in bin/: {dest_name}\n")
            return 1
        tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC, 0o700, dir_fd=bin_fd)
        final_fd = None
        replaced = False
        try:
            src_hash = hashlib.sha256()
            src_bytes = 0
            with open(src_path, "rb") as src_fh, os.fdopen(tmp_fd, "wb") as dst_fh:
                tmp_fd = None
                while True:
                    chunk = src_fh.read(65536)
                    if not chunk:
                        break
                    src_hash.update(chunk)
                    src_bytes += len(chunk)
                    dst_fh.write(chunk)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
                os.fchmod(dst_fh.fileno(), 0o700)
            source_sha256 = src_hash.hexdigest()
            final_tmp = tmp_name
            if do_strip:
                orig_cwd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | _CLOEXEC)
                try:
                    os.fchdir(bin_fd)
                    rc, _, err_txt, timed = run_bounded(["strip", "-o", stripped_tmp, tmp_name], timeout=30)
                finally:
                    try:
                        os.fchdir(orig_cwd)
                    finally:
                        os.close(orig_cwd)
                try:
                    os.unlink(tmp_name, dir_fd=bin_fd)
                except OSError:
                    pass
                if timed or rc != 0:
                    try:
                        os.unlink(stripped_tmp, dir_fd=bin_fd)
                    except OSError:
                        pass
                    sys.stderr.write(f"FAIL: strip failed (exit={rc}, timed_out={timed}): {err_txt}\n")
                    return 1
                final_tmp = stripped_tmp
            final_fd, fst = _open_anchored_regular(final_tmp, bin_fd)
            os.fchmod(final_fd, 0o700)
            os.fsync(final_fd)
            # Verify both anchors BEFORE computing/finalizing metadata.
            _retain_bin_verify_anchors(ev_fd, bin_fd, canonical_ev, bin_meta)
            retained_sha256, retained_bytes = _hash_fd(final_fd)
            fst = os.fstat(final_fd)
            if retained_bytes != fst.st_size:
                raise OSError(errno.EIO, "retained binary size changed while hashing")
            if not do_strip and (retained_sha256 != source_sha256 or retained_bytes != src_bytes):
                raise OSError(errno.EIO, "retained copy does not match copied source stream")
            hook = _RETAIN_BIN_RACE_HOOK
            if hook is not None:
                hook("pre_replace", bin_fd, final_tmp)
            # Re-verify anchors and the staged leaf immediately before os.replace.
            _retain_bin_verify_anchors(ev_fd, bin_fd, canonical_ev, bin_meta)
            lst = os.lstat(final_tmp, dir_fd=bin_fd)
            if (not stat.S_ISREG(lst.st_mode) or lst.st_dev != fst.st_dev
                    or lst.st_ino != fst.st_ino or lst.st_size != fst.st_size):
                raise OSError(errno.ESTALE, "staged retained binary replaced before finalize")
            os.replace(final_tmp, dest_name, src_dir_fd=bin_fd, dst_dir_fd=bin_fd)
            replaced = True
            if hook is not None:
                hook("post_replace", bin_fd, dest_name)
            # Post-replace: anchors and destination inode/dev/size must still match exactly.
            _retain_bin_verify_anchors(ev_fd, bin_fd, canonical_ev, bin_meta)
            chk_fd, cst = _open_anchored_regular(dest_name, bin_fd)
            try:
                if (cst.st_dev != fst.st_dev or cst.st_ino != fst.st_ino
                        or cst.st_size != retained_bytes):
                    raise OSError(errno.ESTALE, "retained destination replaced after finalize")
                if _hash_fd(chk_fd) != (retained_sha256, retained_bytes):
                    raise OSError(errno.ESTALE, "retained destination content changed after finalize")
            finally:
                os.close(chk_fd)
            sys.stdout.write(json.dumps({
                "source_sha256": source_sha256,
                "source_bytes": src_bytes,
                "retained_sha256": retained_sha256,
                "retained_bytes": retained_bytes,
                "dest_name": dest_name,
                "stripped": bool(do_strip),
            }, sort_keys=True) + "\n")
            sys.stdout.flush()
            return 0
        except Exception:
            if tmp_fd is not None:
                os.close(tmp_fd)
            names = [tmp_name, stripped_tmp]
            if replaced:
                names.append(dest_name)
            for candidate in names:
                try:
                    os.unlink(candidate, dir_fd=bin_fd)
                except OSError:
                    pass
            raise
        finally:
            if final_fd is not None:
                os.close(final_fd)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: retain-bin failed: {exc}\n")
        return 1
    finally:
        if bin_fd is not None:
            os.close(bin_fd)
        os.close(ev_fd)


def _open_verified_worktree(ev_fd, ident, wt_name, require_recorded=True):
    """Open worktree inside verified ev_fd without following symlinks and verify identity."""
    _validate_single_entry_name(wt_name)
    canonical_ev = ident["canonical_path"]
    if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev:
        raise OSError(errno.ESTALE, "evidence dir moved before worktree open")
    wt_fd = os.open(wt_name, DIR_OPEN_FLAGS, dir_fd=ev_fd)
    try:
        wt_st = os.fstat(wt_fd)
        if wt_st.st_uid != os.getuid():
            raise OSError(errno.EPERM, f"worktree owner mismatch for {wt_name!r}")
        expected_wt = os.path.join(canonical_ev, wt_name)
        if os.readlink(f"/proc/self/fd/{wt_fd}") != expected_wt:
            raise OSError(errno.ESTALE, f"worktree path mismatch for {wt_name!r}")
        wt_meta = ident.get("worktree")
        if require_recorded:
            if (
                not isinstance(wt_meta, dict)
                or wt_meta.get("name") != wt_name
                or wt_st.st_dev != wt_meta.get("dev")
                or wt_st.st_ino != wt_meta.get("ino")
            ):
                raise OSError(errno.ESTALE, "worktree device/inode mismatch or missing identity record")
        elif isinstance(wt_meta, dict):
            if (
                wt_meta.get("name") != wt_name
                or wt_st.st_dev != wt_meta.get("dev")
                or wt_st.st_ino != wt_meta.get("ino")
            ):
                raise OSError(errno.ESTALE, "worktree device/inode mismatch against recorded identity")
        return wt_fd
    except Exception:
        os.close(wt_fd)
        raise


def _walk_or_mkdir_at(base_fd, parts, create=False, mode=0o700):
    cur_fd = os.dup(base_fd)
    try:
        for part in parts:
            _validate_single_entry_name(part)
            if create:
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            next_fd = os.open(part, DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def cmd_record_worktree_identity(evidence_dir, wt_name):
    """Record the verified detached worktree (name, dev, ino) inside evidence-identity.json."""
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    wt_fd = None
    try:
        _validate_single_entry_name(wt_name)
        canonical_ev = ident["canonical_path"]
        wt_fd = os.open(wt_name, DIR_OPEN_FLAGS, dir_fd=ev_fd)
        os.fchmod(wt_fd, 0o700)
        wt_st = os.fstat(wt_fd)
        if wt_st.st_uid != os.getuid():
            sys.stderr.write("FAIL: worktree ownership mismatch\n")
            return 1
        expected_wt = os.path.join(canonical_ev, wt_name)
        if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev or os.readlink(f"/proc/self/fd/{wt_fd}") != expected_wt:
            sys.stderr.write("FAIL: worktree path mismatch during identity capture\n")
            return 1
        gst = os.lstat(".git", dir_fd=wt_fd)
        if not stat.S_ISREG(gst.st_mode):
            sys.stderr.write("FAIL: worktree .git entry is not a regular file\n")
            return 1
        ident["worktree"] = {"name": wt_name, "dev": wt_st.st_dev, "ino": wt_st.st_ino}
        write_file_at(
            ev_fd,
            "evidence-identity.json",
            json.dumps(ident, indent=2) + "\n",
            expected_canonical_path=canonical_ev,
        )
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: record-worktree-identity failed: {exc}\n")
        return 1
    finally:
        if wt_fd is not None:
            os.close(wt_fd)
        os.close(ev_fd)


def cmd_stage_worktree_mock(evidence_dir, wt_name):
    """Copy retained bin/mock_worker into worktree build path strictly via verified dir_fds."""
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir, verify_subdirs=True)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    bin_fd = wt_fd = dest_dir_fd = src_fd = tmp_fd = None
    tmp_name = None
    try:
        canonical_ev = ident["canonical_path"]
        bin_fd = os.open("bin", DIR_OPEN_FLAGS, dir_fd=ev_fd)
        wt_fd = _open_verified_worktree(ev_fd, ident, wt_name, require_recorded=True)
        dest_parts = ("target", "x86_64-unknown-linux-musl", "release", "examples")
        dest_dir_fd = _walk_or_mkdir_at(wt_fd, dest_parts, create=True, mode=0o700)
        expected_dest = os.path.join(canonical_ev, wt_name, *dest_parts)
        if os.readlink(f"/proc/self/fd/{dest_dir_fd}") != expected_dest:
            raise OSError(errno.ESTALE, f"worktree mock destination moved: {expected_dest}")
        src_fd = os.open("mock_worker", _ARTIFACT_READ_FLAGS, dir_fd=bin_fd)
        sst = os.fstat(src_fd)
        if not stat.S_ISREG(sst.st_mode):
            os.close(src_fd)
            src_fd = None
            raise OSError(errno.EINVAL, "retained mock_worker is not a regular file")
        tmp_name = f".mock_worker.tmp.{os.getpid()}.{time.time_ns()}"
        tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC, 0o700, dir_fd=dest_dir_fd)
        while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
                break
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                written += os.write(tmp_fd, view[written:])
        os.fchmod(tmp_fd, 0o755)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = None
        if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev or os.readlink(f"/proc/self/fd/{dest_dir_fd}") != expected_dest:
            raise OSError(errno.ESTALE, "directory moved during stage-worktree-mock")
        os.replace(tmp_name, "mock_worker", src_dir_fd=dest_dir_fd, dst_dir_fd=dest_dir_fd)
        tmp_name = None
        return 0
    except (OSError, ValueError) as exc:
        if tmp_name is not None and dest_dir_fd is not None:
            try:
                os.unlink(tmp_name, dir_fd=dest_dir_fd)
            except OSError:
                pass
        sys.stderr.write(f"FAIL: stage-worktree-mock failed: {exc}\n")
        return 1
    finally:
        for fd in (tmp_fd, src_fd, dest_dir_fd, wt_fd, bin_fd, ev_fd):
            if fd is not None:
                os.close(fd)


def cmd_unstage_worktree_mock(evidence_dir, wt_name):
    """Remove staged mock_worker from worktree strictly via verified dir_fds."""
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    wt_fd = dest_dir_fd = None
    try:
        canonical_ev = ident["canonical_path"]
        wt_fd = _open_verified_worktree(ev_fd, ident, wt_name, require_recorded=True)
        dest_parts = ("target", "x86_64-unknown-linux-musl", "release", "examples")
        try:
            dest_dir_fd = _walk_or_mkdir_at(wt_fd, dest_parts, create=False)
        except FileNotFoundError:
            return 0
        expected_dest = os.path.join(canonical_ev, wt_name, *dest_parts)
        if os.readlink(f"/proc/self/fd/{dest_dir_fd}") != expected_dest:
            raise OSError(errno.ESTALE, "worktree mock directory moved before unstage")
        try:
            lst = os.lstat("mock_worker", dir_fd=dest_dir_fd)
        except FileNotFoundError:
            return 0
        if not stat.S_ISREG(lst.st_mode):
            raise OSError(errno.ELOOP, "staged mock_worker is not a regular file")
        os.unlink("mock_worker", dir_fd=dest_dir_fd)
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: unstage-worktree-mock failed: {exc}\n")
        return 1
    finally:
        for fd in (dest_dir_fd, wt_fd, ev_fd):
            if fd is not None:
                os.close(fd)


def cmd_capture_worktree_iid(evidence_dir, wt_name, wt_iid_name, ev_iid_name):
    """Move Podman-emitted iidfile from verified worktree dir into verified evidence dir via dir_fds."""
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    wt_fd = None
    try:
        _validate_single_entry_name(wt_iid_name)
        _validate_single_entry_name(ev_iid_name)
        canonical_ev = ident["canonical_path"]
        wt_fd = _open_verified_worktree(ev_fd, ident, wt_name, require_recorded=True)
        expected_wt = os.path.join(canonical_ev, wt_name)
        lst = os.lstat(wt_iid_name, dir_fd=wt_fd)
        if not stat.S_ISREG(lst.st_mode):
            raise OSError(errno.ELOOP, f"worktree iidfile is not regular: {wt_iid_name!r}")
        raw = read_text_at(wt_fd, wt_iid_name)
        if raw is None or normalize_image_id(raw) is None:
            raise ValueError(f"invalid image digest in {wt_iid_name!r}: {raw!r}")
        write_file_at(ev_fd, ev_iid_name, raw.strip() + "\n", expected_canonical_path=canonical_ev)
        if os.readlink(f"/proc/self/fd/{wt_fd}") != expected_wt:
            raise OSError(errno.ESTALE, "worktree dir moved before iidfile unlink")
        os.unlink(wt_iid_name, dir_fd=wt_fd)
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: capture-worktree-iid failed: {exc}\n")
        return 1
    finally:
        if wt_fd is not None:
            os.close(wt_fd)
        os.close(ev_fd)


def cmd_verify_image_iid(evidence_dir, ev_iid_name, ev_inspect_name, want_sha, want_run):
    """Read iidfile and podman image inspect strictly from verified ev_fd and verify labels/digest."""
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    try:
        _validate_single_entry_name(ev_iid_name)
        _validate_single_entry_name(ev_inspect_name)
        iid_raw = read_text_at(ev_fd, ev_iid_name)
        ins_raw = read_text_at(ev_fd, ev_inspect_name)
        if iid_raw is None or ins_raw is None:
            sys.stderr.write(f"FAIL: missing {ev_iid_name} or {ev_inspect_name}\n")
            return 1
        a = normalize_image_id(iid_raw)
        parsed = _json_loads_strict(ins_raw)
        obj = parsed[0] if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], dict) else (parsed if isinstance(parsed, dict) else None)
        if obj is None:
            sys.stderr.write(f"FAIL: unexpected JSON shape in {ev_inspect_name}\n")
            return 1
        b = normalize_image_id(obj.get("Id"))
        if a is None or b is None or a != b:
            sys.stderr.write(f"FAIL: image iidfile {a!r} != inspect {b!r}\n")
            return 1
        labels = ((obj.get("Config") or {}).get("Labels")) if isinstance(obj.get("Config"), dict) else {}
        if not isinstance(labels, dict):
            labels = {}
        if labels.get("io.workspaces-mcp.commit") != want_sha or labels.get("io.workspaces-mcp.run") != want_run:
            sys.stderr.write(f"FAIL: image labels mismatch: {labels}\n")
            return 1
        print(a)
        return 0
    except Exception as exc:
        sys.stderr.write(f"FAIL: verify-image-iid failed: {exc}\n")
        return 1
    finally:
        os.close(ev_fd)


def cmd_capture_inventory(evidence_dir, real_podman, out_name):
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    try:
        canonical_ev = ident["canonical_path"]
        _validate_single_entry_name(out_name)
        rc, out, err_txt, timed_out = run_bounded(
            [real_podman, "ps", "--all", "--no-trunc", "--format", "json"],
            timeout=30,
        )
        if timed_out or rc != 0:
            body = f"UNAVAILABLE (podman ps exit={rc} timed_out={timed_out})\n"
            write_file_at(ev_fd, f"{out_name}.stderr.log", err_txt, expected_canonical_path=canonical_ev)
            write_file_at(ev_fd, out_name, body, expected_canonical_path=canonical_ev)
            sys.stderr.write(f"FAIL: inventory capture failed (exit={rc} timed_out={timed_out})\n")
            return 1
        write_file_at(ev_fd, f"{out_name}.stderr.log", err_txt, expected_canonical_path=canonical_ev)
        write_file_at(ev_fd, out_name, out, expected_canonical_path=canonical_ev)
        p_rc, p_msg, _ = parse_inventory_strict(out, out_name)
        if p_rc != 0:
            sys.stderr.write(f"{p_msg}\n")
            return 1
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: anchored capture-inventory failed: {exc}\n")
        return 1
    finally:
        os.close(ev_fd)


def cmd_exec_in_ev(args):
    if "--" not in args:
        sys.stderr.write("FAIL: exec-in-ev requires '--' before command\n")
        return 1
    sep = args.index("--")
    header, cmd = args[:sep], args[sep + 1:]
    if len(header) != 3 or not cmd:
        sys.stderr.write("FAIL: usage: exec-in-ev <ev_dir> <stdout_name> <stderr_name> -- <cmd...>\n")
        return 1
    ev_dir, out_name, err_name = header
    ev_fd, ident, err = open_verified_evidence_dir(ev_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    out_fd = None
    err_fd = None
    try:
        _validate_single_entry_name(out_name)
        _validate_single_entry_name(err_name)
        out_fd = os.open(out_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=ev_fd)
        err_fd = os.open(err_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=ev_fd)
        if os.readlink(f"/proc/self/fd/{ev_fd}") != ident["canonical_path"]:
            sys.stderr.write("FAIL: evidence dir moved before exec-in-ev\n")
            return 1
        os.dup2(out_fd, 1)
        os.dup2(err_fd, 2)
        os.close(out_fd)
        os.close(err_fd)
        os.close(ev_fd)
        out_fd = err_fd = ev_fd = None
        os.execvp(cmd[0], cmd)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: exec-in-ev failed: {exc}\n")
        return 127
    finally:
        for fd in (out_fd, err_fd, ev_fd):
            if fd is not None:
                os.close(fd)


def cmd_register_observer(evidence_dir, pid_str, run_token):
    if not pid_str.isdigit():
        sys.stderr.write(f"FAIL: invalid observer pid {pid_str!r}\n")
        return 1
    pid = int(pid_str)
    ev_fd, ident, err = open_verified_evidence_dir(evidence_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    try:
        skip_pids = ancestor_pids([os.getpid()])
        kind, handle = _pidfd_check_target(pid, "", os.getuid(), run_token.encode("utf-8"), skip_pids)
        if kind != "ok":
            sys.stderr.write(f"FAIL: observer pid {pid} verification failed: {kind}\n")
            return 1
        fd, cur_start = handle
        os.close(fd)
        write_file_at(ev_fd, "events-pid.txt", f"{pid} {cur_start}\n", expected_canonical_path=ident["canonical_path"])
        return 0
    except OSError as exc:
        sys.stderr.write(f"FAIL: anchored register-observer failed: {exc}\n")
        return 1
    finally:
        os.close(ev_fd)


def cmd_exec_observer(args):
    """Register self in events-pid.txt and observer-ready.txt BEFORE execvp'ing the observer command."""
    if "--" not in args:
        sys.stderr.write("FAIL: exec-observer requires '--' before command\n")
        return 1
    sep = args.index("--")
    header, cmd = args[:sep], args[sep + 1:]
    if len(header) != 4 or not cmd:
        sys.stderr.write("FAIL: usage: exec-observer <ev_dir> <stdout_name> <stderr_name> <run_token> -- <cmd...>\n")
        return 1
    ev_dir, out_name, err_name, run_token = header
    if not run_token or os.environ.get("WSMCP_QUAL_RUN_TOKEN", "") != run_token:
        sys.stderr.write("FAIL: exec-observer run token missing or mismatched\n")
        return 125
    interrupted = {"sig": None}
    old_handlers = {}

    def _on_sig(signum, _frame):
        interrupted["sig"] = signum

    for sig in (signal.SIGTERM, signal.SIGINT):
        old_handlers[sig] = signal.signal(sig, _on_sig)

    ev_fd = None
    out_fd = None
    err_fd = None
    try:
        ev_fd, ident, err = open_verified_evidence_dir(ev_dir)
        if err:
            sys.stderr.write(f"FAIL: {err}\n")
            return 125
        canonical_ev = ident["canonical_path"]
        _validate_single_entry_name(out_name)
        _validate_single_entry_name(err_name)
        out_fd = os.open(out_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=ev_fd)
        err_fd = os.open(err_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=ev_fd)
        if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            sys.stderr.write("FAIL: pidfd supervision unavailable for observer\n")
            return 125
        self_pid = os.getpid()
        test_pidfd = os.pidfd_open(self_pid, 0)
        os.close(test_pidfd)
        st_kind, st_val = _read_proc_stat_strict(self_pid)
        if st_kind != "ok" or not st_val[1]:
            sys.stderr.write("FAIL: cannot read observer starttime before exec\n")
            return 125
        cur_start = st_val[1]
        if "/" in cmd[0]:
            if not (os.path.isfile(cmd[0]) and os.access(cmd[0], os.X_OK)):
                sys.stderr.write(f"FAIL: observer executable not found or not executable: {cmd[0]!r}\n")
                return 125
        elif shutil.which(cmd[0]) is None:
            sys.stderr.write(f"FAIL: observer executable not found on PATH: {cmd[0]!r}\n")
            return 125
        if interrupted["sig"] is not None:
            return 128 + interrupted["sig"]
        write_file_at(ev_fd, "events-pid.txt", f"{self_pid} {cur_start}\n", expected_canonical_path=canonical_ev)
        if interrupted["sig"] is not None:
            return 128 + interrupted["sig"]
        write_file_at(ev_fd, "observer-ready.txt", f"{self_pid} {cur_start}\n", expected_canonical_path=canonical_ev)
        if interrupted["sig"] is not None:
            return 128 + interrupted["sig"]
        if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev:
            sys.stderr.write("FAIL: evidence dir moved before exec-observer\n")
            return 125
        os.dup2(out_fd, 1)
        os.dup2(err_fd, 2)
        os.close(out_fd)
        os.close(err_fd)
        os.close(ev_fd)
        out_fd = err_fd = ev_fd = None
        for sig, prev in old_handlers.items():
            signal.signal(sig, prev)
        old_handlers.clear()
        os.execvp(cmd[0], cmd)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: exec-observer failed: {exc}\n")
        return 125
    finally:
        for sig, prev in old_handlers.items():
            signal.signal(sig, prev)
        for fd in (out_fd, err_fd, ev_fd):
            if fd is not None:
                os.close(fd)


def _terminate_verified_observer_pid(pid, expected_start, token_bytes, skip_pids, deadline_mono):
    """Best-effort bounded termination of a verified run-owned observer PID via pidfd."""
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return False
    kind, handle = _pidfd_check_target(pid, expected_start, os.getuid(), token_bytes, skip_pids)
    if kind == "gone":
        return True
    if kind != "ok":
        return False
    pfd, cur_start = handle
    try:
        class _DummyProc:
            def __init__(self, p):
                self.pid = p

            def wait(self, timeout=0):
                return None

        return _terminate_via_pidfd(pfd, _DummyProc(pid), cur_start, deadline_mono)
    finally:
        os.close(pfd)


def cmd_wait_observer_ready(evidence_dir, pid_str, run_token, timeout_str):
    """Wait boundedly until exec-observer registers events-pid.txt and observer-ready.txt."""
    if not pid_str.isdigit():
        sys.stderr.write(f"FAIL: invalid observer pid {pid_str!r}\n")
        return 125
    try:
        timeout_sec = float(timeout_str)
    except ValueError:
        sys.stderr.write(f"FAIL: invalid observer timeout {timeout_str!r}\n")
        return 125
    if not math.isfinite(timeout_sec) or timeout_sec <= 0:
        sys.stderr.write(f"FAIL: observer timeout must be positive finite: {timeout_str!r}\n")
        return 125
    pid = int(pid_str)
    interrupted = {"sig": None}
    old_handlers = {}

    def _on_sig(signum, _frame):
        interrupted["sig"] = signum

    for sig in (signal.SIGTERM, signal.SIGINT):
        old_handlers[sig] = signal.signal(sig, _on_sig)

    ev_fd = None
    try:
        ev_fd, ident, err = open_verified_evidence_dir(evidence_dir)
        if err:
            sys.stderr.write(f"FAIL: {err}\n")
            return 125
        canonical_ev = ident["canonical_path"]
        token_bytes = run_token.encode("utf-8")
        skip_pids = ancestor_pids([os.getpid()])

        began = time.monotonic()
        shared_dl, shared_ok = _resolve_shared_deadline(began, timeout_sec)
        deadline = min(began + timeout_sec, shared_dl) if shared_ok else began
        obs_start = ""
        while interrupted["sig"] is None:
            now = time.monotonic()
            if now >= deadline:
                sys.stderr.write(f"FAIL: observer pid {pid} readiness timed out\n")
                term_dl = max(time.monotonic() + 2.0, deadline)
                s_dl, s_ok = _resolve_shared_deadline(time.monotonic(), 2.0)
                if s_ok:
                    term_dl = s_dl
                _terminate_verified_observer_pid(pid, obs_start, token_bytes, skip_pids, term_dl)
                return 125
            try:
                ev_text = (read_text_at(ev_fd, "events-pid.txt") or "").strip()
                ready_text = (read_text_at(ev_fd, "observer-ready.txt") or "").strip()
            except OSError as exc:
                sys.stderr.write(f"FAIL: cannot read observer registration files: {exc}\n")
                return 125
            if ev_text:
                ev_parts = ev_text.split()
                if len(ev_parts) == 2 and ev_parts[0] == str(pid):
                    obs_start = ev_parts[1]
                    if ready_text == ev_text:
                        kind, handle = _pidfd_check_target(pid, obs_start, os.getuid(), token_bytes, skip_pids)
                        if kind == "ok":
                            os.close(handle[0])
                            if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev:
                                sys.stderr.write("FAIL: evidence dir moved during wait-observer-ready\n")
                                return 125
                            return 0
                        if kind == "gone":
                            sys.stderr.write(f"FAIL: observer pid {pid} exited right after registration\n")
                            return 125
                        sys.stderr.write(f"FAIL: observer pid {pid} verification failed: {kind}\n")
                        return 125
                elif len(ev_parts) != 2 or not ev_parts[0].isdigit():
                    sys.stderr.write(f"FAIL: malformed events-pid.txt during launch: {ev_text!r}\n")
                    return 125
            st_kind, st_val = _read_proc_stat_strict(pid)
            if st_kind == "gone":
                sys.stderr.write(f"FAIL: observer pid {pid} exited before registration completed\n")
                return 125
            if st_kind == "ok" and st_val[0] == "Z":
                sys.stderr.write(f"FAIL: observer pid {pid} became zombie before registration completed\n")
                return 125
            if st_kind == "unreadable":
                sys.stderr.write(f"FAIL: unreadable /proc/{pid}/stat while waiting for observer readiness\n")
                return 125
            time.sleep(min(0.02, max(0.005, deadline - time.monotonic())))

        # Interrupted during wait-observer-ready.
        term_dl, s_ok = _resolve_shared_deadline(time.monotonic(), 4.0)
        if not s_ok:
            term_dl = time.monotonic() + 2.0
        _terminate_verified_observer_pid(pid, obs_start, token_bytes, skip_pids, term_dl)
        return 128 + interrupted["sig"]
    finally:
        for sig, prev in old_handlers.items():
            signal.signal(sig, prev)
        if ev_fd is not None:
            os.close(ev_fd)


def cmd_run_supervised(args):
    if "--" not in args:
        sys.stderr.write("FAIL: run-supervised requires '--' before command\n")
        return 1
    sep = args.index("--")
    header, cmd = args[:sep], args[sep + 1:]
    if len(header) != 6 or not cmd:
        sys.stderr.write(
            "FAIL: usage: run-supervised <ev_dir> <limit_sec> <out_name> <err_name> <rc_name> <role> -- <cmd...>\n"
        )
        return 1
    ev_dir, limit_raw, out_name, err_name, rc_name, role = header
    try:
        limit_sec = float(limit_raw)
    except ValueError:
        sys.stderr.write(f"FAIL: invalid limit_sec {limit_raw!r}\n")
        return 1
    if not math.isfinite(limit_sec) or limit_sec <= 0:
        sys.stderr.write(f"FAIL: limit_sec must be positive finite: {limit_raw!r}\n")
        return 1
    ev_fd, ident, err = open_verified_evidence_dir(ev_dir)
    if err:
        sys.stderr.write(f"FAIL: {err}\n")
        return 1
    canonical_ev = ident["canonical_path"]
    out_fd = None
    err_fd = None
    pidfd = None
    proc = None
    registered = False
    cur_start = ""
    began = time.monotonic()
    interrupted = {"sig": None}
    old_handlers = {}
    try:
        _validate_single_entry_name(out_name)
        _validate_single_entry_name(err_name)
        _validate_single_entry_name(rc_name)
        out_fd = os.open(out_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=ev_fd)
        err_fd = os.open(err_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=ev_fd)
        if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev:
            raise OSError(errno.ESTALE, "evidence dir moved before run-supervised spawn")
        if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            sys.stderr.write("FAIL: pidfd supervision unavailable on this host\n")
            return 125

        def _on_sig(signum, _frame):
            interrupted["sig"] = signum

        for sig in (signal.SIGTERM, signal.SIGINT):
            old_handlers[sig] = signal.signal(sig, _on_sig)

        def _term_deadline():
            dl, ok = _resolve_shared_deadline(time.monotonic(), 4.0)
            return dl if ok else time.monotonic() + 2.0

        proc = subprocess.Popen(cmd, stdout=out_fd, stderr=err_fd, start_new_session=True)
        os.close(out_fd)
        os.close(err_fd)
        out_fd = err_fd = None

        try:
            pidfd = os.pidfd_open(proc.pid, 0)
        except OSError as exc:
            polled = proc.poll()
            if polled is not None:
                if os.environ.get("WSMCP_TEST_FAIL_ACTIVE_PROC_ADD") == "1":
                    sys.stderr.write("FAIL: injected active-proc-add failure (child already exited)\n")
                    return 125
                write_file_at(ev_fd, rc_name, f"{polled}\n", expected_canonical_path=canonical_ev)
                return 0
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=max(0.05, min(2.0, _term_deadline() - time.monotonic())))
            except subprocess.TimeoutExpired:
                pass
            if proc.poll() is None:
                try:
                    st_k, st_v = _read_proc_stat_strict(proc.pid)
                    if st_k == "ok" and st_v[1]:
                        entry = {"pid": proc.pid, "starttime": st_v[1], "role": role}
                        _rewrite_active_procs_at(
                            ev_fd,
                            lambda items: [*items, entry],
                            expected_canonical_path=canonical_ev,
                            deadline_mono=_term_deadline(),
                        )
                except Exception:
                    pass
            sys.stderr.write(f"FAIL: cannot open pidfd for supervised pid {proc.pid}: {exc}\n")
            return 125

        try:
            fdinfo = pathlib.Path(f"/proc/self/fdinfo/{pidfd}").read_text()
            pid_lines = [ln.split(":", 1)[1].strip() for ln in fdinfo.splitlines() if ln.startswith("Pid:")]
            if not pid_lines or pid_lines[0] != str(proc.pid):
                raise OSError(errno.ESRCH, "pidfd target mismatch immediately after launch")
            st_kind, st_val = _read_proc_stat_strict(proc.pid)
            if st_kind == "ok":
                cur_start = st_val[1]
            elif st_kind == "gone":
                cur_start = ""
            else:
                raise OSError(errno.EIO, "cannot read starttime for supervised child")
            if os.environ.get("WSMCP_TEST_FAIL_ACTIVE_PROC_ADD") == "1":
                raise OSError(errno.EIO, "injected active-proc-add failure")
            if cur_start:
                entry = {"pid": proc.pid, "starttime": cur_start, "role": role}
                _rewrite_active_procs_at(
                    ev_fd,
                    lambda items: [*items, entry],
                    expected_canonical_path=canonical_ev,
                    deadline_mono=_term_deadline(),
                )
                registered = True
        except Exception as exc:
            sys.stderr.write(f"FAIL: active-proc registration failed for pid {proc.pid}: {exc}\n")
            _terminate_via_pidfd(pidfd, proc, cur_start, _term_deadline())
            return 125

        deadline = began + limit_sec
        rc = None
        confirmed_exited = False
        while interrupted["sig"] is None:
            now = time.monotonic()
            if now >= deadline:
                terminated = _terminate_via_pidfd(pidfd, proc, cur_start, _term_deadline())
                confirmed_exited = bool(terminated and proc.poll() is not None)
                rc = 124 if confirmed_exited else 125
                break
            slice_sec = min(0.1, deadline - now)
            try:
                r, _, _ = select.select([pidfd], [], [], slice_sec)
            except InterruptedError:
                continue
            if r:
                try:
                    rc = proc.wait(timeout=0.5)
                    confirmed_exited = True
                except subprocess.TimeoutExpired:
                    confirmed_exited = False
                    rc = 125
                break
        if interrupted["sig"] is not None:
            terminated = _terminate_via_pidfd(pidfd, proc, cur_start, _term_deadline())
            confirmed_exited = bool(terminated and proc.poll() is not None)
            rc = (128 + interrupted["sig"]) if confirmed_exited else 125

        if not confirmed_exited:
            sys.stderr.write(
                f"FAIL: child pid {proc.pid} termination unconfirmed; retaining active-procs registration\n"
            )
            try:
                write_file_at(ev_fd, rc_name, "125\n", expected_canonical_path=canonical_ev)
            except OSError:
                pass
            return 125

        if registered:
            try:
                _rewrite_active_procs_at(
                    ev_fd,
                    lambda items: [it for it in items if not (it.get("pid") == proc.pid and it.get("starttime") == cur_start)],
                    expected_canonical_path=canonical_ev,
                    deadline_mono=_term_deadline(),
                )
                registered = False
            except Exception as exc:
                sys.stderr.write(f"FAIL: active-proc deregistration failed for pid {proc.pid}: {exc}\n")
                return 125
        write_file_at(ev_fd, rc_name, f"{rc}\n", expected_canonical_path=canonical_ev)
        return 128 + interrupted["sig"] if interrupted["sig"] is not None else 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: run-supervised error: {exc}\n")
        if pidfd is not None and proc is not None:
            dl, ok = _resolve_shared_deadline(time.monotonic(), 4.0)
            _terminate_via_pidfd(pidfd, proc, cur_start, dl if ok else time.monotonic() + 2.0)
        return 125
    finally:
        for sig, prev in old_handlers.items():
            signal.signal(sig, prev)
        if pidfd is not None:
            os.close(pidfd)
        for fd in (out_fd, err_fd, ev_fd):
            if fd is not None:
                os.close(fd)


def cmd_active_proc_add(path, pid_str, role):
    pid = int(pid_str)
    _, starttime, _ = read_proc_stat(pid)
    if not starttime:
        sys.stderr.write(f"FAIL: cannot capture starttime for pid {pid}\n")
        return 1
    entry = {"pid": pid, "starttime": starttime, "role": role}
    abs_p = os.path.abspath(path)
    dfd, _ = open_dir_nofollow_walk(os.path.dirname(abs_p))
    try:
        name = os.path.basename(abs_p)
        if name != "active-procs.jsonl":
            lock_name = f"{name}.lock"
            lock_fd = os.open(lock_name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=dfd)
            try:
                _acquire_flock_bounded(lock_fd)
                text = read_text_at(dfd, name)
                items = [_json_loads_strict(ln) for ln in (text or "").splitlines() if ln.strip()]
                items.append(entry)
                write_file_at(dfd, name, "".join(json.dumps(x) + "\n" for x in items), expected_canonical_path=os.path.dirname(abs_p))
            finally:
                os.close(lock_fd)
        else:
            _rewrite_active_procs_at(dfd, lambda items: [*items, entry], expected_canonical_path=os.path.dirname(abs_p))
    except TimeoutError as exc:
        sys.stderr.write(f"FAIL: active-proc-add lock timed out: {exc}\n")
        return 125
    finally:
        os.close(dfd)
    return 0


def cmd_active_proc_remove(path, pid_str):
    pid = int(pid_str)
    abs_p = os.path.abspath(path)
    dfd, _ = open_dir_nofollow_walk(os.path.dirname(abs_p))
    try:
        name = os.path.basename(abs_p)
        if name != "active-procs.jsonl":
            lock_name = f"{name}.lock"
            lock_fd = os.open(lock_name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | _CLOEXEC, 0o600, dir_fd=dfd)
            try:
                _acquire_flock_bounded(lock_fd)
                text = read_text_at(dfd, name)
                items = [_json_loads_strict(ln) for ln in (text or "").splitlines() if ln.strip()]
                items = [it for it in items if isinstance(it, dict) and it.get("pid") != pid]
                write_file_at(dfd, name, "".join(json.dumps(x) + "\n" for x in items), expected_canonical_path=os.path.dirname(abs_p))
            finally:
                os.close(lock_fd)
        else:
            _rewrite_active_procs_at(dfd, lambda items: [it for it in items if it.get("pid") != pid], expected_canonical_path=os.path.dirname(abs_p))
    except TimeoutError as exc:
        sys.stderr.write(f"FAIL: active-proc-remove lock timed out: {exc}\n")
        return 125
    finally:
        os.close(dfd)
    return 0


def cmd_proc_starttime(pid_str):
    _, starttime, _ = read_proc_stat(int(pid_str))
    if not starttime:
        return 1
    print(starttime)
    return 0


def cmd_stop_observer(events_pid_file, out_json_path, run_token, evidence_dir=None):
    """Stop the observer strictly via verified pidfd + run token within a bounded deadline."""
    began = time.monotonic()
    token_bytes = run_token.encode("utf-8")
    my_uid = os.getuid()
    skip_pids = ancestor_pids([os.getpid()])

    ev_fd = None
    canonical_ev = None
    if evidence_dir:
        ev_fd, ev_ident, ev_err = open_verified_evidence_dir(evidence_dir)
        if ev_err:
            sys.stderr.write(f"FAIL: evidence directory identity check failed: {ev_err}\n")
            return 1
        canonical_ev = ev_ident["canonical_path"]

    def write_out(payload_doc):
        text = json.dumps(payload_doc, indent=2) + "\n"
        abs_out = os.path.abspath(out_json_path)
        if ev_fd is not None and os.path.dirname(abs_out) == canonical_ev:
            write_file_at(ev_fd, os.path.basename(abs_out), text, expected_canonical_path=canonical_ev)
        else:
            out_dir = os.path.dirname(abs_out)
            out_name = os.path.basename(abs_out)
            dfd, _ = open_dir_nofollow_walk(out_dir)
            try:
                write_file_at(dfd, out_name, text, expected_canonical_path=out_dir)
            finally:
                os.close(dfd)

    def read_pid_file():
        abs_pid = os.path.abspath(events_pid_file)
        if ev_fd is not None and os.path.dirname(abs_pid) == canonical_ev:
            return read_text_at(ev_fd, os.path.basename(abs_pid))
        return _read_text_nofollow_path(abs_pid)

    doc = {
        "alive_before_stop": False,
        "stop_signal": "NONE",
        "terminated_confirmed": False,
        "process_state": "unknown_unverified",
        "remaining_alive": None,
        "timed_out": False,
        "verification": "unavailable",
    }

    try:
        deadline_sec, dl_ok = _parse_bounded_float_env("WSMCP_OBSERVER_STOP_DEADLINE_SEC", 7.0, 0.2, 30.0)
        if not dl_ok:
            doc["verification"] = "invalid_deadline"
            doc["process_state"] = "invalid_config"
            write_out(doc)
            return 1
        overall_deadline, shared_ok = _resolve_shared_deadline(began, deadline_sec)
        if not shared_ok:
            doc["verification"] = "invalid_shared_deadline"
            doc["process_state"] = "invalid_config"
            write_out(doc)
            return 1
        effective_budget = max(0.0, overall_deadline - began)
        term_budget = min(3.0, effective_budget * 0.5)

        try:
            raw = read_pid_file()
        except OSError as exc:
            doc["verification"] = f"unreadable_pid_file:{exc.errno}"
            doc["process_state"] = "unknown_unverified"
            write_out(doc)
            return 1

        if raw is None or not raw.strip():
            doc["verification"] = "no_pid_recorded"
            doc["process_state"] = "no_pid_recorded"
            write_out(doc)
            return 1
        parts = raw.strip().split()
        if len(parts) != 2 or not parts[0].isdigit():
            doc["verification"] = "invalid_pid_file"
            doc["process_state"] = "invalid_record"
            write_out(doc)
            return 1
        pid = int(parts[0])
        expected_start = parts[1]
        kind, handle = _pidfd_check_target(pid, expected_start, my_uid, token_bytes, skip_pids)
        if kind == "gone":
            doc["verification"] = "already_exited"
            doc["process_state"] = "already_exited"
            doc["terminated_confirmed"] = True
            doc["remaining_alive"] = 0
            write_out(doc)
            return 1
        if kind != "ok":
            doc["verification"] = kind
            doc["process_state"] = "unknown_unverified"
            doc["terminated_confirmed"] = False
            doc["remaining_alive"] = None
            write_out(doc)
            return 1
        fd, cur_start = handle
        try:
            doc["alive_before_stop"] = True
            doc["verification"] = "verified_pidfd_token"
            if overall_deadline <= time.monotonic():
                doc["terminated_confirmed"] = False
                doc["process_state"] = "still_alive"
                doc["remaining_alive"] = 1
                doc["timed_out"] = True
            else:
                doc["stop_signal"] = "SIGTERM"
                try:
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                term_deadline = min(overall_deadline, began + term_budget)
                while time.monotonic() < term_deadline:
                    if _pidfd_state(fd, pid, cur_start, my_uid) == "dead":
                        break
                    time.sleep(0.05)
                state_after_term = _pidfd_state(fd, pid, cur_start, my_uid)
                if state_after_term != "dead":
                    if state_after_term == "alive" and time.monotonic() < overall_deadline:
                        doc["stop_signal"] = "SIGKILL"
                        try:
                            signal.pidfd_send_signal(fd, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    while time.monotonic() < overall_deadline:
                        if _pidfd_state(fd, pid, cur_start, my_uid) == "dead":
                            break
                        time.sleep(0.05)
                final_state = _pidfd_state(fd, pid, cur_start, my_uid)
                if final_state == "dead":
                    doc["terminated_confirmed"] = True
                    doc["process_state"] = "confirmed_terminated"
                    doc["remaining_alive"] = 0
                    doc["timed_out"] = False
                elif final_state == "alive":
                    doc["terminated_confirmed"] = False
                    doc["process_state"] = "still_alive"
                    doc["remaining_alive"] = 1
                    doc["timed_out"] = True
                else:
                    doc["terminated_confirmed"] = False
                    doc["process_state"] = "unknown_unverified"
                    doc["remaining_alive"] = None
                    doc["timed_out"] = True
        finally:
            os.close(fd)
        write_out(doc)
        return (
            0
            if (
                doc["terminated_confirmed"] is True
                and doc["process_state"] == "confirmed_terminated"
                and doc["remaining_alive"] == 0
                and doc["stop_signal"] == "SIGTERM"
                and doc["timed_out"] is False
            )
            else 1
        )
    except OSError as exc:
        sys.stderr.write(f"FAIL: stop-observer anchored I/O failed: {exc}\n")
        return 1
    finally:
        if ev_fd is not None:
            os.close(ev_fd)


def _parse_bounded_float_env(name, default, low, high):
    raw = os.environ.get(name, str(default))
    try:
        val = float(raw)
    except ValueError:
        return None, False
    if not math.isfinite(val) or val < low or val > high:
        return None, False
    return val, True


def _resolve_shared_deadline(began, local_sec):
    """Clamp local_sec to optional shared WSMCP_CLEANUP_DEADLINE_MONO."""
    raw = os.environ.get("WSMCP_CLEANUP_DEADLINE_MONO", "").strip()
    local_deadline = began + local_sec
    if not raw:
        return local_deadline, True
    try:
        shared_mono = float(raw)
    except ValueError:
        return began, False
    if not math.isfinite(shared_mono) or shared_mono <= 0.0:
        return began, False
    return min(local_deadline, shared_mono), True


def _verify_run_start_anchor(runner_pid, my_uid):
    """Return (status, pidfd, starttime_int). status == "verified" only if runner_pid is a STRICT live
    ancestor of this process, same uid, pinned by a pidfd whose fdinfo Pid matches, with a starttime that
    is identical before and after the pidfd open and the ancestry walk. Anything else => no anchor."""
    if not is_valid_int(runner_pid, 2) or runner_pid == os.getpid():
        return "invalid_runner_pid", None, None
    if not hasattr(os, "pidfd_open"):
        return "pidfd_unavailable", None, None
    st_kind, st_val = _read_proc_stat_strict(runner_pid)
    if st_kind != "ok" or st_val[2] == "Z" or not str(st_val[1]).isdigit():
        return "runner_stat_unreadable", None, None
    start0 = st_val[1]
    try:
        fd = os.pidfd_open(runner_pid, 0)
    except OSError:
        return "runner_pidfd_failed", None, None
    ok = False
    try:
        # Strict ancestry: walk ppid links from our parent; every hop must be readable.
        cur, hops, is_anc = os.getppid(), 0, False
        while cur > 1 and hops < 4096:
            if cur == runner_pid:
                is_anc = True
                break
            k, v = _read_proc_stat_strict(cur)
            if k != "ok":
                break
            cur, hops = v[0], hops + 1
        if not is_anc:
            return "runner_not_ancestor", None, None
        if not _pidfd_alive_same(fd, runner_pid, start0, my_uid):
            return "runner_identity_changed", None, None
        ok = True
        return "verified", fd, int(start0)
    finally:
        if not ok:
            os.close(fd)


def cmd_cleanup(evidence_dir, real_podman, repo_root, worktree, run_id, run_token, runner_pid_str, events_pid_file):
    cleanup_began = time.monotonic()
    ev_fd, ev_ident, ev_err = open_verified_evidence_dir(evidence_dir)
    if ev_err:
        sys.stderr.write(f"FAIL: evidence directory identity check failed: {ev_err}\n")
        return 1
    canonical_ev = ev_ident["canonical_path"]
    my_uid = os.getuid()
    token_bytes = run_token.encode("utf-8")
    runner_pid = int(runner_pid_str) if runner_pid_str.isdigit() else 0
    skip_pids = ancestor_pids([os.getpid(), runner_pid])
    anchor_status, anchor_fd, anchor_start = _verify_run_start_anchor(runner_pid, my_uid)
    registered_pids = set()  # every pid named by active-procs.jsonl / events-pid.txt: never anchor-exempt
    registry_trusted = True  # any registry read/parse failure disables all anchor exemptions
    predating_skipped = {}  # pid -> bounded token-free diagnostic

    cleanup_rc = 0
    inventory_status = "OK"
    removed_containers = 0
    failed_removals = 0
    ownership_mismatches = 0
    late_containers_detected = 0
    final_inventory_owned_containers = 0
    stale_or_recycled_pids = 0
    unresolved_observer_records = 0
    unreadable_proc_metadata = 0
    unreadable_details = []  # bounded diagnostics: stage, pid, comm, field, errno (no env/token data)
    confirmed_gone_registry_keys = set()
    retained_ambiguous_registry_entries = 0
    pruned_confirmed_gone_registry_entries = 0
    terminated_pids = 0
    remaining_pids = 0
    remaining_containers = 0
    scratch_dirs_remaining = 0
    cleanup_timed_out = False
    worktree_removed = True

    stability_sec, stab_ok = _parse_bounded_float_env("WSMCP_CLEANUP_STABILITY_SEC", 1.0, 0.05, 10.0)
    if not stab_ok:
        stability_sec = 0.05
        cleanup_rc = 1
    deadline_sec, dl_ok = _parse_bounded_float_env("WSMCP_CLEANUP_DEADLINE_SEC", 90.0, 0.5, 300.0)
    if not dl_ok:
        deadline_sec = 10.0
        cleanup_rc = 1
    overall_deadline, shared_ok = _resolve_shared_deadline(cleanup_began, deadline_sec)
    if not shared_ok:
        overall_deadline = cleanup_began + min(deadline_sec, 10.0)
        cleanup_rc = 1
    deadline_sec = round(max(0.0, overall_deadline - cleanup_began), 3)

    def rem(cap):
        nonlocal cleanup_timed_out, cleanup_rc
        left = overall_deadline - time.monotonic()
        if left <= 0:
            cleanup_timed_out = True
            cleanup_rc = 1
            return 0.0
        return min(cap, left)

    # 1. Open verified pidfds strictly bound to WSMCP_QUAL_RUN_TOKEN (no cmdline substring matching).
    verified_handles = {}  # pid -> (fd, expected_start)

    def close_all_handles():
        for fd, _ in list(verified_handles.values()):
            try:
                os.close(fd)
            except OSError:
                pass
        verified_handles.clear()

    def note_unreadable(stage, pid):
        if len(unreadable_details) >= 32:
            return
        entry = {"stage": stage, "pid": pid if is_valid_int(pid, 1) else None}
        if is_valid_int(pid, 1):
            entry["comm"] = _proc_comm_safe(pid)
            entry["field"], entry["errno"] = _unreadable_reason(pid)
        unreadable_details.append(entry)

    def register_pid_handle(pid, expected_start, is_observer_record=False):
        nonlocal stale_or_recycled_pids, unresolved_observer_records, unreadable_proc_metadata, cleanup_rc
        nonlocal retained_ambiguous_registry_entries
        if not is_valid_int(pid, 2) or pid in skip_pids:
            if is_observer_record:
                unresolved_observer_records += 1
                cleanup_rc = 1
            return
        if pid in verified_handles:
            return
        kind, handle = _pidfd_check_target(pid, expected_start, my_uid, token_bytes, skip_pids)
        if kind == "ok":
            verified_handles[pid] = handle
        elif kind == "gone":
            # Exact recorded (pid, starttime) is confirmed absent/zombie: eligible for exact pruning on retry.
            if not is_observer_record:
                confirmed_gone_registry_keys.add((pid, expected_start))
            return
        elif kind == "unreadable":
            unreadable_proc_metadata += 1
            note_unreadable("registry" if not is_observer_record else "observer_record", pid)
            if not is_observer_record:
                retained_ambiguous_registry_entries += 1
            if is_observer_record:
                unresolved_observer_records += 1
            cleanup_rc = 1
        else:
            if not is_observer_record:
                retained_ambiguous_registry_entries += 1
            stale_or_recycled_pids += 1
            if is_observer_record:
                unresolved_observer_records += 1
                cleanup_rc = 1

    try:
        try:
            active_text = read_text_at(ev_fd, "active-procs.jsonl")
        except OSError as exc:
            sys.stderr.write(f"FAIL: cannot safely read active-procs.jsonl: {exc}\n")
            cleanup_rc = 1
            registry_trusted = False
            active_text = None
        if active_text:
            for line in active_text.splitlines():
                if not line.strip():
                    continue
                try:
                    rec = _json_loads_strict(line)
                except Exception:
                    stale_or_recycled_pids += 1
                    registry_trusted = False
                    cleanup_rc = 1
                    continue
                if not isinstance(rec, dict):
                    stale_or_recycled_pids += 1
                    registry_trusted = False
                    cleanup_rc = 1
                    continue
                if is_valid_int(rec.get("pid"), 1):
                    registered_pids.add(rec.get("pid"))
                else:
                    registry_trusted = False
                register_pid_handle(rec.get("pid"), str(rec.get("starttime") or ""), is_observer_record=False)

        try:
            abs_ev_pid = os.path.abspath(events_pid_file) if events_pid_file else ""
            if abs_ev_pid and os.path.dirname(abs_ev_pid) == canonical_ev:
                ev_pid_content = read_text_at(ev_fd, os.path.basename(abs_ev_pid))
            elif abs_ev_pid:
                ev_pid_content = _read_text_nofollow_path(abs_ev_pid)
            else:
                ev_pid_content = None
        except OSError as exc:
            sys.stderr.write(f"FAIL: cannot safely read events_pid_file: {exc}\n")
            unresolved_observer_records += 1
            registry_trusted = False
            cleanup_rc = 1
            ev_pid_content = None
        if ev_pid_content is not None:
            content = ev_pid_content.strip()
            if content:
                parts = content.split()
                if len(parts) == 2 and parts[0].isdigit():
                    registered_pids.add(int(parts[0]))
                    register_pid_handle(int(parts[0]), parts[1], is_observer_record=True)
                else:
                    stale_or_recycled_pids += 1
                    unresolved_observer_records += 1
                    registry_trusted = False
                    cleanup_rc = 1

        proc_root = pathlib.Path("/proc")

        def anchor_exempts(pid, cand_start):
            """STRICT: exempt only an unregistered process whose verified starttime < verified anchor."""
            if anchor_status != "verified" or anchor_fd is None or not registry_trusted:
                return False
            if pid in registered_pids:
                return False
            # The anchor must still denote the same live runner at decision time.
            if not _pidfd_alive_same(anchor_fd, runner_pid, str(anchor_start), my_uid):
                return False
            try:
                cand_int = int(cand_start)
            except (TypeError, ValueError):
                return False
            return cand_int < anchor_start

        def scan_token_handles():
            nonlocal unreadable_proc_metadata, cleanup_timed_out, cleanup_rc
            found = {}
            if time.monotonic() >= overall_deadline:
                cleanup_timed_out = True
                cleanup_rc = 1
                return found
            if not proc_root.exists():
                unreadable_proc_metadata += 1
                cleanup_rc = 1
                return found
            try:
                entries = list(proc_root.iterdir())
            except OSError:
                unreadable_proc_metadata += 1
                cleanup_rc = 1
                return found
            for entry in entries:
                if time.monotonic() >= overall_deadline:
                    cleanup_timed_out = True
                    cleanup_rc = 1
                    break
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                if pid in skip_pids or pid <= 1:
                    continue
                uid_st, uid = _read_proc_uid_strict(pid)
                if uid_st == "gone":
                    continue
                if uid_st != "ok":
                    unreadable_proc_metadata += 1
                    note_unreadable("sweep_uid", pid)
                    cleanup_rc = 1
                    continue
                if uid != my_uid:
                    continue
                kind, handle = _pidfd_check_target(
                    pid, "", my_uid, token_bytes, skip_pids, allow_environ_denied=True
                )
                if kind == "ok":
                    found[pid] = handle
                elif kind == "environ_denied":
                    d_fd, d_start, d_errno = handle
                    try:
                        exempt = anchor_exempts(pid, d_start) and _pidfd_alive_same(d_fd, pid, d_start, my_uid)
                    finally:
                        os.close(d_fd)
                    if exempt:
                        if pid not in predating_skipped and len(predating_skipped) < 32:
                            predating_skipped[pid] = {
                                "pid": pid,
                                "field": "environ",
                                "errno": d_errno if d_errno in ("EACCES", "EPERM") else "EACCES",
                                "starttime_relation": "lt_run_start_anchor",
                            }
                        elif pid not in predating_skipped:
                            predating_skipped.setdefault("_overflow", 0)
                            predating_skipped["_overflow"] += 1
                    else:
                        unreadable_proc_metadata += 1
                        note_unreadable("sweep", pid)
                        cleanup_rc = 1
                elif kind == "unreadable":
                    unreadable_proc_metadata += 1
                    note_unreadable("sweep", pid)
                    cleanup_rc = 1
            return found

        for pid, (fd, st) in scan_token_handles().items():
            if pid in verified_handles:
                os.close(fd)
            else:
                verified_handles[pid] = (fd, st)

        for pid, (fd, cur_start) in list(verified_handles.items()):
            if rem(1.0) <= 0:
                break
            pstate = _pidfd_state(fd, pid, cur_start, my_uid)
            if pstate == "alive":
                try:
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                    terminated_pids += 1
                except ProcessLookupError:
                    pass
                except PermissionError:
                    stale_or_recycled_pids += 1
                    cleanup_rc = 1
            elif pstate == "unknown":
                unreadable_proc_metadata += 1
                cleanup_rc = 1

        term_wait = min(3.0, max(0.0, (overall_deadline - time.monotonic()) * 0.35))
        term_deadline = min(overall_deadline, time.monotonic() + term_wait)
        while time.monotonic() < term_deadline:
            if not any(_pidfd_state(fd, p, s, my_uid) != "dead" for p, (fd, s) in verified_handles.items()):
                break
            time.sleep(0.05)

        # Re-scan before SIGKILL to catch children spawned during SIGTERM teardown.
        for pid, (fd, st) in scan_token_handles().items():
            if pid in verified_handles:
                os.close(fd)
            else:
                verified_handles[pid] = (fd, st)

        for pid, (fd, cur_start) in list(verified_handles.items()):
            if rem(1.0) <= 0:
                break
            if _pidfd_state(fd, pid, cur_start, my_uid) == "alive":
                try:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    stale_or_recycled_pids += 1
                    cleanup_rc = 1

        kill_wait = min(2.0, max(0.0, (overall_deadline - time.monotonic()) * 0.5))
        kill_deadline = min(overall_deadline, time.monotonic() + kill_wait)
        while time.monotonic() < kill_deadline:
            if not any(_pidfd_state(fd, p, s, my_uid) != "dead" for p, (fd, s) in verified_handles.items()):
                break
            time.sleep(0.05)

        alive_verified = 0
        unknown_verified = 0
        for p, (fd, s) in verified_handles.items():
            pstate = _pidfd_state(fd, p, s, my_uid)
            if pstate == "alive":
                alive_verified += 1
            elif pstate == "unknown":
                unknown_verified += 1
        if unknown_verified > 0:
            unreadable_proc_metadata += unknown_verified
            cleanup_rc = 1
        rescanned = scan_token_handles()
        for fd, _ in rescanned.values():
            os.close(fd)
        remaining_pids = max(alive_verified + unknown_verified, len(rescanned))
        if remaining_pids > 0:
            cleanup_rc = 1

        # Prune ONLY positively confirmed-dead entries from active-procs.jsonl while keeping
        # any alive, unknown, or unreadable entries intact for retry/investigation.
        confirmed_dead_keys = set(confirmed_gone_registry_keys)
        for p, (fd, s) in verified_handles.items():
            if _pidfd_state(fd, p, s, my_uid) == "dead":
                confirmed_dead_keys.add((p, s))
        if confirmed_dead_keys and rem(1.0) > 0:
            def _prune(items):
                nonlocal pruned_confirmed_gone_registry_entries
                kept = [
                    it
                    for it in items
                    if not (
                        isinstance(it, dict)
                        and (it.get("pid"), str(it.get("starttime") or "")) in confirmed_dead_keys
                    )
                ]
                pruned_confirmed_gone_registry_entries = len(items) - len(kept)
                return kept

            try:
                _rewrite_active_procs_at(
                    ev_fd,
                    _prune,
                    expected_canonical_path=canonical_ev,
                    deadline_mono=min(overall_deadline, time.monotonic() + 2.0),
                )
            except (OSError, TimeoutError) as exc:
                sys.stderr.write(f"FAIL: could not prune confirmed-dead active-procs entries: {exc}\n")
                cleanup_rc = 1

        # 2. Clean up leftover scratch contents and detached worktree strictly via dir_fd.
        expected_scratch = (ev_ident.get("subdirs") or {}).get("scratch") if isinstance(ev_ident.get("subdirs"), dict) else None
        try:
            scratch_fd = os.open("scratch", DIR_OPEN_FLAGS, dir_fd=ev_fd)
        except FileNotFoundError:
            scratch_dirs_remaining = 0
        except OSError as exc:
            sys.stderr.write(f"FAIL: scratch directory invalid or symlinked: {exc}\n")
            scratch_dirs_remaining = 1
            cleanup_rc = 1
        else:
            try:
                scratch_st = os.fstat(scratch_fd)
                if (
                    not isinstance(expected_scratch, dict)
                    or scratch_st.st_dev != expected_scratch.get("dev")
                    or scratch_st.st_ino != expected_scratch.get("ino")
                ):
                    sys.stderr.write("FAIL: scratch directory device/inode missing or mismatch (refusing deletion)\n")
                    scratch_dirs_remaining = 1
                    cleanup_rc = 1
                else:
                    if not clear_dir_at(scratch_fd, lambda: rem(1.0) > 0):
                        cleanup_rc = 1
                    scratch_dirs_remaining = len(os.listdir(scratch_fd))
                    if scratch_dirs_remaining > 0:
                        cleanup_rc = 1
            finally:
                os.close(scratch_fd)

        if worktree:
            abs_wt = os.path.abspath(worktree)
            if os.path.dirname(abs_wt) != canonical_ev:
                sys.stderr.write(f"FAIL: refusing worktree removal outside verified evidence dir: {abs_wt}\n")
                worktree_removed = False
                cleanup_rc = 1
            else:
                wt_name = os.path.basename(abs_wt)
                wt_fd = None
                wt_regs_fd = None
                reg_fd = None
                try:
                    wt_fd = os.open(wt_name, DIR_OPEN_FLAGS, dir_fd=ev_fd)
                except FileNotFoundError:
                    wt_fd = None
                except OSError as exc:
                    sys.stderr.write(f"FAIL: worktree path invalid or symlinked: {exc}\n")
                    worktree_removed = False
                    cleanup_rc = 1
                else:
                    try:
                        actual_ev = os.readlink(f"/proc/self/fd/{ev_fd}")
                        actual_wt = os.readlink(f"/proc/self/fd/{wt_fd}")
                        wt_st = os.fstat(wt_fd)
                        wt_meta = ev_ident.get("worktree")
                        wt_id_ok = (
                            isinstance(wt_meta, dict)
                            and wt_meta.get("name") == wt_name
                            and wt_st.st_dev == wt_meta.get("dev")
                            and wt_st.st_ino == wt_meta.get("ino")
                        ) if wt_meta is not None else True
                        if actual_ev != canonical_ev or actual_wt != abs_wt or not wt_id_ok:
                            sys.stderr.write(f"FAIL: worktree identity/path mismatch: {actual_wt!r} != {abs_wt!r}\n")
                            worktree_removed = False
                            cleanup_rc = 1
                        else:
                            # Strictly verify .git regular file and matching repo worktrees/<entry> back-pointer.
                            git_ok = False
                            entry_name = None
                            expected_wt_regs = None
                            try:
                                gst = os.lstat(".git", dir_fd=wt_fd)
                                if stat.S_ISREG(gst.st_mode):
                                    raw_ptr = read_text_at(wt_fd, ".git") or ""
                                    ptr_lines = [ln for ln in raw_ptr.splitlines() if ln.strip()]
                                    if len(ptr_lines) == 1 and ptr_lines[0].startswith("gitdir: "):
                                        gitdir_path = ptr_lines[0][len("gitdir: "):].strip()
                                        gp_to = rem(15)
                                        if gp_to > 0 and os.path.isabs(gitdir_path) and os.path.normpath(gitdir_path) == gitdir_path:
                                            g_rc, g_out, _, g_to = run_bounded(
                                                ["git", "-C", repo_root, "rev-parse", "--path-format=absolute", "--git-common-dir"],
                                                timeout=gp_to,
                                            )
                                            if not g_to and g_rc == 0:
                                                common_git_dir = g_out.strip()
                                                if common_git_dir and os.path.isabs(common_git_dir):
                                                    expected_wt_regs = os.path.join(os.path.normpath(common_git_dir), "worktrees")
                                                    if os.path.dirname(gitdir_path) == expected_wt_regs:
                                                        cand_entry = os.path.basename(gitdir_path)
                                                        _validate_single_entry_name(cand_entry)
                                                        wt_regs_fd, _ = open_dir_nofollow_walk(expected_wt_regs)
                                                        reg_fd = os.open(cand_entry, DIR_OPEN_FLAGS, dir_fd=wt_regs_fd)
                                                        if (
                                                            os.readlink(f"/proc/self/fd/{wt_regs_fd}") == expected_wt_regs
                                                            and os.readlink(f"/proc/self/fd/{reg_fd}") == gitdir_path
                                                        ):
                                                            back_ptr = (read_text_at(reg_fd, "gitdir") or "").strip()
                                                            expected_back = os.path.join(canonical_ev, wt_name, ".git")
                                                            if back_ptr == expected_back:
                                                                entry_name = cand_entry
                                                                git_ok = True
                            except (OSError, ValueError):
                                git_ok = False
                            if not git_ok:
                                sys.stderr.write("FAIL: refusing anchored removal of unverified worktree .git registration\n")
                                worktree_removed = False
                                cleanup_rc = 1
                            elif not clear_dir_at(wt_fd, lambda: rem(1.0) > 0):
                                worktree_removed = False
                                cleanup_rc = 1
                            elif os.listdir(wt_fd):
                                worktree_removed = False
                                cleanup_rc = 1
                            else:
                                os.close(wt_fd)
                                wt_fd = None
                                if os.readlink(f"/proc/self/fd/{ev_fd}") != canonical_ev:
                                    sys.stderr.write("FAIL: evidence dir moved before worktree rmdir\n")
                                    worktree_removed = False
                                    cleanup_rc = 1
                                else:
                                    os.rmdir(wt_name, dir_fd=ev_fd)
                                    # Remove ONLY this worktree's exact registration directory (never git worktree prune).
                                    if os.readlink(f"/proc/self/fd/{wt_regs_fd}") != expected_wt_regs:
                                        sys.stderr.write("FAIL: git worktrees dir moved before registration removal\n")
                                        worktree_removed = False
                                        cleanup_rc = 1
                                    elif not clear_dir_at(reg_fd, lambda: rem(1.0) > 0):
                                        worktree_removed = False
                                        cleanup_rc = 1
                                    elif os.listdir(reg_fd):
                                        worktree_removed = False
                                        cleanup_rc = 1
                                    else:
                                        os.close(reg_fd)
                                        reg_fd = None
                                        if os.readlink(f"/proc/self/fd/{wt_regs_fd}") != expected_wt_regs:
                                            sys.stderr.write("FAIL: git worktrees dir moved before registration rmdir\n")
                                            worktree_removed = False
                                            cleanup_rc = 1
                                        else:
                                            os.rmdir(entry_name, dir_fd=wt_regs_fd)
                    except OSError as exc:
                        sys.stderr.write(f"FAIL: anchored worktree removal failed: {exc}\n")
                        worktree_removed = False
                        cleanup_rc = 1
                    finally:
                        for fd in (reg_fd, wt_regs_fd, wt_fd):
                            if fd is not None:
                                os.close(fd)

        # 3. Final creator-quiescence verification STRICTLY BEFORE container sweeps & final inventory.
        final_quiescence_remaining_pids = 0
        final_quiescence_ok = True
        try:
            fq_active = read_text_at(ev_fd, "active-procs.jsonl")
            if fq_active:
                for line in fq_active.splitlines():
                    if not line.strip():
                        continue
                    try:
                        rec = _json_loads_strict(line)
                    except Exception:
                        final_quiescence_ok = False
                        registry_trusted = False
                        continue
                    if not isinstance(rec, dict):
                        final_quiescence_ok = False
                        registry_trusted = False
                        continue
                    fq_pid = rec.get("pid")
                    if is_valid_int(fq_pid, 1):
                        registered_pids.add(fq_pid)
                    else:
                        registry_trusted = False
                    if not is_valid_int(fq_pid, 2) or fq_pid in skip_pids:
                        continue
                    kind, handle = _pidfd_check_target(
                        fq_pid, str(rec.get("starttime") or ""), my_uid, token_bytes, skip_pids
                    )
                    if kind == "ok":
                        os.close(handle[0])
                        final_quiescence_ok = False
                        final_quiescence_remaining_pids += 1
                    elif kind == "unreadable":
                        final_quiescence_ok = False
                        unreadable_proc_metadata += 1
                        note_unreadable("final_quiescence", fq_pid)
        except OSError:
            final_quiescence_ok = False
            registry_trusted = False
            unreadable_proc_metadata += 1
        try:
            abs_ev_pid = os.path.abspath(events_pid_file) if events_pid_file else ""
            if abs_ev_pid and os.path.dirname(abs_ev_pid) == canonical_ev:
                fq_obs = read_text_at(ev_fd, os.path.basename(abs_ev_pid))
            elif abs_ev_pid:
                fq_obs = _read_text_nofollow_path(abs_ev_pid)
            else:
                fq_obs = None
            if fq_obs and fq_obs.strip():
                parts = fq_obs.strip().split()
                if len(parts) != 2 or not parts[0].isdigit():
                    final_quiescence_ok = False
                    registry_trusted = False
                    unresolved_observer_records += 1
                else:
                    registered_pids.add(int(parts[0]))
                    kind, handle = _pidfd_check_target(
                        int(parts[0]), parts[1], my_uid, token_bytes, skip_pids
                    )
                    if kind == "gone":
                        pass
                    elif kind == "ok":
                        os.close(handle[0])
                        final_quiescence_ok = False
                        final_quiescence_remaining_pids += 1
                    else:
                        final_quiescence_ok = False
                        unresolved_observer_records += 1
        except OSError:
            final_quiescence_ok = False
            registry_trusted = False
            unresolved_observer_records += 1
        unreadable_before_fq = unreadable_proc_metadata
        if time.monotonic() >= overall_deadline:
            cleanup_timed_out = True
            final_quiescence_ok = False
        else:
            fq_handles = scan_token_handles()
            fq_live = len(fq_handles)
            for fd, _ in fq_handles.values():
                os.close(fd)
            final_quiescence_remaining_pids = max(final_quiescence_remaining_pids, fq_live)
            if fq_live > 0 or unreadable_proc_metadata > unreadable_before_fq or cleanup_timed_out:
                final_quiescence_ok = False
        if not final_quiescence_ok:
            cleanup_rc = 1
        final_quiescence_verified_at_ns = time.time_ns()

        # 4. Collect strictly verified container IDs and sweep AFTER final creator quiescence.
        try:
            owned_instances = read_lines_set("owned-instances.txt", dir_fd=ev_fd)
            aux_instances = read_lines_set("auxiliary-instances.txt", dir_fd=ev_fd)
        except OSError as exc:
            sys.stderr.write(f"FAIL: cannot safely read instance registries: {exc}\n")
            owned_instances = set()
            aux_instances = set()
            cleanup_rc = 1
        all_owned_instances = owned_instances | aux_instances

        try:
            registered_map, invalid_entries = parse_owned_containers(
                "owned-containers.txt", all_owned_instances, dir_fd=ev_fd
            )
        except OSError as exc:
            sys.stderr.write(f"FAIL: cannot safely read owned-containers.txt: {exc}\n")
            registered_map, invalid_entries = {}, 1
        if invalid_entries > 0:
            ownership_mismatches += invalid_entries
            cleanup_rc = 1

        registered_cids = set(registered_map.keys())
        candidates = set(registered_cids)

        def list_instance_cids(inst):
            nonlocal inventory_status, cleanup_rc
            timeout = rem(30)
            if timeout <= 0:
                inventory_status = "UNAVAILABLE"
                return None
            rc, out, _, timed_out = run_bounded(
                [real_podman, "ps", "--all", "--quiet", "--no-trunc", "--filter", f"label=io.workspaces-mcp.instance={inst}"],
                timeout=timeout,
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
            timeout = rem(15)
            if timeout <= 0:
                inventory_status = "UNAVAILABLE"
                return "error"
            e_rc, _, _, e_to = run_bounded([real_podman, "container", "exists", cid], timeout=timeout)
            if e_to or e_rc not in (0, 1):
                inventory_status = "UNAVAILABLE"
                cleanup_rc = 1
                return "error"
            if e_rc == 1:
                return "absent"
            timeout = rem(15)
            if timeout <= 0:
                inventory_status = "UNAVAILABLE"
                return "error"
            i_rc, i_out, _, i_to = run_bounded(
                [real_podman, "inspect", "--type", "container", "--format", "json", cid],
                timeout=timeout,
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
            ws = labels.get("io.workspaces-mcp.workspace") if isinstance(labels, dict) else None
            if obj.get("Id") != cid or not isinstance(inst, str) or inst not in all_owned_instances:
                ownership_mismatches += 1
                cleanup_rc = 1
                return "mismatch"
            if cid in registered_map:
                exp_inst, exp_ws = registered_map[cid]
                if inst != exp_inst or ws != exp_ws:
                    ownership_mismatches += 1
                    cleanup_rc = 1
                    return "mismatch"
            timeout = rem(30)
            if timeout <= 0:
                failed_removals += 1
                return "failed"
            r_rc, _, _, r_to = run_bounded([real_podman, "rm", "-f", "--time=0", cid], timeout=timeout)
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

        def sweep_owned():
            nonlocal inventory_status, cleanup_rc
            present = set()
            for inst in sorted(all_owned_instances):
                found = list_instance_cids(inst)
                if found:
                    present.update(found)
            for cid in sorted(registered_cids):
                timeout = rem(15)
                if timeout <= 0:
                    inventory_status = "UNAVAILABLE"
                    break
                e_rc, _, _, e_to = run_bounded([real_podman, "container", "exists", cid], timeout=timeout)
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
        sleep_for = min(stability_sec, max(0.0, overall_deadline - time.monotonic()))
        if sleep_for > 0:
            time.sleep(sleep_for)
        elif overall_deadline <= time.monotonic():
            cleanup_timed_out = True
            cleanup_rc = 1
        sweep2 = sweep_owned()
        if sweep2:
            late_containers_detected += len(sweep2)
            cleanup_rc = 1
            for cid in sorted(sweep2):
                res = remove_if_owned(cid)
                if res not in ("removed", "absent"):
                    remaining_containers += 1
            sweep3 = sweep_owned()
            remaining_containers = max(remaining_containers, len(sweep3))

        # 5. Capture final raw inventory strictly as JSON AFTER final creator quiescence & sweeps.
        final_inv_matched_cids = set()
        inv_to = rem(30)
        if inv_to > 0:
            fi_rc, fi_out, fi_err, fi_timed = run_bounded(
                [real_podman, "ps", "--all", "--no-trunc", "--format", "json"],
                timeout=inv_to,
            )
            final_err_text = fi_err
            if fi_timed or fi_rc != 0:
                final_inv_text = f"UNAVAILABLE (podman ps exit={fi_rc} timed_out={fi_timed})\n"
                inventory_status = "UNAVAILABLE"
                cleanup_rc = 1
            else:
                final_inv_text = fi_out
                fi_v_rc, _, matched = reconcile_inventory_strict(
                    fi_out,
                    "final-inventory",
                    forbidden_instances=all_owned_instances,
                    forbidden_cids=registered_cids,
                )
                if fi_v_rc != 0:
                    cleanup_rc = 1
                    if matched is None:
                        inventory_status = "UNAVAILABLE"
                    else:
                        final_inv_matched_cids = matched
                        final_inventory_owned_containers = len(matched)
        else:
            final_err_text = "overall cleanup deadline exceeded\n"
            final_inv_text = "UNAVAILABLE (overall cleanup deadline exceeded)\n"
            inventory_status = "UNAVAILABLE"
            cleanup_rc = 1
        final_inventory_captured_at_ns = time.time_ns()

        remaining_containers = max(remaining_containers, len(final_inv_matched_cids))
        if remaining_containers > 0:
            cleanup_rc = 1

        try:
            write_file_at(ev_fd, "final-inventory.txt.stderr.log", final_err_text, expected_canonical_path=canonical_ev)
            write_file_at(ev_fd, "final-inventory.txt", final_inv_text, expected_canonical_path=canonical_ev)
        except OSError as exc:
            sys.stderr.write(f"FAIL: anchored write of final inventory failed: {exc}\n")
            inventory_status = "UNAVAILABLE"
            cleanup_rc = 1

        status = (
            "PASS"
            if (
                cleanup_rc == 0
                and inventory_status == "OK"
                and remaining_pids == 0
                and remaining_containers == 0
                and final_inventory_owned_containers == 0
                and unresolved_observer_records == 0
                and late_containers_detected == 0
                and ownership_mismatches == 0
                and failed_removals == 0
                and unreadable_proc_metadata == 0
                and scratch_dirs_remaining == 0
                and cleanup_timed_out is False
                and worktree_removed is True
                and final_quiescence_ok is True
                and final_quiescence_remaining_pids == 0
                and final_inventory_captured_at_ns >= final_quiescence_verified_at_ns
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
            "final_inventory_owned_containers_count": final_inventory_owned_containers,
            "late_containers_detected_count": late_containers_detected,
            "ownership_mismatches_count": ownership_mismatches,
            "stale_or_recycled_pids_skipped": stale_or_recycled_pids,
            "unresolved_observer_records_count": unresolved_observer_records,
            "unreadable_proc_metadata_count": unreadable_proc_metadata,
            "unreadable_proc_metadata_details": unreadable_details,
            "run_start_anchor_status": anchor_status,
            "predating_unreadable_skipped_count": (
                len([k for k in predating_skipped if k != "_overflow"]) + int(predating_skipped.get("_overflow", 0))
            ),
            "predating_unreadable_skipped_details": [v for k, v in predating_skipped.items() if k != "_overflow"],
            "pruned_confirmed_gone_registry_entries_count": pruned_confirmed_gone_registry_entries,
            "retained_ambiguous_registry_entries_count": retained_ambiguous_registry_entries,
            "terminated_owned_pids_count": terminated_pids,
            "remaining_owned_pids_count": remaining_pids,
            "final_quiescence_verified": final_quiescence_ok,
            "final_quiescence_remaining_pids": final_quiescence_remaining_pids,
            "final_quiescence_verified_at_ns": final_quiescence_verified_at_ns,
            "final_inventory_captured_at_ns": final_inventory_captured_at_ns,
            "scratch_dirs_remaining_count": scratch_dirs_remaining,
            "cleanup_timed_out": cleanup_timed_out,
            "worktree_removed": worktree_removed,
            "stability_seconds": stability_sec,
            "deadline_seconds": deadline_sec,
            "cleanup_duration_ms": round((time.monotonic() - cleanup_began) * 1000, 1),
            "status": status,
            "finished_utc": utc_now(),
        }
        try:
            write_file_at(
                ev_fd,
                "cleanup-status.json",
                json.dumps(doc, indent=2) + "\n",
                expected_canonical_path=canonical_ev,
            )
        except OSError as exc:
            sys.stderr.write(f"FAIL: anchored write of cleanup-status.json failed: {exc}\n")
            return 1
        return 0 if status == "PASS" else 1
    finally:
        close_all_handles()
        if anchor_fd is not None:
            os.close(anchor_fd)
        os.close(ev_fd)


def cmd_prepare_evidence_dir(evidence_root, repo_root, run_subdir):
    """Create and fd-verify a private, symlink-free, git-excluded evidence directory (P1-08)."""
    if not is_nonempty_str(run_subdir) or "/" in run_subdir or ".." in run_subdir or run_subdir.startswith("."):
        sys.stderr.write(f"FAIL: invalid run_subdir {run_subdir!r}\n")
        return 1
    abs_root = os.path.abspath(evidence_root)
    if any(ch.isspace() for ch in abs_root):
        sys.stderr.write(f"FAIL: evidence root must not contain whitespace: {abs_root!r}\n")
        return 1
    parent = os.path.dirname(abs_root)
    leaf = os.path.basename(abs_root)
    if not leaf:
        sys.stderr.write(f"FAIL: evidence root cannot be filesystem root: {abs_root}\n")
        return 1

    try:
        parent_fd, parent_chain = open_dir_nofollow_walk(parent)
    except OSError as exc:
        sys.stderr.write(f"FAIL: cannot walk evidence parent {parent} without symlinks: {exc}\n")
        return 1
    except ValueError as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1

    my_uid = os.getuid()
    root_fd = None
    run_fd = None
    created_leaf = False
    try:
        actual_parent = os.readlink(f"/proc/self/fd/{parent_fd}")
        candidate_root = os.path.join(actual_parent, leaf)
        real_repo = os.path.realpath(repo_root)
        if candidate_root == real_repo or candidate_root.startswith(real_repo + os.sep):
            ig_rc, _, _, ig_to = run_bounded(["git", "-C", real_repo, "check-ignore", "-q", candidate_root], timeout=15)
            if ig_to or ig_rc != 0:
                sys.stderr.write(f"FAIL: evidence root inside repository must be git-ignored: {candidate_root}\n")
                return 1
        try:
            os.mkdir(leaf, 0o700, dir_fd=parent_fd)
            created_leaf = True
        except FileExistsError:
            pass
        try:
            root_fd = os.open(leaf, DIR_OPEN_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            if created_leaf:
                try:
                    os.rmdir(leaf, dir_fd=parent_fd)
                except OSError:
                    pass
            sys.stderr.write(f"FAIL: evidence root is not a real directory or symlink rejected: {exc}\n")
            return 1
        actual_root = os.readlink(f"/proc/self/fd/{root_fd}")
        if actual_root != abs_root:
            if created_leaf:
                try:
                    os.rmdir(leaf, dir_fd=parent_fd)
                except OSError:
                    pass
            sys.stderr.write(f"FAIL: evidence root resolved path mismatch: {actual_root!r} != {abs_root!r}\n")
            return 1
        root_st = os.fstat(root_fd)
        if root_st.st_uid != my_uid:
            if created_leaf:
                try:
                    os.rmdir(leaf, dir_fd=parent_fd)
                except OSError:
                    pass
            sys.stderr.write(f"FAIL: evidence root owner uid={root_st.st_uid} != current uid={my_uid}\n")
            return 1
        if (root_st.st_mode & 0o077) != 0:
            if created_leaf:
                try:
                    os.rmdir(leaf, dir_fd=parent_fd)
                except OSError:
                    pass
            sys.stderr.write(f"FAIL: evidence root mode {oct(root_st.st_mode & 0o777)} is too permissive\n")
            return 1

        if actual_root == real_repo or actual_root.startswith(real_repo + os.sep):
            ig_rc, _, _, ig_to = run_bounded(["git", "-C", real_repo, "check-ignore", "-q", actual_root], timeout=15)
            if ig_to or ig_rc != 0:
                if created_leaf:
                    try:
                        os.rmdir(leaf, dir_fd=parent_fd)
                    except OSError:
                        pass
                sys.stderr.write(f"FAIL: evidence root inside repository must be git-ignored: {actual_root}\n")
                return 1

        os.mkdir(run_subdir, 0o700, dir_fd=root_fd)
        run_fd = os.open(run_subdir, DIR_OPEN_FLAGS, dir_fd=root_fd)
        canonical_path = os.path.join(actual_root, run_subdir)
        actual_run = os.readlink(f"/proc/self/fd/{run_fd}")
        if actual_run != canonical_path:
            sys.stderr.write(f"FAIL: evidence run dir resolved path mismatch: {actual_run!r} != {canonical_path!r}\n")
            return 1
        run_st = os.fstat(run_fd)
        if run_st.st_uid != my_uid or (run_st.st_mode & 0o077) != 0:
            sys.stderr.write("FAIL: created evidence run directory failed ownership/mode check\n")
            return 1

        subdirs = {}
        for sub in ("bin", "target", "scratch"):
            os.mkdir(sub, 0o700, dir_fd=run_fd)
            sub_fd = os.open(sub, DIR_OPEN_FLAGS, dir_fd=run_fd)
            try:
                sub_st = os.fstat(sub_fd)
                if sub_st.st_uid != my_uid or (sub_st.st_mode & 0o077) != 0:
                    sys.stderr.write(f"FAIL: created subdir {sub} failed ownership/mode check\n")
                    return 1
                subdirs[sub] = {"dev": sub_st.st_dev, "ino": sub_st.st_ino}
            finally:
                os.close(sub_fd)

        ancestor_chain = [
            *parent_chain,
            {"path": actual_root, "dev": root_st.st_dev, "ino": root_st.st_ino},
            {"path": canonical_path, "dev": run_st.st_dev, "ino": run_st.st_ino},
        ]
        ident = {
            "canonical_path": canonical_path,
            "root_path": actual_root,
            "dev": run_st.st_dev,
            "ino": run_st.st_ino,
            "root_dev": root_st.st_dev,
            "root_ino": root_st.st_ino,
            "uid": my_uid,
            "ancestor_chain": ancestor_chain,
            "subdirs": subdirs,
        }
        wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        id_fd = os.open("evidence-identity.json", wflags, 0o600, dir_fd=run_fd)
        try:
            payload = (json.dumps(ident, indent=2) + "\n").encode("utf-8")
            os.write(id_fd, payload)
            os.fsync(id_fd)
        finally:
            os.close(id_fd)
    except OSError as exc:
        sys.stderr.write(f"FAIL: cannot prepare secure evidence dir: {exc}\n")
        return 1
    finally:
        if run_fd is not None:
            os.close(run_fd)
        if root_fd is not None:
            os.close(root_fd)
        os.close(parent_fd)

    print(canonical_path)
    return 0


def parse_and_check_elf_transcripts(h_text, d_text, l_text):
    """Validate readelf -h/-d/-l transcripts strictly (Residual P1-07)."""
    if not is_nonempty_str(h_text) or not is_nonempty_str(d_text) or not is_nonempty_str(l_text):
        return False, "one or more readelf transcripts are empty", {}
    if "ELF64" not in h_text:
        return False, "ELF header does not confirm ELF64", {}
    if "Advanced Micro Devices X86-64" not in h_text:
        return False, "ELF header does not confirm x86-64 machine", {}
    type_match = re.search(r"^\s*Type:\s+(EXEC|DYN)\b", h_text, flags=re.M)
    if not type_match:
        return False, "ELF header Type must be EXEC or DYN", {}

    has_no_dyn = "There is no dynamic section in this file." in d_text
    has_dyn_sec = "Dynamic section at offset" in d_text
    if not (has_no_dyn or has_dyn_sec):
        return False, "readelf -d output missing dynamic section confirmation", {}
    needed_count = sum(1 for line in d_text.splitlines() if "(NEEDED)" in line)
    if needed_count != 0:
        return False, f"binary has {needed_count} dynamic NEEDED entries", {"needed_count": needed_count}

    has_phdr = "Program Headers:" in l_text or "Elf file type is" in l_text
    has_load = any(line.strip().startswith("LOAD ") for line in l_text.splitlines())
    if not (has_phdr and has_load):
        return False, "readelf -l output missing program headers or LOAD segment", {}
    interp_present = any(
        line.strip().startswith("INTERP ") or "Requesting program interpreter" in line
        for line in l_text.splitlines()
    )
    if interp_present:
        return False, "binary has a dynamic ELF INTERP program header", {"interp_present": True}

    return True, "", {
        "elf_class": "ELF64",
        "elf_machine": "Advanced Micro Devices X86-64",
        "elf_type": type_match.group(1),
        "needed_count": 0,
        "interp_present": False,
    }


def cmd_verify_elf(binary_path, out_h_path, out_d_path, out_l_path, out_json_path, evidence_dir=None):
    """Mandatory ELF static-linking verification (residual P1-07 hardening)."""
    ev_fd = None
    bin_fd = None
    canonical_ev = None
    ev_ident = None
    if evidence_dir:
        ev_fd, ev_ident, ev_err = open_verified_evidence_dir(evidence_dir, verify_subdirs=True)
        if ev_err:
            sys.stderr.write(f"FAIL: evidence directory identity check failed: {ev_err}\n")
            return 1
        canonical_ev = ev_ident["canonical_path"]

    def write_elf_out(out_path, text):
        abs_out = os.path.abspath(out_path)
        if ev_fd is not None and os.path.dirname(abs_out) == canonical_ev:
            write_file_at(ev_fd, os.path.basename(abs_out), text, expected_canonical_path=canonical_ev)
            return
        out_dir = os.path.dirname(abs_out)
        out_name = os.path.basename(abs_out)
        dfd, _ = open_dir_nofollow_walk(out_dir)
        try:
            write_file_at(dfd, out_name, text, expected_canonical_path=out_dir)
        finally:
            os.close(dfd)

    try:
        readelf = shutil.which("readelf")
        result = {
            "binary_path": str(binary_path),
            "binary_target": "x86_64-unknown-linux-musl",
            "binary_sha256": None,
            "readelf_path": readelf,
            "readelf_h_exit_code": None,
            "readelf_d_exit_code": None,
            "readelf_l_exit_code": None,
            "needed_count": None,
            "interp_present": None,
            "status": "FAIL",
            "error": None,
        }
        if not readelf:
            result["error"] = "readelf executable not found"
            write_elf_out(out_json_path, json.dumps(result, indent=2) + "\n")
            print(f"FAIL: {result['error']}")
            return 1

        abs_bin = os.path.abspath(binary_path)
        bin_target_arg = str(binary_path)
        readelf_cwd = None
        if ev_fd is not None and os.path.dirname(abs_bin) == os.path.join(canonical_ev, "bin"):
            bin_meta = (ev_ident.get("subdirs") or {}).get("bin")
            if not isinstance(bin_meta, dict):
                result["error"] = "evidence-identity.json missing bin metadata"
                write_elf_out(out_json_path, json.dumps(result, indent=2) + "\n")
                print(f"FAIL: {result['error']}")
                return 1
            bin_fd = os.open("bin", DIR_OPEN_FLAGS, dir_fd=ev_fd)
            bst = os.fstat(bin_fd)
            if bst.st_dev != bin_meta.get("dev") or bst.st_ino != bin_meta.get("ino"):
                result["error"] = "evidence bin dir identity mismatch"
                write_elf_out(out_json_path, json.dumps(result, indent=2) + "\n")
                print(f"FAIL: {result['error']}")
                return 1
            bin_name = os.path.basename(abs_bin)
            _validate_single_entry_name(bin_name)
            try:
                bf_fd = os.open(bin_name, _ARTIFACT_READ_FLAGS, dir_fd=bin_fd)
                try:
                    if not stat.S_ISREG(os.fstat(bf_fd).st_mode):
                        raise OSError(errno.EINVAL, f"not a regular file: {bin_name}")
                except Exception:
                    os.close(bf_fd)
                    raise
            except OSError as exc:
                result["error"] = f"binary not found or invalid in bin/: {exc}"
                write_elf_out(out_json_path, json.dumps(result, indent=2) + "\n")
                print(f"FAIL: {result['error']}")
                return 1
            try:
                h = hashlib.sha256()
                with os.fdopen(bf_fd, "rb") as fh:
                    bf_fd = None
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        h.update(chunk)
                result["binary_sha256"] = h.hexdigest()
            finally:
                if bf_fd is not None:
                    os.close(bf_fd)
            bin_target_arg = bin_name
            readelf_cwd = bin_fd
        else:
            if not pathlib.Path(binary_path).is_file():
                result["error"] = f"binary not found: {binary_path}"
                write_elf_out(out_json_path, json.dumps(result, indent=2) + "\n")
                print(f"FAIL: {result['error']}")
                return 1
            result["binary_sha256"] = sha256_file(binary_path)

        transcripts = {}
        orig_cwd = None
        if readelf_cwd is not None:
            orig_cwd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | _CLOEXEC)
        try:
            if readelf_cwd is not None:
                os.fchdir(readelf_cwd)
            for flag, out_path, key in (
                ("-h", out_h_path, "readelf_h_exit_code"),
                ("-d", out_d_path, "readelf_d_exit_code"),
                ("-l", out_l_path, "readelf_l_exit_code"),
            ):
                rc, out, err, timed_out = run_bounded([readelf, flag, bin_target_arg], timeout=30)
                write_elf_out(out_path, out + (f"\n[stderr]\n{err}" if err else ""))
                result[key] = rc
                if timed_out or rc != 0:
                    result["error"] = f"readelf {flag} failed (exit={rc}, timed_out={timed_out})"
                    write_elf_out(out_json_path, json.dumps(result, indent=2) + "\n")
                    print(f"FAIL: {result['error']}")
                    return 1
                transcripts[flag] = out
        finally:
            if orig_cwd is not None:
                try:
                    os.fchdir(orig_cwd)
                finally:
                    os.close(orig_cwd)

        ok, err_msg, meta = parse_and_check_elf_transcripts(transcripts["-h"], transcripts["-d"], transcripts["-l"])
        result.update(meta)
        if not ok:
            result["error"] = err_msg
        else:
            result["status"] = "PASS"
        write_elf_out(out_json_path, json.dumps(result, indent=2) + "\n")
        if result["status"] != "PASS":
            print(f"FAIL: {result['error']}")
            return 1
        print(f"PASS: static musl ELF verified (ELF64 x86-64 {meta['elf_type']}, needed_count=0, interp_present=False, sha256={result['binary_sha256']})")
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"FAIL: verify-elf anchored I/O failed: {exc}\n")
        return 1
    finally:
        if bin_fd is not None:
            os.close(bin_fd)
        if ev_fd is not None:
            os.close(ev_fd)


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
            for line in raw.splitlines(keepends=True):
                if not line.endswith("\n") or not line.strip():
                    continue
                try:
                    ev = _json_loads_strict(line)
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


def check_microvm(path, reader=None):
    d, err = load_json_result(path, reader=reader)
    if err:
        return err
    expected = {
        "separate_guest_kernels",
        "isolated_scratch_space",
        "no_direct_network",
        "cancellation_tears_down_worker",
        "stalled_worker_outlives_crash",
        "restart_removes_leftovers",
        "works_after_restart",
        "clean_shutdown",
        "scratch_cleaned",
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
    return 0, f"PASS: microvm (9/9) validated in {path}"


def check_google_worker(path, reader=None):
    d, err = load_json_result(path, reader=reader)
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
        "scratch_cleaned",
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
    if d.get("peak_worker_memory_scope") != "podman_state_pid_vmhwm_not_complete_microvm_cgroup_rss":
        return 2, f"PARTIAL: missing or invalid peak_worker_memory_scope in {path}"
    mem = d.get("peak_worker_memory_bytes")
    if not isinstance(mem, list) or len(mem) != 2 or any(not is_valid_int(x, 1) for x in mem):
        return 2, f"PARTIAL: missing or invalid peak_worker_memory_bytes in {path}: {mem}"
    for key in ("first_response_ms", "next_response_ms"):
        vals = d.get(key)
        if not isinstance(vals, list) or len(vals) != 2 or any(not is_valid_int(x, 0) for x in vals):
            return 2, f"PARTIAL: missing or invalid {key} in {path}: {vals}"
    return 0, f"PASS: google-worker (8/8) peak_worker_memory_bytes={mem}"


def check_native(path, expected_accounts, reader=None):
    d, err = load_json_result(path, reader=reader)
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
        "scratch_cleaned",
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
    if d.get("peak_worker_memory_scope") != "podman_state_pid_vmhwm_not_complete_microvm_cgroup_rss":
        return 2, f"PARTIAL: missing or invalid peak_worker_memory_scope in {path}"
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
        f"PASS: native-{expected_accounts} (25/25) "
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
    expected_executable_path=None,
    reader=None,
):
    d, err = load_json_result(path, reader=reader)
    if err:
        return err
    required_top = [
        "commit",
        "uncommitted_changes",
        "toolchain",
        "platform",
        "kernel",
        "machine",
        "logical_cpus",
        "memory_total_bytes",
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
        "cycles_completed",
        "workers_started",
        "workers_started_by_workspace",
        "worker_start_ms_max",
        "cold_call_ms_max",
        "provider_connections",
        "scratch_cleaned",
    ]
    missing = [k for k in required_top if k not in d or d[k] is None]
    if missing:
        return 2, f"PARTIAL: missing mandatory resource measurements in {path}: {missing}"

    for key in ("toolchain", "platform", "kernel", "machine", "podman", "executable_path", "discovery_finished_utc"):
        if not is_nonempty_str(d[key]):
            return 2, f"PARTIAL: empty or invalid provenance field {key}={d[key]!r} in {path}"
    if not RUSTC_VER_RE.search(d["toolchain"]):
        return 1, f"FAIL: invalid toolchain string {d['toolchain']!r} in {path}"
    if not RFC3339_UTC_RE.match(d["discovery_finished_utc"]):
        return 1, f"FAIL: invalid discovery_finished_utc {d['discovery_finished_utc']!r} in {path}"
    if expected_executable_path and d["executable_path"] != expected_executable_path:
        return 1, f"FAIL: executable_path={d['executable_path']!r} != expected {expected_executable_path!r} in {path}"
    if not is_valid_int(d["logical_cpus"], 1):
        return 1, f"FAIL: invalid logical_cpus={d['logical_cpus']!r} in {path}"
    if not is_valid_int(d["memory_total_bytes"], MIN_MEMORY_TOTAL_BYTES):
        return 1, f"FAIL: invalid memory_total_bytes={d['memory_total_bytes']!r} in {path}"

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
    if d["scratch_cleaned"] is not True:
        return 1, f"FAIL: scratch_cleaned={d['scratch_cleaned']} is not True in {path}"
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
    if not is_valid_int(d["cycles_completed"], 100) or d["cycles_completed"] != d["cycles"]:
        return 1, f"FAIL: cycles_completed={d['cycles_completed']} != cycles={d['cycles']} in {path}"
    if not is_valid_int(d["workers_started"], 2 * d["cycles"]):
        return 1, f"FAIL: workers_started={d['workers_started']} < 2 * cycles ({2 * d['cycles']}) in {path}"
    by_ws = d["workers_started_by_workspace"]
    if (
        not isinstance(by_ws, dict)
        or set(by_ws.keys()) != {"alpha", "beta"}
        or not is_valid_int(by_ws["alpha"], d["cycles"])
        or not is_valid_int(by_ws["beta"], d["cycles"])
        or by_ws["alpha"] + by_ws["beta"] != d["workers_started"]
    ):
        return 1, f"FAIL: invalid workers_started_by_workspace={by_ws!r} in {path}"
    if not is_valid_int(d["worker_start_ms_max"], 0) or not is_valid_number(d["cold_call_ms_max"], 0.0):
        return 2, f"PARTIAL: invalid startup/call timing in {path}: start={d['worker_start_ms_max']} call={d['cold_call_ms_max']}"
    if expected_workload == "synthetic-mock":
        if not is_valid_int(d["provider_connections"], 0) or d["provider_connections"] != 0:
            return 1, f"FAIL: synthetic provider_connections={d['provider_connections']} != 0 in {path}"
    elif expected_workload in ("native-mock-relay", "managed-mock-tls"):
        if not is_valid_int(d["provider_connections"], 2 * d["cycles"]):
            return 1, f"FAIL: provider_connections={d['provider_connections']} < {2 * d['cycles']} in {path}"

    required_sample_fields = (
        "settle_started_ns",
        "settle_finished_ns",
        "settle_elapsed_seconds",
        "window_started_ns",
        "window_finished_ns",
        "sample_timestamps_ns",
        "sample_count",
        "elapsed_seconds",
        "cpu_delta_seconds",
        "host_cpu_busy_percent",
        "peak_rss_bytes",
        "cpu_percent_of_one_core",
        "within_budget",
    )
    for phase in ("cold", "after_cycles"):
        s = d[phase]
        if not isinstance(s, dict):
            return 2, f"PARTIAL: invalid {phase} object in {path}"
        for field in required_sample_fields:
            if field not in s or s[field] is None:
                return 2, f"PARTIAL: missing {phase}.{field} in {path}"
        if not is_valid_int(s["settle_started_ns"], 1) or not is_valid_int(
            s["settle_finished_ns"], s["settle_started_ns"] + 1
        ):
            return 1, f"FAIL: invalid {phase} settle timestamps in {path}"
        if not is_valid_number(s["settle_elapsed_seconds"], 28.5) or s["settle_elapsed_seconds"] > 90.0:
            return 1, f"FAIL: {phase}.settle_elapsed_seconds={s['settle_elapsed_seconds']} outside [28.5, 90] in {path}"
        settle_wall_sec = (s["settle_finished_ns"] - s["settle_started_ns"]) / 1e9
        if settle_wall_sec < 28.5 or settle_wall_sec > 90.0:
            return 1, f"FAIL: {phase} settle wall-clock duration {settle_wall_sec:.3f}s outside [28.5, 90] in {path}"
        if abs(settle_wall_sec - s["settle_elapsed_seconds"]) > 2.0:
            return (
                1,
                f"FAIL: {phase} settle wall-clock {settle_wall_sec:.3f}s inconsistent with settle_elapsed_seconds={s['settle_elapsed_seconds']} in {path}",
            )
        if not is_valid_int(s["window_started_ns"], 1) or not is_valid_int(s["window_finished_ns"], s["window_started_ns"] + 1):
            return 1, f"FAIL: invalid {phase} window timestamps in {path}"
        if s["settle_finished_ns"] > s["window_started_ns"]:
            return 1, f"FAIL: {phase}.settle_finished_ns > {phase}.window_started_ns in {path}"
        if not is_valid_int(s["sample_count"], 180) or s["sample_count"] != d["sample_seconds"]:
            return 1, f"FAIL: {phase}.sample_count={s['sample_count']} != sample_seconds={d['sample_seconds']} in {path}"
        if not is_valid_number(s["elapsed_seconds"], 171.0) or s["elapsed_seconds"] > 270.0:
            return 1, f"FAIL: {phase}.elapsed_seconds={s['elapsed_seconds']} outside [171, 270] in {path}"
        window_wall_sec = (s["window_finished_ns"] - s["window_started_ns"]) / 1e9
        if window_wall_sec < 171.0 or window_wall_sec > 270.0:
            return 1, f"FAIL: {phase} window wall-clock duration {window_wall_sec:.3f}s outside [171, 270] in {path}"
        if abs(window_wall_sec - s["elapsed_seconds"]) > 5.0:
            return (
                1,
                f"FAIL: {phase} window wall-clock {window_wall_sec:.3f}s inconsistent with elapsed_seconds={s['elapsed_seconds']} in {path}",
            )
        ts_list = s["sample_timestamps_ns"]
        if not isinstance(ts_list, list) or len(ts_list) != s["sample_count"] or len(ts_list) != d["sample_seconds"]:
            return 1, f"FAIL: {phase}.sample_timestamps_ns length mismatch in {path}"
        for idx, t in enumerate(ts_list):
            if not is_valid_int(t, 1):
                return 1, f"FAIL: invalid {phase}.sample_timestamps_ns[{idx}]={t!r} in {path}"
            if t < s["window_started_ns"] or t > s["window_finished_ns"]:
                return 1, f"FAIL: {phase}.sample_timestamps_ns[{idx}] outside sample window in {path}"
            if idx > 0:
                if t <= ts_list[idx - 1]:
                    return 1, f"FAIL: {phase}.sample_timestamps_ns not strictly increasing at {idx} in {path}"
                if (t - ts_list[idx - 1]) / 1e9 > 15.0:
                    return 1, f"FAIL: {phase}.sample_timestamps_ns gap > 15.0s at {idx} in {path}"
        sample_span_sec = (ts_list[-1] - ts_list[0]) / 1e9
        if sample_span_sec < 165.0:
            return 1, f"FAIL: {phase}.sample_timestamps_ns span {sample_span_sec:.3f}s < 165.0s in {path}"
        if not is_valid_number(s["cpu_delta_seconds"], 0.0):
            return 1, f"FAIL: invalid {phase}.cpu_delta_seconds={s['cpu_delta_seconds']} in {path}"
        if not is_valid_number(s["host_cpu_busy_percent"], 0.0) or s["host_cpu_busy_percent"] > 100.0:
            return 1, f"FAIL: invalid {phase}.host_cpu_busy_percent={s['host_cpu_busy_percent']} in {path}"
        if not is_valid_int(s["peak_rss_bytes"], 1):
            return 1, f"FAIL: invalid {phase}.peak_rss_bytes={s['peak_rss_bytes']} in {path}"
        if not is_valid_number(s["cpu_percent_of_one_core"], 0.0):
            return 1, f"FAIL: invalid {phase}.cpu_percent_of_one_core={s['cpu_percent_of_one_core']} in {path}"
        expected_cpu_pct = 100.0 * s["cpu_delta_seconds"] / s["elapsed_seconds"]
        if abs(s["cpu_percent_of_one_core"] - expected_cpu_pct) > 0.05:
            return 1, f"FAIL: {phase}.cpu_percent_of_one_core={s['cpu_percent_of_one_core']} inconsistent with cpu_delta/elapsed ({expected_cpu_pct:.4f}) in {path}"
        if s["peak_rss_bytes"] >= MAX_IDLE_RSS_BYTES:
            return 1, f"FAIL: {phase}.peak_rss_bytes={s['peak_rss_bytes']} >= 20 MiB in {path}"
        if s["cpu_percent_of_one_core"] >= MAX_IDLE_CPU_PERCENT:
            return 1, f"FAIL: {phase}.cpu_percent_of_one_core={s['cpu_percent_of_one_core']}% >= 0.5% in {path}"
        if s["within_budget"] is not True:
            return 1, f"FAIL: {phase}.within_budget={s['within_budget']} is not True in {path}"

    if not (
        d["cold"]["window_finished_ns"] <= d["discovery_started_ns"]
        and d["discovery_finished_ns"] < d["after_cycles"]["settle_started_ns"]
    ):
        return 1, f"FAIL: non-monotonic resource windows (cold -> discovery -> after_cycles.settle -> after_cycles) in {path}"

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


def _validate_ordered_lifecycle(label, evs, expected_image=None):
    """Require exactly one ordered create -> start -> remove sequence with zero pre-create/post-remove/unknown events."""
    creates = []
    starts = []
    removes = []
    prev_ts = None
    create_ts = None
    remove_ts = None
    for seq, st, ts_ns, exact, ev_img in evs:
        if st not in ("create", "start", "remove") and st not in ANCILLARY_CONTAINER_STATUSES:
            return False, f"{label} emitted unexpected event status {st!r}", None, None
        if expected_image and ev_img is not None and ev_img != expected_image:
            return False, f"{label} event image mismatch {ev_img} != {expected_image}", None, None
        if ts_ns is not None and exact:
            if prev_ts is not None and ts_ns < prev_ts:
                return False, f"{label} event timestamps moved backwards ({ts_ns} < {prev_ts})", None, None
            prev_ts = ts_ns
        if st == "create":
            creates.append(seq)
            create_ts = (ts_ns, exact)
        elif st == "start":
            starts.append(seq)
        elif st == "remove":
            removes.append(seq)
            remove_ts = (ts_ns, exact)
    if len(creates) != 1 or len(starts) != 1 or len(removes) != 1:
        return False, f"{label} requires exact create=1 start=1 remove=1 (got create={len(creates)} start={len(starts)} remove={len(removes)})", None, None
    c_seq, s_seq, r_seq = creates[0], starts[0], removes[0]
    if not (c_seq < s_seq < r_seq):
        return False, f"{label} lifecycle out of order (create_seq={c_seq}, start_seq={s_seq}, remove_seq={r_seq})", None, None
    for seq, st, _, _, _ in evs:
        if seq < c_seq or seq > r_seq:
            return False, f"{label} emitted event {st!r} at seq={seq} outside [{c_seq}, {r_seq}]", None, None
    return True, (c_seq, s_seq, r_seq), create_ts, remove_ts


def _ranges_overlap(a_start, a_end, b_start, b_end):
    return a_start <= b_end and b_start <= a_end


def check_workers(registry_path, events_path, plan_or_path, evidence_dir, reader=None):
    if isinstance(plan_or_path, dict):
        exp = plan_or_path
    else:
        exp, err = load_json_result(plan_or_path, reader=reader)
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
        or len(probe_cids) != 2
        or any(not is_hex(c, 64) for c in probe_cids)
        or probe_cids[0] == probe_cids[1]
        or not isinstance(gates, dict)
        or not gates
        or (allowed_instances & probe_instances)
    ):
        return 2, "PARTIAL: invalid gate expectations schema for worker reconciliation"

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

    reg_records, err = load_jsonl_strict(registry_path, reader=reader)
    if err:
        return err
    ev_records, err = load_jsonl_strict(events_path, reader=reader)
    if err:
        return err

    traced_by_cid = {}
    for idx, rec in enumerate(reg_records, 1):
        action = rec.get("action")
        if action in ("create_failed", "inspect_failed"):
            return 1, f"FAIL: worker registry recorded {action} at record {idx}: {rec}"
        if action != "created":
            return 1, f"FAIL: unexpected worker registry action {action!r} at record {idx}"
        required = ("container_id", "image_id", "oci_runtime", "instance", "workspace", "gate", "repetition", "create_started_ns", "ts_ns")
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
        if not is_valid_int(rec["create_started_ns"], 1) or not is_valid_int(rec["ts_ns"], rec["create_started_ns"]):
            return 1, f"FAIL: worker {cid} has invalid create_started_ns/ts_ns"
        g_key = (str(rec["gate"]), str(rec["repetition"]))
        if g_key not in by_gate_rep:
            return 1, f"FAIL: worker {cid} has invalid gate/repetition {g_key}"
        gate_name, spec = by_gate_rep[g_key]
        if inst != spec["instance"]:
            return 1, f"FAIL: worker {cid} instance {inst!r} != expected {spec['instance']!r} for {gate_name}"
        if img != normalize_image_id(spec["image_id"]):
            return 1, f"FAIL: worker {cid} image {img} != pinned {spec['image_id']} for {gate_name}"
        allowed_ws = spec.get("allowed_workspaces")
        if allowed_ws and rec["workspace"] not in allowed_ws:
            return 1, f"FAIL: worker {cid} unexpected workspace {rec['workspace']!r} for {gate_name}"
        traced_by_cid[cid] = {**rec, "image_id": img, "gate_name": gate_name}

    if not traced_by_cid:
        return 2, f"PARTIAL: no worker creation records captured in {registry_path}"

    traced_cids = set(traced_by_cid.keys())
    probe_cid_set = set(probe_cids)

    qual_events = {}
    probe_events = {}

    for seq, ev in enumerate(ev_records, 1):
        if not ev:
            return 1, f"FAIL: empty event object at line {seq} in {events_path}"
        ev_type = ev.get("Type")
        if "Type" in ev:
            if not is_nonempty_str(ev_type):
                return 1, f"FAIL: invalid Type field at event {seq}: {ev}"
            if ev_type != "container":
                if ev_type in PERMITTED_NON_CONTAINER_EVENT_TYPES:
                    continue
                return 1, f"FAIL: unexpected event Type {ev_type!r} at event {seq}"
        cid, attrs = parse_event_cid_and_attrs(ev)
        inst = attrs.get("io.workspaces-mcp.instance")
        ws = attrs.get("io.workspaces-mcp.workspace")
        status = parse_event_status(ev)
        if not is_nonempty_str(status):
            return 1, f"FAIL: event {seq} missing Status/Action: {ev}"
        ts_ns, exact = parse_event_ts_ns(ev)
        ev_img = normalize_image_id(ev.get("Image") or "") if ev.get("Image") else None

        # Resolve known container IDs FIRST before trusting labels.
        if cid in traced_cids:
            rec = traced_by_cid[cid]
            if inst is not None and inst != rec["instance"]:
                return 1, f"FAIL: conflicting instance label {inst!r} != {rec['instance']!r} for known worker {cid} at event {seq}"
            if ws is not None and ws != rec["workspace"]:
                return 1, f"FAIL: conflicting workspace label {ws!r} != {rec['workspace']!r} for known worker {cid} at event {seq}"
            qual_events.setdefault(cid, []).append((seq, status, ts_ns, exact, ev_img))
            continue
        if cid in probe_cid_set:
            if inst is not None and inst not in probe_instances:
                return 1, f"FAIL: conflicting instance label {inst!r} for probe container {cid} at event {seq}"
            probe_events.setdefault(cid, []).append((seq, status, ts_ns, exact, ev_img))
            continue

        # Unknown container ID: classify by run-owned instance labels (must reject unmatched/invalid!).
        if inst in probe_instances:
            if not is_hex(cid, 64):
                return 1, f"FAIL: probe event {seq} missing valid 64-hex container ID: {ev}"
            return 1, f"FAIL: unexpected probe container ID {cid} at event {seq}"
        if inst in allowed_instances:
            if not is_hex(cid, 64):
                return 1, f"FAIL: qualification event {seq} missing valid 64-hex container ID: {ev}"
            return 1, f"FAIL: unmatched event container ID {cid} for run instance {inst!r} without trace record"
        # Foreign unrelated container event: ignore only if it carries a distinct non-run instance or non-matching ID.
        if not is_hex(cid, 64):
            return 1, f"FAIL: malformed event {seq} missing valid 64-hex container ID: {ev}"

    # Validate probe & completion barriers in strict order and confirm bracketing.
    probe_cid, barrier_cid = probe_cids[0], probe_cids[1]
    p_ok, p_info, _, _ = _validate_ordered_lifecycle(f"probe {probe_cid}", probe_events.get(probe_cid, []))
    if not p_ok:
        return 1, f"FAIL: {p_info}"
    b_ok, b_info, _, _ = _validate_ordered_lifecycle(f"barrier {barrier_cid}", probe_events.get(barrier_cid, []))
    if not b_ok:
        return 1, f"FAIL: {b_info}"
    probe_remove_seq = p_info[2]
    barrier_create_seq = b_info[0]

    min_worker_create_seq = None
    max_worker_remove_seq = None
    worker_lifespans = {}

    missing_events = sorted(traced_cids - set(qual_events.keys()))
    if missing_events:
        return 1, f"FAIL: traced workers missing lifecycle events: {missing_events}"

    for cid in sorted(traced_cids):
        rec = traced_by_cid[cid]
        ok, info, create_ts, remove_ts = _validate_ordered_lifecycle(
            f"worker {cid}", qual_events[cid], expected_image=rec["image_id"]
        )
        if not ok:
            return 1, f"FAIL: {info}"
        c_seq, _, r_seq = info
        min_worker_create_seq = c_seq if min_worker_create_seq is None else min(min_worker_create_seq, c_seq)
        max_worker_remove_seq = r_seq if max_worker_remove_seq is None else max(max_worker_remove_seq, r_seq)
        worker_lifespans[cid] = (create_ts, remove_ts)

    if not (probe_remove_seq < min_worker_create_seq and max_worker_remove_seq < barrier_create_seq):
        return 1, (
            f"FAIL: observer barriers do not bracket workers "
            f"(probe_remove_seq={probe_remove_seq}, min_worker_create_seq={min_worker_create_seq}, "
            f"max_worker_remove_seq={max_worker_remove_seq}, barrier_create_seq={barrier_create_seq})"
        )

    ev_root = pathlib.Path(evidence_dir)
    for gate_name, spec in gates.items():
        gate_cids = [cid for cid, rec in traced_by_cid.items() if rec["gate_name"] == gate_name]
        if len(gate_cids) < spec["min_workers"]:
            return 1, f"FAIL: gate {gate_name} traced {len(gate_cids)} workers < required {spec['min_workers']}"
        rep_rel = spec.get("resource_report")
        if rep_rel:
            if reader is not None:
                rep_data, r_err = load_json_result(rep_rel, reader=reader)
            else:
                rep_data, r_err = load_json_result(ev_root / rep_rel)
            if r_err:
                return r_err
            claimed = rep_data.get("workers_started")
            if not is_valid_int(claimed, 1) or len(gate_cids) != claimed:
                return 1, f"FAIL: gate {gate_name} traced {len(gate_cids)} workers != report workers_started={claimed}"
            by_ws = rep_data.get("workers_started_by_workspace")
            traced_ws = {"alpha": 0, "beta": 0}
            for cid in gate_cids:
                ws = traced_by_cid[cid]["workspace"]
                if ws not in traced_ws:
                    return 1, f"FAIL: gate {gate_name} worker {cid} unexpected workspace {ws!r}"
                traced_ws[ws] += 1
            if not isinstance(by_ws, dict) or traced_ws != by_ws:
                return 1, f"FAIL: gate {gate_name} traced workspace counts {traced_ws} != report {by_ws}"
            try:
                windows = [
                    ("cold_settle", rep_data["cold"]["settle_started_ns"], rep_data["cold"]["settle_finished_ns"]),
                    ("cold", rep_data["cold"]["window_started_ns"], rep_data["cold"]["window_finished_ns"]),
                    ("discovery", rep_data["discovery_started_ns"], rep_data["discovery_finished_ns"]),
                    ("after_cycles_settle", rep_data["after_cycles"]["settle_started_ns"], rep_data["after_cycles"]["settle_finished_ns"]),
                    ("after_cycles", rep_data["after_cycles"]["window_started_ns"], rep_data["after_cycles"]["window_finished_ns"]),
                ]
            except (KeyError, TypeError):
                return 2, f"PARTIAL: gate {gate_name} missing idle/settle/discovery window timestamps"
            for wname, ws_ns, we_ns in windows:
                if not is_valid_int(ws_ns, 1) or not is_valid_int(we_ns, ws_ns):
                    return 2, f"PARTIAL: gate {gate_name} invalid {wname} window timestamps"
            for cid in gate_cids:
                c_ts, r_ts = worker_lifespans[cid]
                if c_ts is None or not c_ts[1] or r_ts is None or not r_ts[1]:
                    return 2, f"PARTIAL: gate {gate_name} worker {cid} missing exact nanosecond create/remove event timestamps"
                w_start = min(traced_by_cid[cid]["create_started_ns"], c_ts[0])
                w_end = r_ts[0]
                if w_end < w_start:
                    return 1, f"FAIL: gate {gate_name} worker {cid} remove timestamp precedes create timestamp"
                for wname, ws_ns, we_ns in windows:
                    if _ranges_overlap(w_start, w_end, ws_ns, we_ns):
                        return 1, f"FAIL: gate {gate_name} worker {cid} lifespan [{w_start},{w_end}] overlapped {wname} window [{ws_ns},{we_ns}]"

    return (
        0,
        f"PASS: verified {len(traced_cids)} worker lifecycles (ordered create->start->remove) "
        f"under runtime={expected_runtime}, bracketed by probe/barrier",
    )


def _check_inventory(path, label, forbidden_instances=None, forbidden_cids=None, text_override=None, reader=None):
    if text_override is not None:
        text = text_override
    elif reader is not None:
        text = reader.read_text(path)
        if text is None:
            return 2, f"PARTIAL: missing {label} ({path})"
    else:
        p = pathlib.Path(path)
        if not p.exists():
            return 2, f"PARTIAL: missing {label} ({path})"
        text = p.read_text()
    rc, msg, _ = reconcile_inventory_strict(
        text,
        label,
        forbidden_instances=forbidden_instances,
        forbidden_cids=forbidden_cids,
    )
    return rc, msg


def _check_pass_marker(path, label, reader=None):
    text = _read_evidence_or_path(path, reader)
    if text is None:
        return 2, f"PARTIAL: missing {label} ({path})"
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("PASS:"):
        first = lines[0] if lines else "empty"
        return 1, f"FAIL: {label} non-PASS: {first}"
    for ln in lines:
        if ln.startswith("FAIL:") or ln.startswith("PARTIAL:"):
            return 1, f"FAIL: {label} contains contradictory marker: {ln}"
    return 0, ""


def _check_exit_zero(path, label, reader=None):
    text = _read_evidence_or_path(path, reader)
    if text is None:
        return 2, f"PARTIAL: missing {label} ({path})"
    text = text.strip()
    if text != "0":
        return 1, f"FAIL: {label} exited {text!r}"
    return 0, ""


def _parse_args_tokens(path, reader=None):
    text = _read_evidence_or_path(path, reader)
    if text is None:
        return None
    text = text.strip()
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


def _verify_image_inspect(path, expected_id, target_sha, run_id, label, reader=None):
    if reader is not None:
        try:
            raw = reader.read_text(path)
        except OSError as exc:
            return 1, f"FAIL: unsafe {label}: {exc}"
        if raw is None:
            return 1, f"FAIL: missing {label}"
    else:
        raw = None
    obj_raw, err = load_json_result(path, reader=reader)
    if err:
        # Podman image inspect may emit a 1-element JSON array.
        try:
            parsed = _json_loads_strict(raw if raw is not None else pathlib.Path(path).read_text())
        except Exception as exc:
            return 1, f"FAIL: invalid {label}: {exc}"
        if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], dict):
            obj = parsed[0]
        else:
            return err
    else:
        obj = obj_raw
    got_id = normalize_image_id(obj.get("Id"))
    labels = ((obj.get("Config") or {}).get("Labels")) if isinstance(obj.get("Config"), dict) else {}
    if not isinstance(labels, dict):
        labels = {}
    if got_id != expected_id:
        return 1, f"FAIL: {label} Id {got_id!r} != {expected_id!r}"
    if labels.get("io.workspaces-mcp.commit") != target_sha:
        return 1, f"FAIL: {label} commit label != {target_sha}"
    if labels.get("io.workspaces-mcp.run") != run_id:
        return 1, f"FAIL: {label} run label != {run_id}"
    return 0, ""


def _validate_cmd_gate_args(gate, args_tokens, target_sha, run_id, img_prov, bin_meta):
    if gate in EXPECTED_CMD_EXACT_ARGS:
        expected = EXPECTED_CMD_EXACT_ARGS[gate]
        if args_tokens != expected:
            return 1, f"FAIL: {gate}.args.txt tokens {args_tokens!r} != expected {expected!r}"
        if gate == "g1-build" and bin_meta.get("build_command") != " ".join(args_tokens):
            return 1, f"FAIL: g1-binary-metadata.json build_command {bin_meta.get('build_command')!r} != {(' '.join(args_tokens))!r}"
        return 0, ""
    if gate == "g2-build-mock-image":
        if (
            len(args_tokens) != 14
            or os.path.basename(args_tokens[0]) != "podman"
            or args_tokens[1:4] != ["build", "--pull=never", "--iidfile"]
            or not args_tokens[4].endswith("/.mock-image.iid")
            or args_tokens[5:] != [
                "--label", f"io.workspaces-mcp.commit={target_sha}",
                "--label", f"io.workspaces-mcp.run={run_id}",
                "-t", img_prov["mock_image_tag"],
                "-f", "examples/Containerfile", ".",
            ]
        ):
            return 1, f"FAIL: {gate}.args.txt tokens {args_tokens!r} do not match canonical mock image build"
        return 0, ""
    if gate == "g4-build-google-image":
        if (
            len(args_tokens) != 13
            or os.path.basename(args_tokens[0]) != "podman"
            or args_tokens[1:3] != ["build", "--iidfile"]
            or not args_tokens[3].endswith("/.google-image.iid")
            or args_tokens[4:] != [
                "--label", f"io.workspaces-mcp.commit={target_sha}",
                "--label", f"io.workspaces-mcp.run={run_id}",
                "-t", img_prov["google_image_tag"],
                "-f", "workers/google-workspace/Containerfile", ".",
            ]
        ):
            return 1, f"FAIL: {gate}.args.txt tokens {args_tokens!r} do not match canonical google image build"
        return 0, ""
    return 1, f"FAIL: unknown command gate {gate!r}"


# Test-only seam: tests may set this to a callable(stage, ev_fd, bin_fd) to inject
# deterministic mid-manifest races (ancestor / bin/ replacement). Never read from
# env or CLI; defaults to None in production.
_CHECK_MANIFEST_RACE_HOOK = None

_EVIDENCE_READ_FLAGS = _ARTIFACT_READ_FLAGS


class _AnchoredEvidence:
    """Reads evidence artifacts only through the verified ev_fd / bin_fd anchors.

    Names are single entries in evidence_dir or "bin/<entry>". Every open uses
    O_NOFOLLOW + fstat S_ISREG. Returns None only when the entry is genuinely
    absent; symlinks, non-regular files and unreadable entries raise OSError.
    """

    def __init__(self, ev_fd, bin_fd, canonical_ev, bin_ident, ident):
        self.ev_fd = ev_fd
        self.bin_fd = bin_fd
        self.canonical_ev = canonical_ev
        self.bin_ident = bin_ident
        self.ident = ident

    def _resolve(self, name):
        name = str(name)
        if name.startswith("bin/"):
            leaf = name[4:]
            _validate_single_entry_name(leaf)
            return self.bin_fd, leaf
        _validate_single_entry_name(name)
        return self.ev_fd, name

    def open_regular(self, name):
        dir_fd, leaf = self._resolve(name)
        fd = os.open(leaf, _EVIDENCE_READ_FLAGS, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"evidence entry is not a regular file: {name}")
            return fd, st
        except Exception:
            os.close(fd)
            raise

    def read_text(self, name):
        try:
            fd, st = self.open_regular(name)
        except FileNotFoundError:
            return None
        try:
            chunks = []
            off = 0
            while True:
                chunk = os.pread(fd, 65536, off)
                if not chunk:
                    break
                chunks.append(chunk)
                off += len(chunk)
        finally:
            os.close(fd)
        try:
            return b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OSError(errno.EINVAL, f"evidence entry is not UTF-8 text: {name}: {exc}")

    def exists(self, name):
        try:
            fd, _ = self.open_regular(name)
        except FileNotFoundError:
            return False
        os.close(fd)
        return True

    def verify(self, stage):
        if os.readlink(f"/proc/self/fd/{self.ev_fd}") != self.canonical_ev:
            raise OSError(errno.ESTALE, f"evidence dir moved during manifest ({stage})")
        ev_st = os.fstat(self.ev_fd)
        if ev_st.st_dev != self.ident.get("dev") or ev_st.st_ino != self.ident.get("ino"):
            raise OSError(errno.ESTALE, f"evidence dir identity mismatch during manifest ({stage})")
        if os.readlink(f"/proc/self/fd/{self.bin_fd}") != os.path.join(self.canonical_ev, "bin"):
            raise OSError(errno.ESTALE, f"evidence bin dir moved during manifest ({stage})")
        bst = os.fstat(self.bin_fd)
        if bst.st_dev != self.bin_ident.get("dev") or bst.st_ino != self.bin_ident.get("ino"):
            raise OSError(errno.ESTALE, f"evidence bin dir identity mismatch during manifest ({stage})")
        # Re-walk the canonical path symlink-free and require the same directory and ancestor chain.
        walk_fd, chain = open_dir_nofollow_walk(self.canonical_ev)
        try:
            wst = os.fstat(walk_fd)
            if (wst.st_dev, wst.st_ino) != (ev_st.st_dev, ev_st.st_ino):
                raise OSError(errno.ESTALE, f"evidence path no longer resolves to anchored dir ({stage})")
            if chain != self.ident.get("ancestor_chain"):
                raise OSError(errno.ESTALE, f"evidence ancestor chain changed during manifest ({stage})")
            try:
                cur_bin = os.open("bin", DIR_OPEN_FLAGS, dir_fd=walk_fd)
            except OSError as exc:
                raise OSError(errno.ESTALE, f"evidence bin dir replaced during manifest ({stage}): {exc}")
            try:
                cst = os.fstat(cur_bin)
                if (cst.st_dev, cst.st_ino) != (bst.st_dev, bst.st_ino):
                    raise OSError(errno.ESTALE, f"evidence bin dir replaced during manifest ({stage})")
            finally:
                os.close(cur_bin)
        finally:
            os.close(walk_fd)


def _read_evidence_or_path(path, reader=None):
    if reader is not None:
        return reader.read_text(path)
    return _read_text_nofollow_path(str(path))


def check_manifest(evidence_dir, target_sha, expected_script_sha256, expected_validator_sha256):
    root = pathlib.Path(evidence_dir)
    if not root.is_dir():
        return 1, f"FAIL: evidence directory not found: {evidence_dir}"
    if not is_hex(target_sha, 40):
        return 1, f"FAIL: invalid target_sha: {target_sha!r}"
    if not is_hex(expected_script_sha256, 64) or not is_hex(expected_validator_sha256, 64):
        return 1, "FAIL: invalid expected script/validator SHA-256"

    # 0. Evidence directory identity, full ancestor chain, and symlink-free containment (P1-08).
    # ev_fd and an identity-verified bin_fd stay open for the whole manifest; every
    # artifact read goes through them (O_NOFOLLOW + fstat S_ISREG), never by pathname.
    ev_fd, ident, ev_err = open_verified_evidence_dir(evidence_dir, verify_subdirs=True)
    if ev_err:
        return 1, f"FAIL: {ev_err}"
    bin_fd = None
    try:
        canonical_ev = ident.get("canonical_path")
        bin_ident = (ident.get("subdirs") or {}).get("bin")
        if not isinstance(bin_ident, dict):
            return 1, "FAIL: evidence-identity.json missing bin/ subdir identity"
        try:
            bin_fd = os.open("bin", DIR_OPEN_FLAGS, dir_fd=ev_fd)
        except OSError as exc:
            return 1, f"FAIL: evidence bin/ directory missing, invalid, or symlinked: {exc}"
        bst = os.fstat(bin_fd)
        if bst.st_dev != bin_ident.get("dev") or bst.st_ino != bin_ident.get("ino"):
            return 1, "FAIL: evidence bin/ directory identity mismatch (possible replacement)"
        reader = _AnchoredEvidence(ev_fd, bin_fd, canonical_ev, bin_ident, ident)
        try:
            rc, msg = _check_manifest_anchored(root, reader, target_sha, expected_script_sha256, expected_validator_sha256)
            # Final re-verification immediately before reporting PASS.
            reader.verify("final")
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            return 1, f"FAIL: unsafe or replaced evidence during manifest validation: {exc}"
        return rc, msg
    finally:
        if bin_fd is not None:
            os.close(bin_fd)
        os.close(ev_fd)


def _check_manifest_checkpoint(reader, stage):
    hook = _CHECK_MANIFEST_RACE_HOOK
    if hook is not None:
        hook(stage, reader.ev_fd, reader.bin_fd)
    reader.verify(stage)


def _check_manifest_anchored(root, reader, target_sha, expected_script_sha256, expected_validator_sha256):
    ev_fd = reader.ev_fd
    _check_manifest_checkpoint(reader, "start")
    baseline_inv_text = reader.read_text("baseline-inventory.txt")
    final_inv_text = reader.read_text("final-inventory.txt")
    try:
        scratch_fd = os.open("scratch", DIR_OPEN_FLAGS, dir_fd=ev_fd)
    except FileNotFoundError:
        scratch_leftovers = []
    except OSError as exc:
        return 1, f"FAIL: scratch directory invalid or symlinked: {exc}"
    else:
        try:
            scratch_leftovers = os.listdir(scratch_fd)
        finally:
            os.close(scratch_fd)

    # 1. Baseline inventory, storage, provenance, retained binaries, ELF, images, observer, cleanup.
    if baseline_inv_text is None:
        return 2, f"PARTIAL: missing baseline-inventory ({root / 'baseline-inventory.txt'})"
    rc, msg = _check_inventory(
        "baseline-inventory.txt",
        "baseline-inventory",
        text_override=baseline_inv_text,
    )
    if rc:
        return rc, msg
    if not reader.exists("baseline-inventory.txt.stderr.log"):
        return 2, "PARTIAL: missing baseline-inventory.txt.stderr.log"

    g0_storage_text = reader.read_text("g0-storage.txt")
    if g0_storage_text is None or not g0_storage_text.strip():
        return 2, "PARTIAL: missing or empty g0-storage.txt"
    rc, msg = _check_pass_marker("g0-storage.validation.txt", "g0-storage", reader=reader)
    if rc:
        return rc, msg
    for fn in ("g0-krun-path.txt", "g0-libkrun.txt"):
        fn_text = reader.read_text(fn)
        if fn_text is None or not fn_text.strip():
            return 2, f"PARTIAL: missing or empty {fn}"

    prov, err = load_json_result("g0-provenance.json", reader=reader)
    if err:
        return err
    for key in REQUIRED_PROVENANCE_KEYS:
        val = prov.get(key)
        if key in ("env_controls", "effective_cargo_configs", "tool_identities", "external_build_inputs"):
            if not isinstance(val, dict) or not val:
                return 2, f"PARTIAL: missing or empty provenance dict {key}"
        elif not is_nonempty_str(val):
            return 2, f"PARTIAL: missing or empty provenance field {key}"
    run_id = prov["run_id"]
    if prov["commit"] != target_sha:
        return 1, f"FAIL: provenance commit {prov['commit']} != {target_sha}"
    if prov["script_sha256"] != expected_script_sha256:
        return 1, f"FAIL: provenance script_sha256 {prov['script_sha256']} != {expected_script_sha256}"
    if prov["validator_sha256"] != expected_validator_sha256:
        return 1, f"FAIL: provenance validator_sha256 {prov['validator_sha256']} != {expected_validator_sha256}"
    for cfg_path, cfg_val in prov["effective_cargo_configs"].items():
        if not is_nonempty_str(cfg_path) or (cfg_val != "<absent>" and not is_hex(cfg_val, 64)):
            return 1, f"FAIL: invalid effective_cargo_configs entry {cfg_path!r}: {cfg_val!r}"
    for tool_name in ("rustc", "cargo", "podman", "readelf", "strip", "git", "python3", "krun"):
        entry = prov["tool_identities"].get(tool_name)
        if (
            not isinstance(entry, dict)
            or not is_nonempty_str(entry.get("path"))
            or not is_hex(entry.get("sha256"), 64)
        ):
            return 1, f"FAIL: missing or invalid tool_identities.{tool_name}: {entry!r}"
    ext_inputs = prov["external_build_inputs"]
    for req_ext in ("google_base_image", "google_upstream_repo", "google_upstream_commit"):
        if not is_nonempty_str(ext_inputs.get(req_ext)):
            return 2, f"PARTIAL: missing external_build_inputs.{req_ext}"

    bin_meta, err = load_json_result("g1-binary-metadata.json", reader=reader)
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

    retained_exe = root / "bin" / "workspaces-mcp"
    _check_manifest_checkpoint(reader, "before_binaries")
    try:
        exe_fd, exe_st = reader.open_regular("bin/workspaces-mcp")
    except FileNotFoundError:
        return 2, "PARTIAL: missing retained bin/workspaces-mcp"
    except OSError as exc:
        return 1, f"FAIL: retained bin/workspaces-mcp is symlinked, non-regular, or unreadable: {exc}"
    try:
        actual_exe_bytes = os.fstat(exe_fd).st_size
        actual_exe_sha, hashed_exe_bytes = _hash_fd(exe_fd)
    finally:
        os.close(exe_fd)
    if hashed_exe_bytes != actual_exe_bytes:
        return 1, "FAIL: retained bin/workspaces-mcp changed while hashing"
    if bin_meta.get("stripped_binary") != str(retained_exe):
        return 1, f"FAIL: g1-binary-metadata.json stripped_binary {bin_meta.get('stripped_binary')!r} != {str(retained_exe)!r}"
    if actual_exe_bytes != bin_meta["stripped_binary_bytes"] or actual_exe_sha != bin_meta["stripped_binary_sha256"]:
        return 1, f"FAIL: retained bin/workspaces-mcp mismatch (bytes={actual_exe_bytes}, sha256={actual_exe_sha})"

    mock_elf, err = load_json_result("g2-mock-binary.json", reader=reader)
    if err:
        return err
    if (
        mock_elf.get("status") != "PASS"
        or mock_elf.get("binary_target") != "x86_64-unknown-linux-musl"
        or mock_elf.get("readelf_h_exit_code") != 0
        or mock_elf.get("readelf_d_exit_code") != 0
        or mock_elf.get("readelf_l_exit_code") != 0
        or mock_elf.get("needed_count") != 0
        or mock_elf.get("interp_present") is not False
        or not is_hex(mock_elf.get("binary_sha256"), 64)
    ):
        return 1, f"FAIL: invalid g2-mock-binary.json: {mock_elf}"
    try:
        mock_fd, _mock_st = reader.open_regular("bin/mock_worker")
    except FileNotFoundError:
        return 2, "PARTIAL: missing retained bin/mock_worker"
    except OSError as exc:
        return 1, f"FAIL: retained bin/mock_worker is symlinked, non-regular, or unreadable: {exc}"
    try:
        mock_sha, mock_hashed = _hash_fd(mock_fd)
        mock_size = os.fstat(mock_fd).st_size
    finally:
        os.close(mock_fd)
    if mock_hashed != mock_size:
        return 1, "FAIL: retained bin/mock_worker changed while hashing"
    _check_manifest_checkpoint(reader, "after_binaries")
    if mock_sha != mock_elf["binary_sha256"]:
        return 1, "FAIL: retained bin/mock_worker SHA-256 mismatch against g2-mock-binary.json"
    elf_texts = {}
    for flag, fn in (
        ("-h", "g2-mock-readelf-h.stdout.log"),
        ("-d", "g2-mock-readelf-d.stdout.log"),
        ("-l", "g2-mock-readelf-l.stdout.log"),
    ):
        fn_text = reader.read_text(fn)
        if fn_text is None:
            return 2, f"PARTIAL: missing {fn}"
        elf_texts[flag] = fn_text
    elf_ok, elf_err, _ = parse_and_check_elf_transcripts(elf_texts["-h"], elf_texts["-d"], elf_texts["-l"])
    if not elf_ok:
        return 1, f"FAIL: retained readelf transcript validation failed: {elf_err}"

    img_prov, err = load_json_result("image-provenance.json", reader=reader)
    if err:
        return err
    mock_img = normalize_image_id(img_prov.get("mock_image_id"))
    google_img = normalize_image_id(img_prov.get("google_image_id"))
    if (
        img_prov.get("run_id") != run_id
        or mock_img is None
        or google_img is None
        or mock_img == google_img
        or img_prov.get("mock_image_commit") != target_sha
        or img_prov.get("google_image_commit") != target_sha
        or not is_nonempty_str(img_prov.get("mock_image_tag"))
        or not is_nonempty_str(img_prov.get("google_image_tag"))
    ):
        return 1, f"FAIL: invalid image-provenance.json: {img_prov}"
    for iid_name, want_img in (("g2-mock-image.iid", mock_img), ("g4-google-image.iid", google_img)):
        iid_text = reader.read_text(iid_name)
        if iid_text is None:
            return 2, f"PARTIAL: missing {iid_name}"
        got_iid = normalize_image_id(iid_text)
        if got_iid != want_img:
            return 1, f"FAIL: {iid_name} digest {got_iid!r} != {want_img!r}"
    for ins_name, want_img in (("g2-mock-image-inspect.json", mock_img), ("g4-google-image-inspect.json", google_img)):
        rc, msg = _verify_image_inspect(ins_name, want_img, target_sha, run_id, ins_name, reader=reader)
        if rc:
            return rc, msg

    obs, err = load_json_result("observer-status.json", reader=reader)
    if err:
        return err
    probe_cid = obs.get("probe_container_id")
    barrier_cid = obs.get("completion_container_id")
    if (
        obs.get("status") != "PASS"
        or obs.get("run_id") != run_id
        or not is_nonempty_str(obs.get("event_logger"))
        or obs.get("event_logger") == "none"
        or not is_hex(probe_cid, 64)
        or not is_hex(barrier_cid, 64)
        or probe_cid == barrier_cid
        or obs.get("probe_barrier_seen") is not True
        or obs.get("completion_barrier_seen") is not True
        or obs.get("alive_before_stop") is not True
        or obs.get("stop_signal") != "SIGTERM"
        or obs.get("terminated_confirmed") is not True
        or obs.get("process_state") != "confirmed_terminated"
        or obs.get("timed_out") is not False
        or obs.get("remaining_alive") != 0
        or not is_valid_int(obs.get("observer_exit_code"), 0)
        or obs.get("observer_exit_code") not in (0, 143)
    ):
        return 1, f"FAIL: invalid observer-status.json: {obs}"

    for fn in (
        "g0-probe-runtime.txt",
        "g0-probe-create.stdout.log",
        "g0-probe-create.stderr.log",
        "g0-probe.stdout.log",
        "g0-probe.stderr.log",
        "observer-barrier-create.stdout.log",
        "observer-barrier-create.stderr.log",
        "observer-barrier.stdout.log",
        "observer-barrier.stderr.log",
    ):
        if not reader.exists(fn):
            return 2, f"PARTIAL: missing {fn}"
    for exit_fn, exit_lbl in (
        ("g0-probe-create.exitcode", "g0-probe-create"),
        ("observer-barrier-create.exitcode", "observer-barrier-create"),
        ("observer-barrier.exitcode", "observer-barrier"),
    ):
        rc, msg = _check_exit_zero(exit_fn, exit_lbl, reader=reader)
        if rc:
            return rc, msg
    probe_create_cid = (reader.read_text("g0-probe-create.stdout.log") or "").strip()
    barrier_create_cid = (reader.read_text("observer-barrier-create.stdout.log") or "").strip()
    if probe_create_cid != probe_cid:
        return 1, f"FAIL: observer probe_container_id {probe_cid} != g0-probe-create {probe_create_cid}"
    if barrier_create_cid != barrier_cid:
        return 1, f"FAIL: observer completion_container_id {barrier_cid} != observer-barrier-create {barrier_create_cid}"
    probe_rt_text = reader.read_text("g0-probe-runtime.txt") or ""
    if "probe_oci_runtime=krun" not in probe_rt_text or f"probe_container_id={probe_cid}" not in probe_rt_text:
        return 1, "FAIL: g0-probe-runtime.txt does not bind OCIRuntime=krun and probe_container_id"

    cleanup, err = load_json_result("cleanup-status.json", reader=reader)
    if err:
        return err
    q_ts = cleanup.get("final_quiescence_verified_at_ns")
    inv_ts = cleanup.get("final_inventory_captured_at_ns")
    if (
        cleanup.get("status") != "PASS"
        or cleanup.get("run_id") != run_id
        or cleanup.get("cleanup_exit_code") != 0
        or cleanup.get("inventory_status") != "OK"
        or cleanup.get("remaining_owned_pids_count") != 0
        or cleanup.get("remaining_owned_containers_count") != 0
        or cleanup.get("final_inventory_owned_containers_count") != 0
        or cleanup.get("unresolved_observer_records_count") != 0
        or cleanup.get("late_containers_detected_count") != 0
        or cleanup.get("ownership_mismatches_count") != 0
        or cleanup.get("failed_removals_count") != 0
        or cleanup.get("unreadable_proc_metadata_count") != 0
        or cleanup.get("scratch_dirs_remaining_count") != 0
        or cleanup.get("cleanup_timed_out") is not False
        or cleanup.get("worktree_removed") is not True
        or cleanup.get("final_quiescence_verified") is not True
        or cleanup.get("final_quiescence_remaining_pids") != 0
        or not is_valid_int(q_ts, 1)
        or not is_valid_int(inv_ts, q_ts)
    ):
        return 1, f"FAIL: cleanup verification did not PASS: {cleanup}"

    # Build authoritative canonical plan internally and verify gate-expectations.json matches it exactly.
    canonical_plan = build_canonical_plan(run_id, mock_img, google_img, probe_cid, barrier_cid)
    all_run_instances = set(canonical_plan["allowed_instances"]) | set(canonical_plan["probe_instances"])

    exp_gates_doc, err = load_json_result("gate-expectations.json", reader=reader)
    if err:
        return err
    if exp_gates_doc != canonical_plan:
        return 1, "FAIL: gate-expectations.json diverges from authoritative canonical qualification plan"

    all_known_cids = {probe_cid, barrier_cid}
    reg_pairs = {}
    if reader.exists("worker-registry.jsonl"):
        reg_items, reg_err = load_jsonl_strict("worker-registry.jsonl", reader=reader)
        if not reg_err and reg_items:
            for rec in reg_items:
                rcid = rec.get("container_id")
                rinst = rec.get("instance")
                if is_hex(rcid, 64):
                    all_known_cids.add(rcid)
                    if is_nonempty_str(rinst):
                        reg_pairs[rcid] = rinst
    owned_text = reader.read_text("owned-containers.txt")
    if owned_text is None:
        return 2, "PARTIAL: missing owned-containers.txt"
    owned_pairs = {}
    for ln_no, ln in enumerate(owned_text.splitlines(), 1):
        stripped = ln.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) != 3 or not is_hex(parts[0], 64) or not is_nonempty_str(parts[1]) or not is_nonempty_str(parts[2]):
            return 1, f"FAIL: malformed owned-containers.txt line {ln_no}: {stripped!r}"
        ocid, oinst, _ows = parts
        if oinst not in all_run_instances:
            return 1, f"FAIL: foreign instance {oinst!r} in owned-containers.txt line {ln_no}"
        if ocid in owned_pairs and owned_pairs[ocid] != oinst:
            return 1, f"FAIL: conflicting owned-containers.txt instance for {ocid}"
        owned_pairs[ocid] = oinst
        all_known_cids.add(ocid)
    if owned_pairs.get(probe_cid) != f"{run_id}-probe":
        return 1, f"FAIL: owned-containers.txt missing probe_cid {probe_cid} with instance {run_id}-probe"
    if owned_pairs.get(barrier_cid) != f"{run_id}-barrier":
        return 1, f"FAIL: owned-containers.txt missing barrier_cid {barrier_cid} with instance {run_id}-barrier"
    for rcid, rinst in reg_pairs.items():
        if owned_pairs.get(rcid) != rinst:
            return 1, f"FAIL: owned-containers.txt missing traced worker {rcid} with instance {rinst}"

    if final_inv_text is None:
        return 2, f"PARTIAL: missing final-inventory ({root / 'final-inventory.txt'})"
    rc, msg = _check_inventory(
        "final-inventory.txt",
        "final-inventory",
        all_run_instances,
        forbidden_cids=all_known_cids,
        text_override=final_inv_text,
    )
    if rc:
        return rc, msg
    if not reader.exists("final-inventory.txt.stderr.log"):
        return 2, "PARTIAL: missing final-inventory.txt.stderr.log"

    if scratch_leftovers:
        return 1, "FAIL: scratch directory contains leftover files or is a symlink"

    _check_manifest_checkpoint(reader, "before_execution_order")
    # 2. Execution order reconciliation (37 gates with monotonic ts_ns).
    order_recs, err = load_jsonl_strict("execution-order.jsonl", reader=reader)
    if err:
        return err
    if len(order_recs) != len(EXPECTED_EXECUTION_ORDER):
        return 1, f"FAIL: execution-order length {len(order_recs)} != expected {len(EXPECTED_EXECUTION_ORDER)}"
    prev_order_ns = 0
    for idx, (rec, expected_gate) in enumerate(zip(order_recs, EXPECTED_EXECUTION_ORDER), 1):
        if rec.get("seq") != idx or rec.get("gate") != expected_gate or rec.get("exit_code") != 0:
            return 1, f"FAIL: execution-order mismatch at {idx}: got {rec}, expected gate={expected_gate} exit=0"
        ts_ns = rec.get("ts_ns")
        if not is_valid_int(ts_ns, 1) or ts_ns < prev_order_ns:
            return 1, f"FAIL: non-monotonic or missing ts_ns in execution-order at {idx}: {rec}"
        prev_order_ns = ts_ns

    # 3. Special G0/G1 gates.
    for fn in ("g0-worktree.stdout.log", "g0-worktree.stderr.log", "g0-kvm.stdout.log", "g0-kvm.stderr.log"):
        if not reader.exists(fn):
            return 2, f"PARTIAL: missing {fn}"
    rc, msg = _check_exit_zero("g0-worktree.exitcode", "g0-worktree", reader=reader)
    if rc:
        return rc, msg
    if "KVM functional: API version 12" not in (reader.read_text("g0-kvm.stdout.log") or ""):
        return 1, "FAIL: g0-kvm.stdout.log missing KVM API version 12 confirmation"
    rc, msg = _check_exit_zero("g0-kvm.exitcode", "g0-kvm", reader=reader)
    if rc:
        return rc, msg
    rc, msg = _check_pass_marker("g0-kvm.validation.txt", "g0-kvm", reader=reader)
    if rc:
        return rc, msg

    if "synthetic worker diagnostics" not in (reader.read_text("g0-probe.stderr.log") or ""):
        return 1, "FAIL: g0-probe.stderr.log missing 'synthetic worker diagnostics' boot marker"
    for ev_marker in ("g0-probe-event.validation.txt", "observer-barrier-event.validation.txt"):
        rc, msg = _check_pass_marker(ev_marker, ev_marker, reader=reader)
        if rc:
            return rc, msg
    rc, msg = _check_exit_zero("g0-probe.exitcode", "g0-probe", reader=reader)
    if rc:
        return rc, msg
    rc, msg = _check_pass_marker("g0-probe.validation.txt", "g0-probe", reader=reader)
    if rc:
        return rc, msg

    rc, msg = _check_pass_marker("g1-binary-size.validation.txt", "g1-binary-size", reader=reader)
    if rc:
        return rc, msg

    # 4. Command gates.
    for gate in EXPECTED_CMD_GATES:
        for suffix in (".args.txt", ".stdout.log", ".stderr.log"):
            if not reader.exists(f"{gate}{suffix}"):
                return 2, f"PARTIAL: missing {gate}{suffix}"
        args_tokens = _parse_args_tokens(f"{gate}.args.txt", reader=reader)
        if not args_tokens:
            return 1, f"FAIL: empty or unparseable {gate}.args.txt"
        rc, msg = _validate_cmd_gate_args(gate, args_tokens, target_sha, run_id, img_prov, bin_meta)
        if rc:
            return rc, msg
        rc, msg = _check_exit_zero(f"{gate}.exitcode", gate, reader=reader)
        if rc:
            return rc, msg
        rc, msg = _check_pass_marker(f"{gate}.validation.txt", gate, reader=reader)
        if rc:
            return rc, msg

    _check_manifest_checkpoint(reader, "before_json_gates")
    # 5. JSON gates (re-run underlying validators directly against canonical expectations).
    exp_gates_map = canonical_plan["gates"]
    for gate, kind, extra in EXPECTED_JSON_GATES:
        for suffix in (".args.txt", ".json", ".stderr.log", ".exitcode", ".post-inventory.txt", ".validation.txt"):
            if not reader.exists(f"{gate}{suffix}"):
                return 2, f"PARTIAL: missing {gate}{suffix}"
        rc, msg = _check_exit_zero(f"{gate}.exitcode", gate, reader=reader)
        if rc:
            return rc, msg
        rc, msg = _check_inventory(
            f"{gate}.post-inventory.txt",
            f"{gate}.post-inventory",
            all_run_instances,
            forbidden_cids=all_known_cids,
            reader=reader,
        )
        if rc:
            return rc, msg
        rc, msg = _check_pass_marker(f"{gate}.validation.txt", gate, reader=reader)
        if rc:
            return rc, msg
        tokens = _parse_args_tokens(f"{gate}.args.txt", reader=reader)
        if not tokens:
            return 1, f"FAIL: empty or unparseable {gate}.args.txt"
        expected_script = EXPECTED_JSON_SCRIPTS[kind]
        if len(tokens) < 2 or tokens[0] != "python3" or tokens[1] != expected_script:
            return 1, f"FAIL: {gate}.args.txt prefix {tokens[:2]!r} != ['python3', {expected_script!r}]"
        if not _has_flag_value(tokens, "--binary", str(retained_exe)):
            return 1, f"FAIL: {gate}.args.txt missing --binary {retained_exe}"
        spec = exp_gates_map[gate]
        if not _has_flag_value(tokens, "--runtime", "krun"):
            return 1, f"FAIL: {gate}.args.txt missing --runtime krun"
        if not _has_flag_value(tokens, "--instance", spec["instance"]):
            return 1, f"FAIL: {gate}.args.txt missing --instance {spec['instance']}"
        if normalize_image_id(_get_flag_value(tokens, "--image")) != spec["image_id"]:
            return 1, f"FAIL: {gate}.args.txt missing pinned --image {spec['image_id']}"
        if kind == "resource":
            if (
                not _has_flag_value(tokens, "--cycles", "100")
                or not _has_flag_value(tokens, "--settle", "30")
                or not _has_flag_value(tokens, "--seconds", "180")
            ):
                return 1, f"FAIL: {gate}.args.txt missing canonical --cycles 100 --settle 30 --seconds 180"
        if kind in ("google-worker", "native") and not is_nonempty_str(_get_flag_value(tokens, "--fake-google")):
            return 1, f"FAIL: {gate}.args.txt missing non-empty --fake-google"
        if gate == "g7-idle-native-mock":
            if "--native" not in tokens or "--fake-google" in tokens or any(t.startswith("--fake-google=") for t in tokens):
                return 1, "FAIL: g7-idle-native-mock.args.txt must have --native and must not have --fake-google"
        if gate == "g3-idle-synthetic":
            if "--native" in tokens or "--fake-google" in tokens or any(t.startswith("--fake-google=") for t in tokens):
                return 1, "FAIL: g3-idle-synthetic.args.txt must not have --native or --fake-google"
        if kind == "native" and not _has_flag_value(tokens, "--accounts", str(extra)):
            return 1, f"FAIL: {gate}.args.txt missing --accounts {extra}"

        json_path = f"{gate}.json"
        if kind == "microvm":
            v_rc, v_msg = check_microvm(json_path, reader=reader)
        elif kind == "google-worker":
            v_rc, v_msg = check_google_worker(json_path, reader=reader)
        elif kind == "native":
            v_rc, v_msg = check_native(json_path, extra, reader=reader)
        elif kind == "resource":
            v_rc, v_msg = check_resource(
                json_path,
                target_sha,
                actual_exe_sha,
                actual_exe_bytes,
                "krun",
                spec["image_id"],
                extra,
                spec["instance"],
                expected_executable_path=str(retained_exe),
                reader=reader,
            )
        else:
            return 1, f"FAIL: unknown gate kind {kind}"
        if v_rc != 0:
            return v_rc, f"FAIL: manifest re-validation failed for {gate}: {v_msg}"

    _check_manifest_checkpoint(reader, "before_workers")
    # 6. Worker runtime reconciliation & final cleanup verification markers.
    rc, msg = _check_pass_marker("worker-runtime-reconciliation.validation.txt", "worker-runtime-reconciliation", reader=reader)
    if rc:
        return rc, msg
    w_rc, w_msg = check_workers(
        "worker-registry.jsonl",
        "podman-events.jsonl",
        canonical_plan,
        str(root),
        reader=reader,
    )
    if w_rc != 0:
        return w_rc, f"FAIL: manifest worker reconciliation failed: {w_msg}"

    rc, msg = _check_pass_marker("cleanup-verification.validation.txt", "cleanup-verification", reader=reader)
    if rc:
        return rc, msg

    _check_manifest_checkpoint(reader, "before_return")
    return 0, f"PASS: manifest complete ({len(EXPECTED_MANIFEST_GATES)}/{len(EXPECTED_MANIFEST_GATES)} gates passed, artifacts and cleanup verified)"


def main():
    if len(sys.argv) < 2:
        print(
            "usage: qualify_validate.py <microvm|google-worker|native|resource|workers|manifest|trace-podman|cleanup|stop-observer|prepare-evidence-dir|verify-evidence-dir|verify-elf|wait-event|active-proc-add|active-proc-remove|proc-starttime|write-ev|append-ev|retain-bin|record-worktree-identity|stage-worktree-mock|unstage-worktree-mock|capture-worktree-iid|verify-image-iid|capture-inventory|exec-in-ev|exec-observer|wait-observer-ready|register-observer|run-supervised> ...",
            file=sys.stderr,
        )
        sys.exit(1)
    mode = sys.argv[1]
    if mode == "trace-podman":
        sys.exit(cmd_trace_podman(sys.argv[2:]))
    elif mode == "write-ev":
        rest = sys.argv[2:]
        subdir = None
        fmode = 0o600
        while rest and rest[0].startswith("--"):
            opt = rest.pop(0)
            if opt == "--subdir" and rest:
                subdir = rest.pop(0)
            elif opt == "--mode" and rest:
                fmode = int(rest.pop(0), 8)
            else:
                print(f"FAIL: invalid write-ev option {opt!r}", file=sys.stderr)
                sys.exit(1)
        if len(rest) != 2:
            print("FAIL: usage: write-ev [--subdir bin] [--mode 0600] <ev_dir> <name>", file=sys.stderr)
            sys.exit(1)
        sys.exit(cmd_write_ev(rest[0], rest[1], subdir=subdir, mode=fmode))
    elif mode == "append-ev":
        rest = sys.argv[2:]
        unique = False
        if rest and rest[0] == "--unique":
            unique = True
            rest = rest[1:]
        if len(rest) != 3:
            print("FAIL: usage: append-ev [--unique] <ev_dir> <name> <line>", file=sys.stderr)
            sys.exit(1)
        sys.exit(cmd_append_ev(rest[0], rest[1], rest[2], unique=unique))
    elif mode == "retain-bin":
        rest = sys.argv[2:]
        do_strip = False
        if rest and rest[0] == "--strip":
            do_strip = True
            rest = rest[1:]
        if len(rest) != 3:
            print("FAIL: usage: retain-bin [--strip] <ev_dir> <src_path> <dest_name>", file=sys.stderr)
            sys.exit(1)
        sys.exit(cmd_retain_bin(rest[0], rest[1], rest[2], do_strip=do_strip))
    elif mode == "record-worktree-identity" and len(sys.argv) == 4:
        sys.exit(cmd_record_worktree_identity(sys.argv[2], sys.argv[3]))
    elif mode == "stage-worktree-mock" and len(sys.argv) == 4:
        sys.exit(cmd_stage_worktree_mock(sys.argv[2], sys.argv[3]))
    elif mode == "unstage-worktree-mock" and len(sys.argv) == 4:
        sys.exit(cmd_unstage_worktree_mock(sys.argv[2], sys.argv[3]))
    elif mode == "capture-worktree-iid" and len(sys.argv) == 6:
        sys.exit(cmd_capture_worktree_iid(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]))
    elif mode == "verify-image-iid" and len(sys.argv) == 7:
        sys.exit(cmd_verify_image_iid(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]))
    elif mode == "capture-inventory" and len(sys.argv) == 5:
        sys.exit(cmd_capture_inventory(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif mode == "exec-in-ev":
        sys.exit(cmd_exec_in_ev(sys.argv[2:]))
    elif mode == "exec-observer":
        sys.exit(cmd_exec_observer(sys.argv[2:]))
    elif mode == "wait-observer-ready" and len(sys.argv) == 6:
        sys.exit(cmd_wait_observer_ready(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]))
    elif mode == "register-observer" and len(sys.argv) == 5:
        sys.exit(cmd_register_observer(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif mode == "run-supervised":
        sys.exit(cmd_run_supervised(sys.argv[2:]))
    elif mode == "active-proc-add" and len(sys.argv) >= 5:
        sys.exit(cmd_active_proc_add(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif mode == "active-proc-remove" and len(sys.argv) >= 4:
        sys.exit(cmd_active_proc_remove(sys.argv[2], sys.argv[3]))
    elif mode == "proc-starttime" and len(sys.argv) >= 3:
        sys.exit(cmd_proc_starttime(sys.argv[2]))
    elif mode == "observer-stop-limits" and len(sys.argv) >= 3:
        sys.exit(cmd_observer_stop_limits(sys.argv[2]))
    elif mode == "bounded-seconds" and len(sys.argv) >= 4:
        sys.exit(cmd_bounded_seconds(sys.argv[2], sys.argv[3]))
    elif mode == "stop-observer" and len(sys.argv) >= 5:
        ev_dir = sys.argv[5] if len(sys.argv) >= 6 else None
        sys.exit(cmd_stop_observer(sys.argv[2], sys.argv[3], sys.argv[4], ev_dir))
    elif mode == "prepare-evidence-dir" and len(sys.argv) >= 5:
        sys.exit(cmd_prepare_evidence_dir(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif mode == "verify-evidence-dir" and len(sys.argv) >= 3:
        sys.exit(cmd_verify_evidence_dir(sys.argv[2]))
    elif mode == "cleanup" and len(sys.argv) >= 10:
        sys.exit(cmd_cleanup(*sys.argv[2:10]))
    elif mode == "verify-elf" and len(sys.argv) >= 7:
        ev_dir = sys.argv[7] if len(sys.argv) >= 8 else None
        sys.exit(cmd_verify_elf(*sys.argv[2:7], evidence_dir=ev_dir))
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
        exe_path = sys.argv[10] if len(sys.argv) >= 11 else None
        rc, msg = check_resource(
            sys.argv[2],
            sys.argv[3],
            sys.argv[4],
            int(sys.argv[5]),
            sys.argv[6],
            sys.argv[7],
            sys.argv[8],
            sys.argv[9],
            expected_executable_path=exe_path,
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
