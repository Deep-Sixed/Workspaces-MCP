#!/usr/bin/env bash
# Standalone P70 KVM/krun qualification runner for Workspaces MCP.
# Enforces P1-01..P1-05 and P2-03..P2-05:
#   - Executable Bash script with validated syntax & zero Python `assert` checks
#   - Private (0700), unique timestamped evidence directory
#   - Per-gate separate args, stdout/json, stderr, exitcode, and validation outcome
#   - Explicit PARTIAL (exit 2) when any mandatory measurement is missing
#   - Exact commit SHA verification & immutable worker image provenance
#   - Functional KVM ioctl & actual krun container runtime inspection
#   - Ownership-scoped cleanup on normal exit, failure, INT/TERM, or timeout
#   - Documented validation sequence: G0 -> G1 -> G2 -> G3 (synthetic idle) ->
#     G4 (managed Google) -> G5 (10x 2-account native) ->
#     G6 (10x 6-account native) -> G7 (native mock-relay idle)
set -euo pipefail
umask 077

TARGET_SHA="${1:-$(git rev-parse HEAD)}"
GOOGLE_VERSION="0.0.8-089927e"
RUN_TAG="p70-$(date -u +%Y%m%dT%H%M%SZ)-$$"
EVIDENCE_ROOT="/evidence"
EVIDENCE_DIR="${EVIDENCE_ROOT}/${TARGET_SHA:0:7}-${RUN_TAG}"
MOCK_IMAGE_TAG="localhost/workspaces-mcp-mock:qual-${TARGET_SHA:0:12}"
GOOGLE_IMAGE_TAG="localhost/workspaces-mcp-google:qual-${TARGET_SHA:0:12}"
PROBE_NAME="wsmcp-krun-probe-$$"

mkdir -p -m 0700 "$EVIDENCE_ROOT"
mkdir -m 0700 "$EVIDENCE_DIR"
test -w "$EVIDENCE_DIR"

RUN_PGID="$$"
CLEANUP_RAN=0

cleanup() {
  local orig_rc=$?
  if [ "$CLEANUP_RAN" -eq 1 ]; then
    exit "$orig_rc"
  fi
  CLEANUP_RAN=1
  set +e

  local cleanup_rc=0
  local cleanup_log="$EVIDENCE_DIR/cleanup-status.txt"
  {
    echo "original_exit_code=$orig_rc"
    echo "cleanup_started_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    if podman container exists "$PROBE_NAME" >/dev/null 2>&1; then
      podman rm -f --time=0 "$PROBE_NAME" || cleanup_rc=1
    fi

    local children
    children=$(pgrep -P "$RUN_PGID" 2>/dev/null || true)
    if [ -n "$children" ]; then
      echo "terminating_child_pids=$children"
      kill -TERM $children 2>/dev/null || true
      sleep 2
      children=$(pgrep -P "$RUN_PGID" 2>/dev/null || true)
      if [ -n "$children" ]; then
        kill -KILL $children 2>/dev/null || true
      fi
    fi

    local leftover_containers
    leftover_containers=$(podman ps --all --format '{{.Names}}' \
      --filter 'label=io.workspaces-mcp.instance' 2>/dev/null || true)
    if [ -n "$leftover_containers" ]; then
      echo "leftover_containers_found:"
      echo "$leftover_containers"
      while IFS= read -r cname; do
        [ -z "$cname" ] && continue
        podman rm -f --time=0 "$cname" || cleanup_rc=1
      done <<< "$leftover_containers"
    fi

    local remaining_containers
    remaining_containers=$(podman ps --all --format '{{.Names}}' \
      --filter 'label=io.workspaces-mcp.instance' 2>/dev/null || true)
    local remaining_children
    remaining_children=$(pgrep -P "$RUN_PGID" 2>/dev/null || true)

    echo "remaining_containers=${remaining_containers:-none}"
    echo "remaining_child_pids=${remaining_children:-none}"
    if [ -n "$remaining_containers" ] || [ -n "$remaining_children" ]; then
      cleanup_rc=1
    fi
    echo "cleanup_exit_code=$cleanup_rc"
    echo "cleanup_finished_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } >"$cleanup_log" 2>&1

  if [ "$orig_rc" -ne 0 ]; then
    exit "$orig_rc"
  fi
  exit "$cleanup_rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

record_args() {
  local args_file="$1"; shift
  printf '%q ' "$@" >"$args_file"
  printf '\n' >>"$args_file"
}

run_cmd() {
  local name="$1"; shift
  local limit_sec="$1"; shift
  local args_file="$EVIDENCE_DIR/${name}.args.txt"
  local out="$EVIDENCE_DIR/${name}.stdout.log"
  local err="$EVIDENCE_DIR/${name}.stderr.log"
  local rc_file="$EVIDENCE_DIR/${name}.exitcode"
  local val_file="$EVIDENCE_DIR/${name}.validation.txt"
  record_args "$args_file" "$@"
  local rc=0
  timeout --signal=TERM --kill-after=30 "$limit_sec" "$@" >"$out" 2>"$err" || rc=$?
  echo "$rc" >"$rc_file"
  if [ "$rc" -ne 0 ]; then
    echo "FAIL: command exited with code $rc (timeout=${limit_sec}s)" | tee "$val_file"
    echo "FAILED [$name] (exit=$rc). Evidence preserved in $EVIDENCE_DIR."
    exit "$rc"
  fi
  echo "PASS: command exited 0 (timeout=${limit_sec}s)" >"$val_file"
  echo "[$name] PASS exit=0 stdout=$out stderr=$err"
}

run_json_qual() {
  local name="$1"; shift
  local limit_sec="$1"; shift
  local args_file="$EVIDENCE_DIR/${name}.args.txt"
  local out="$EVIDENCE_DIR/${name}.json"
  local err="$EVIDENCE_DIR/${name}.stderr.log"
  local rc_file="$EVIDENCE_DIR/${name}.exitcode"
  local val_file="$EVIDENCE_DIR/${name}.validation.txt"
  record_args "$args_file" "$@"
  local rc=0
  timeout --signal=TERM --kill-after=30 "$limit_sec" "$@" >"$out" 2>"$err" || rc=$?
  echo "$rc" >"$rc_file"
  if [ "$rc" -ne 0 ]; then
    echo "FAIL: command exited with code $rc (timeout=${limit_sec}s)" | tee "$val_file"
    echo "FAILED [$name] (exit=$rc). Evidence preserved in $EVIDENCE_DIR."
    exit "$rc"
  fi
  echo "[$name] ran exit=0 json=$out stderr=$err"
}

validate_microvm_json() {
  local name="$1"
  local json_path="$EVIDENCE_DIR/${name}.json"
  local val_file="$EVIDENCE_DIR/${name}.validation.txt"
  local rc=0
  python3 - "$json_path" <<'PY' >"$val_file" 2>&1 || rc=$?
import json, sys

p = sys.argv[1]
try:
    d = json.load(open(p))
except Exception as exc:
    print(f"FAIL: invalid JSON in {p}: {exc}")
    sys.exit(1)

expected = {
    "separate_guest_kernels",
    "no_direct_network",
    "stalled_worker_outlives_crash",
    "restart_removes_leftovers",
    "works_after_restart",
    "clean_shutdown",
}
if not isinstance(d, dict):
    print(f"FAIL: expected JSON object in {p}, got {type(d).__name__}")
    sys.exit(1)
missing = sorted(expected - set(d.keys()))
extra = sorted(set(d.keys()) - expected)
if missing:
    print(f"PARTIAL: missing microvm checks in {p}: {missing}")
    sys.exit(2)
if extra:
    print(f"FAIL: unexpected microvm keys in {p}: {extra}")
    sys.exit(1)
failed = {k: v for k, v in d.items() if v is not True}
if failed:
    print(f"FAIL: failed microvm checks in {p}: {failed}")
    sys.exit(1)
print(f"PASS: microvm (6/6) validated in {p}")
PY
  cat "$val_file"
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
}

validate_google_worker_json() {
  local name="$1"
  local json_path="$EVIDENCE_DIR/${name}.json"
  local val_file="$EVIDENCE_DIR/${name}.validation.txt"
  local rc=0
  python3 - "$json_path" <<'PY' >"$val_file" 2>&1 || rc=$?
import json, sys

p = sys.argv[1]
try:
    d = json.load(open(p))
except Exception as exc:
    print(f"FAIL: invalid JSON in {p}: {exc}")
    sys.exit(1)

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
    print(f"PARTIAL: missing checks object in {p}")
    sys.exit(2)
missing = sorted(expected_checks - set(checks.keys()))
if missing:
    print(f"PARTIAL: missing google-worker checks in {p}: {missing}")
    sys.exit(2)
failed = {k: v for k, v in checks.items() if v is not True}
if failed:
    print(f"FAIL: failed google-worker checks in {p}: {failed}")
    sys.exit(1)
mem = d.get("peak_worker_memory_bytes")
if not isinstance(mem, list) or len(mem) != 2 or any(not isinstance(x, int) or x <= 0 for x in mem):
    print(f"PARTIAL: missing or invalid peak_worker_memory_bytes in {p}: {mem}")
    sys.exit(2)
print(f"PASS: google-worker (7/7) peak_worker_memory_bytes={mem}")
PY
  cat "$val_file"
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
}

validate_native_json() {
  local name="$1"
  local expected_accounts="$2"
  local json_path="$EVIDENCE_DIR/${name}.json"
  local val_file="$EVIDENCE_DIR/${name}.validation.txt"
  local rc=0
  python3 - "$json_path" "$expected_accounts" <<'PY' >"$val_file" 2>&1 || rc=$?
import json, sys

p, expected_accounts = sys.argv[1], int(sys.argv[2])
try:
    d = json.load(open(p))
except Exception as exc:
    print(f"FAIL: invalid JSON in {p}: {exc}")
    sys.exit(1)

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
    print(f"PARTIAL: missing checks object in {p}")
    sys.exit(2)
missing = sorted(expected_checks - set(checks.keys()))
if missing:
    print(f"PARTIAL: missing native checks in {p}: {missing}")
    sys.exit(2)
failed = {k: v for k, v in checks.items() if v is not True}
failures = d.get("failures")
if failed:
    print(f"FAIL: failed native checks in {p}: {failed}; failures={failures}")
    sys.exit(1)
if failures:
    print(f"FAIL: nonempty failures despite passing checks in {p}: {failures}")
    sys.exit(1)
if d.get("accounts") != expected_accounts:
    print(f"FAIL: accounts={d.get('accounts')} != expected {expected_accounts} in {p}")
    sys.exit(1)
for key in ("worker_memory_limit_mib", "all_first_responses_ms", "controller_rss_bytes_with_all_active"):
    val = d.get(key)
    if not isinstance(val, int) or val <= 0:
        print(f"PARTIAL: missing or invalid mandatory measurement {key}={val} in {p}")
        sys.exit(2)
mem = d.get("peak_worker_memory_bytes")
if not isinstance(mem, list) or len(mem) != expected_accounts or any(not isinstance(x, int) or x <= 0 for x in mem):
    print(f"PARTIAL: missing or invalid peak_worker_memory_bytes in {p}: {mem}")
    sys.exit(2)
sign_in_ms = d.get("sign_in_address_ms")
if not isinstance(sign_in_ms, list) or len(sign_in_ms) != expected_accounts:
    print(f"PARTIAL: missing or invalid sign_in_address_ms in {p}: {sign_in_ms}")
    sys.exit(2)
print(
    f"PASS: native-{expected_accounts} (24/24) "
    f"first_responses_ms={d['all_first_responses_ms']} "
    f"peak_worker_bytes_max={max(mem)} "
    f"controller_rss_active={d['controller_rss_bytes_with_all_active']}"
)
PY
  cat "$val_file"
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
}

validate_resource_json() {
  local name="$1"
  local workload="$2"
  local json_path="$EVIDENCE_DIR/${name}.json"
  local val_file="$EVIDENCE_DIR/${name}.validation.txt"
  local rc=0
  python3 - "$json_path" "$workload" <<'PY' >"$val_file" 2>&1 || rc=$?
import json, sys

p, workload = sys.argv[1], sys.argv[2]
try:
    d = json.load(open(p))
except Exception as exc:
    print(f"FAIL: invalid JSON in {p}: {exc}")
    sys.exit(1)

required_top = [
    "commit", "toolchain", "platform", "podman", "settle_seconds", "sample_seconds",
    "executable_bytes", "executable_within_budget", "cold", "after_cycles",
    "workers_after_discovery", "workers_after_retirement", "cycles",
    "workers_started", "cold_call_ms_max",
]
missing = [k for k in required_top if k not in d or d[k] is None]
if missing:
    print(f"PARTIAL: missing mandatory resource measurements in {p} ({workload}): {missing}")
    sys.exit(2)

if d["executable_bytes"] >= 10 * 1024 * 1024 or d["executable_within_budget"] is not True:
    print(f"FAIL: executable over 10 MiB in {p}: {d['executable_bytes']}")
    sys.exit(1)
if d["workers_after_discovery"] != 0:
    print(f"FAIL: workers_after_discovery={d['workers_after_discovery']} != 0 in {p}")
    sys.exit(1)
if d["workers_after_retirement"] != 0:
    print(f"FAIL: workers_after_retirement={d['workers_after_retirement']} != 0 in {p}")
    sys.exit(1)
if d["cycles"] < 100 or d["workers_started"] < 200:
    print(f"FAIL: cycles={d['cycles']} workers_started={d['workers_started']} in {p}")
    sys.exit(1)

for phase in ("cold", "after_cycles"):
    s = d[phase]
    if not isinstance(s, dict):
        print(f"PARTIAL: invalid {phase} block in {p}")
        sys.exit(2)
    for field in ("peak_rss_bytes", "cpu_percent_of_one_core", "within_budget"):
        if field not in s or s[field] is None:
            print(f"PARTIAL: missing {phase}.{field} in {p}")
            sys.exit(2)
    if s["peak_rss_bytes"] >= 20 * 1024 * 1024:
        print(f"FAIL: {phase} peak_rss_bytes={s['peak_rss_bytes']} >= 20 MiB in {p}")
        sys.exit(1)
    if s["cpu_percent_of_one_core"] >= 0.5:
        print(f"FAIL: {phase} cpu_percent_of_one_core={s['cpu_percent_of_one_core']}% >= 0.5% in {p}")
        sys.exit(1)
    if s["within_budget"] is not True:
        print(f"FAIL: {phase}.within_budget is not True in {p}")
        sys.exit(1)

print(
    f"PASS: resource ({workload}) "
    f"exe_bytes={d['executable_bytes']} "
    f"cold_rss={d['cold']['peak_rss_bytes']} "
    f"post_rss={d['after_cycles']['peak_rss_bytes']} "
    f"cold_cpu={d['cold']['cpu_percent_of_one_core']}% "
    f"post_cpu={d['after_cycles']['cpu_percent_of_one_core']}% "
    f"cycles={d['cycles']} started={d['workers_started']}"
)
PY
  cat "$val_file"
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
}

# ---------------------------------------------------------------------------
# G0: Storage, functional KVM, exact commit SHA, working tree & preservation
# ---------------------------------------------------------------------------
df -BG "$EVIDENCE_DIR" >"$EVIDENCE_DIR/g0-storage.txt"
AVAIL_KB=$(df -Pk "$EVIDENCE_DIR" | awk 'NR==2 {print $4}')
if [ "$AVAIL_KB" -lt 2097152 ]; then
  echo "FAIL: insufficient free space in $EVIDENCE_DIR (${AVAIL_KB} KiB)" | tee "$EVIDENCE_DIR/g0-storage.validation.txt"
  exit 1
fi
echo "PASS: available_kib=$AVAIL_KB" >"$EVIDENCE_DIR/g0-storage.validation.txt"

python3 - <<'PY' >"$EVIDENCE_DIR/g0-kvm.txt" 2>"$EVIDENCE_DIR/g0-kvm.stderr.log"
import fcntl, os, sys
fd = os.open("/dev/kvm", os.O_RDWR)
try:
    ver = fcntl.ioctl(fd, 0xAE00)  # KVM_GET_API_VERSION
    if ver != 12:
        print(f"FAIL: unexpected KVM API version {ver}", file=sys.stderr)
        sys.exit(1)
    print(f"KVM functional: API version {ver}")
finally:
    os.close(fd)
PY

command -v krun >"$EVIDENCE_DIR/g0-krun-path.txt"
ldconfig -p | grep libkrun >"$EVIDENCE_DIR/g0-libkrun.txt"

git fetch origin fix/reconcile-hardening
if [ -n "$(git status --porcelain -- scripts/check_native.py)" ]; then
  git diff --cached -- scripts/check_native.py >"$EVIDENCE_DIR/g0-p70-staged-check_native.patch"
  git diff -- scripts/check_native.py >"$EVIDENCE_DIR/g0-p70-unstaged-check_native.patch"
  git stash push -m "p70-diagnostic-${RUN_TAG}" -- scripts/check_native.py
fi
if [ -n "$(git status --porcelain)" ]; then
  echo "FAIL: working tree is not clean:" | tee "$EVIDENCE_DIR/g0-git.validation.txt"
  git status --short | tee -a "$EVIDENCE_DIR/g0-git.validation.txt"
  exit 1
fi
git checkout "$TARGET_SHA"
ACTUAL_SHA=$(git rev-parse HEAD)
if [ "$ACTUAL_SHA" != "$TARGET_SHA" ]; then
  echo "FAIL: SHA mismatch $ACTUAL_SHA != $TARGET_SHA" | tee "$EVIDENCE_DIR/g0-git.validation.txt"
  exit 1
fi
{
  echo "commit=$ACTUAL_SHA"
  echo "rustc=$(rustc --version)"
  echo "cargo=$(cargo --version)"
  echo "podman=$(podman --version)"
  echo "uname=$(uname -a)"
  echo "script_sha256=$(sha256sum "$0" | awk '{print $1}')"
} >"$EVIDENCE_DIR/g0-environment.txt"

# ---------------------------------------------------------------------------
# G1: Rust regression, formatting, Clippy, release build, binary < 10 MiB
# ---------------------------------------------------------------------------
run_cmd g1-fmt 300 cargo fmt --check
run_cmd g1-clippy 600 cargo clippy --all-targets --locked -- -D warnings
run_cmd g1-test 600 cargo test --locked --no-fail-fast
run_cmd g1-build 900 cargo build --release --locked --bins --examples

STRIPPED_TMP="$EVIDENCE_DIR/workspaces-mcp-stripped"
strip -o "$STRIPPED_TMP" target/release/workspaces-mcp
BIN_BYTES=$(stat -c '%s' "$STRIPPED_TMP")
BIN_SHA256=$(sha256sum target/release/workspaces-mcp | awk '{print $1}')
STRIPPED_SHA256=$(sha256sum "$STRIPPED_TMP" | awk '{print $1}')
rm -f "$STRIPPED_TMP"
{
  echo "build_command=cargo build --release --locked --bins --examples"
  echo "release_binary_sha256=$BIN_SHA256"
  echo "stripped_binary_sha256=$STRIPPED_SHA256"
  echo "stripped_binary_bytes=$BIN_BYTES"
} >"$EVIDENCE_DIR/g1-binary-metadata.txt"

if [ "$BIN_BYTES" -ge $((10 * 1024 * 1024)) ]; then
  echo "FAIL: stripped binary ${BIN_BYTES} bytes >= 10 MiB" | tee "$EVIDENCE_DIR/g1-binary-size.validation.txt"
  exit 1
fi
echo "PASS: stripped_binary_bytes=${BIN_BYTES} (< 10 MiB)" >"$EVIDENCE_DIR/g1-binary-size.validation.txt"

# ---------------------------------------------------------------------------
# G0b: Immutable worker image provenance & actual krun container runtime probe
# ---------------------------------------------------------------------------
TMP_MOCK_CTX=$(mktemp -d "${TMPDIR:-/tmp}/wsmcp-mock-ctx.XXXXXX")
cp target/release/examples/mock_worker "$TMP_MOCK_CTX/mock_worker"
cat >"$TMP_MOCK_CTX/Containerfile" <<'DOCKER'
FROM scratch
COPY mock_worker /mock_worker
ENTRYPOINT ["/mock_worker"]
DOCKER
run_cmd g0-build-mock-image 300 podman build --pull=never \
  --label "io.workspaces-mcp.commit=$ACTUAL_SHA" \
  -t "$MOCK_IMAGE_TAG" "$TMP_MOCK_CTX"
rm -rf "$TMP_MOCK_CTX"

run_cmd g0-build-google-image 900 podman build \
  --label "io.workspaces-mcp.commit=$ACTUAL_SHA" \
  -t "$GOOGLE_IMAGE_TAG" -f workers/google-workspace/Containerfile .

MOCK_IMAGE_ID=$(podman image inspect --format '{{.Id}}' "$MOCK_IMAGE_TAG")
GOOGLE_IMAGE_ID=$(podman image inspect --format '{{.Id}}' "$GOOGLE_IMAGE_TAG")
{
  echo "commit=$ACTUAL_SHA"
  echo "mock_image_tag=$MOCK_IMAGE_TAG"
  echo "mock_image_id=$MOCK_IMAGE_ID"
  echo "google_image_tag=$GOOGLE_IMAGE_TAG"
  echo "google_image_id=$GOOGLE_IMAGE_ID"
  echo "google_version=$GOOGLE_VERSION"
} >"$EVIDENCE_DIR/g0-image-provenance.txt"

podman create --name "$PROBE_NAME" --runtime krun --network none \
  --label "io.workspaces-mcp.instance=probe-$$" \
  --entrypoint node "$GOOGLE_IMAGE_ID" -e "console.log('krun-ok')" \
  >"$EVIDENCE_DIR/g0-probe-create.stdout.log" 2>"$EVIDENCE_DIR/g0-probe-create.stderr.log"
ACTUAL_RUNTIME=$(podman inspect --format '{{.OCIRuntime}}' "$PROBE_NAME")
ACTUAL_LABEL=$(podman inspect --format '{{index .Config.Labels "io.workspaces-mcp.instance"}}' "$PROBE_NAME")
{
  echo "probe_oci_runtime=$ACTUAL_RUNTIME"
  echo "probe_instance_label=$ACTUAL_LABEL"
} >"$EVIDENCE_DIR/g0-probe-runtime.txt"
if [ "$ACTUAL_RUNTIME" != "krun" ]; then
  echo "FAIL: expected OCIRuntime=krun, got $ACTUAL_RUNTIME" | tee "$EVIDENCE_DIR/g0-probe.validation.txt"
  exit 1
fi
PROBE_OUT=$(timeout --signal=TERM --kill-after=10 60 podman start --attach "$PROBE_NAME")
echo "$PROBE_OUT" >"$EVIDENCE_DIR/g0-probe-stdout.log"
if [ "$PROBE_OUT" != "krun-ok" ]; then
  echo "FAIL: unexpected krun probe stdout: $PROBE_OUT" | tee "$EVIDENCE_DIR/g0-probe.validation.txt"
  exit 1
fi
podman rm "$PROBE_NAME" >/dev/null
echo "PASS: krun probe OCIRuntime=krun output=krun-ok" >"$EVIDENCE_DIR/g0-probe.validation.txt"

# ---------------------------------------------------------------------------
# G2: MicroVM isolation (krun, mock worker image, flat 6-check schema)
# ---------------------------------------------------------------------------
run_json_qual g2-microvm 300 python3 scripts/check_microvm.py --runtime krun --image "$MOCK_IMAGE_ID"
validate_microvm_json g2-microvm

# ---------------------------------------------------------------------------
# G3: Synthetic 100-cycle resource qualification (krun, mock worker image)
# ---------------------------------------------------------------------------
run_json_qual g3-idle-synthetic 1800 python3 scripts/measure_idle.py --runtime krun \
  --image "$MOCK_IMAGE_ID" --cycles 100 --settle 30 --seconds 180
validate_resource_json g3-idle-synthetic synthetic-mock

# ---------------------------------------------------------------------------
# G4: Managed Google worker (krun, immutable Google worker image)
# ---------------------------------------------------------------------------
run_json_qual g4-google-worker 300 python3 scripts/check_google_worker.py --runtime krun \
  --image "$GOOGLE_IMAGE_ID" --fake-google target/release/examples/fake_google
validate_google_worker_json g4-google-worker

# ---------------------------------------------------------------------------
# G5: Ten consecutive two-account native runs (krun)
# ---------------------------------------------------------------------------
for i in $(seq 1 10); do
  run_json_qual "g5-native-2-run${i}" 300 python3 scripts/check_native.py --runtime krun \
    --image "$GOOGLE_IMAGE_ID" --accounts 2
  validate_native_json "g5-native-2-run${i}" 2
done

# ---------------------------------------------------------------------------
# G6: Ten consecutive six-account native runs (krun)
# ---------------------------------------------------------------------------
for i in $(seq 1 10); do
  run_json_qual "g6-native-6-run${i}" 420 python3 scripts/check_native.py --runtime krun \
    --image "$GOOGLE_IMAGE_ID" --accounts 6
  validate_native_json "g6-native-6-run${i}" 6
done

# ---------------------------------------------------------------------------
# G7: Native mock-relay 100-cycle resource qualification (krun, mock image,
#     measure_idle.py built-in Echo server; no --fake-google)
# ---------------------------------------------------------------------------
run_json_qual g7-idle-native-mock 2400 python3 scripts/measure_idle.py --runtime krun --native \
  --image "$MOCK_IMAGE_ID" --cycles 100 --settle 30 --seconds 180
validate_resource_json g7-idle-native-mock native-mock-relay

echo "ALL GROUPS G0-G7 PASSED. Evidence directory: $EVIDENCE_DIR"
