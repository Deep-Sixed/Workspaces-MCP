#!/usr/bin/env bash
# Standalone P70 KVM/krun qualification runner for Workspaces MCP.
#
# Usage:
#   scripts/qualify_p70.sh --sha <40-hex-commit-sha> \
#     [--evidence-root <dir>] [--expected-script-sha256 <hex>]
#
# Enforces P1-01..P1-08 and P2-03..P2-05:
#   - Explicit full 40-hex SHA; detached clean git worktree (never modifies user tree)
#   - Private (0700), unique timestamped evidence directory & isolated CARGO_TARGET_DIR
#   - Static x86_64-unknown-linux-musl mock_worker built with examples/Containerfile
#   - Strictly ownership-scoped cleanup (registered run instances/containers/pgids only)
#   - Per-worker actual OCIRuntime=krun capture (including short-lived sign-in workers)
#     reconciled against an independent podman events observer
#   - README validation order: G0 -> G1 -> G2 -> G3 (synthetic idle) ->
#     G4 (build Google image + managed worker) -> G5 (10x 2-acct native) ->
#     G6 (10x 6-acct native) -> G7 (native mock-relay idle)
#   - Zero Python assert statements; complete per-gate schema & manifest reconciliation
set -euo pipefail
umask 077

SCRIPT_PATH="$(readlink -f "$0")"
REPO_ROOT="$(git rev-parse --show-toplevel)"
TARGET_SHA=""
EVIDENCE_ROOT="${EVIDENCE_ROOT:-$REPO_ROOT/evidence}"
EXPECTED_SCRIPT_SHA256=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --sha)
      TARGET_SHA="${2:-}"; shift 2 ;;
    --evidence-root)
      EVIDENCE_ROOT="${2:-}"; shift 2 ;;
    --expected-script-sha256)
      EXPECTED_SCRIPT_SHA256="${2:-}"; shift 2 ;;
    *)
      echo "FAIL: unknown argument: $1" >&2
      echo "Usage: $0 --sha <40-hex-sha> [--evidence-root <dir>] [--expected-script-sha256 <hex>]" >&2
      exit 1 ;;
  esac
done

# P1-08: Require explicit full 40-hex commit SHA.
if ! [[ "$TARGET_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "FAIL: --sha must be an explicit 40-character lowercase hex commit SHA (got: '${TARGET_SHA}')" >&2
  exit 1
fi

# P1-08: Verify runbook checksum before execution if provided.
ACTUAL_SCRIPT_SHA256="$(sha256sum "$SCRIPT_PATH" | awk '{print $1}')"
if [ -n "$EXPECTED_SCRIPT_SHA256" ] && [ "$ACTUAL_SCRIPT_SHA256" != "$EXPECTED_SCRIPT_SHA256" ]; then
  echo "FAIL: runbook SHA-256 mismatch: actual=$ACTUAL_SCRIPT_SHA256 expected=$EXPECTED_SCRIPT_SHA256" >&2
  exit 1
fi

REAL_PODMAN="${PODMAN_BIN:-$(command -v podman || true)}"
if [ -z "$REAL_PODMAN" ] || [ ! -x "$REAL_PODMAN" ]; then
  echo "FAIL: podman executable not found" >&2
  exit 1
fi

# P1-05: Generate unique qualification-run identity (valid_name compatible: q + 8 hex).
RUN_ID="q$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE_DIR="${EVIDENCE_ROOT}/${TARGET_SHA:0:12}-${RUN_STAMP}-${RUN_ID}"

mkdir -p -m 0700 "$EVIDENCE_ROOT"
mkdir -m 0700 "$EVIDENCE_DIR"
mkdir -m 0700 "$EVIDENCE_DIR/bin"
test -w "$EVIDENCE_DIR"

WORKTREE="$EVIDENCE_DIR/worktree"
export CARGO_TARGET_DIR="$EVIDENCE_DIR/target"
mkdir -m 0700 "$CARGO_TARGET_DIR"

OWNED_INSTANCES="$EVIDENCE_DIR/owned-instances.txt"
OWNED_CONTAINERS="$EVIDENCE_DIR/owned-containers.txt"
OWNED_PGIDS="$EVIDENCE_DIR/owned-pgids.txt"
WORKER_REGISTRY="$EVIDENCE_DIR/worker-registry.jsonl"
PODMAN_EVENTS="$EVIDENCE_DIR/podman-events.jsonl"
: >"$OWNED_INSTANCES"
: >"$OWNED_CONTAINERS"
: >"$OWNED_PGIDS"
: >"$WORKER_REGISTRY"
: >"$PODMAN_EVENTS"

EVENTS_PID=""
CLEANUP_RAN=0
CLEANUP_VERIFIED=0

register_instance() {
  local inst="$1"
  if ! grep -Fxq "$inst" "$OWNED_INSTANCES"; then
    echo "$inst" >>"$OWNED_INSTANCES"
  fi
}

# Bounded inventory capture; NEVER treats podman failure as an empty inventory (P1-05).
capture_inventory() {
  local out_file="$1"
  local err_file="${out_file}.stderr.log"
  local rc=0
  timeout --signal=TERM --kill-after=10 30 "$REAL_PODMAN" ps --all \
    --format '{{.ID}} {{.Names}} {{.Labels}}' >"$out_file" 2>"$err_file" || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "UNAVAILABLE (podman ps exit=$rc)" >"$out_file"
    return 1
  fi
  return 0
}

# Ownership-scoped cleanup: ONLY removes containers/processes positively owned by THIS run.
run_owned_cleanup() {
  local cleanup_rc=0
  local cleanup_json="$EVIDENCE_DIR/cleanup-status.json"
  local removed_containers=()
  local failed_removals=()
  local remaining_owned=()
  local inventory_status="OK"

  # 1. Stop independent podman events observer first.
  if [ -n "$EVENTS_PID" ] && kill -0 "$EVENTS_PID" 2>/dev/null; then
    kill -TERM "$EVENTS_PID" 2>/dev/null || true
    timeout 5 tail --pid="$EVENTS_PID" -f /dev/null 2>/dev/null || kill -KILL "$EVENTS_PID" 2>/dev/null || true
  fi

  # 2. Terminate independently grouped descendants registered in owned-pgids.txt.
  if [ -s "$OWNED_PGIDS" ]; then
    while IFS= read -r pgid; do
      [ -z "$pgid" ] && continue
      kill -TERM -- "-$pgid" 2>/dev/null || true
    done <"$OWNED_PGIDS"
    sleep 1
    while IFS= read -r pgid; do
      [ -z "$pgid" ] && continue
      kill -KILL -- "-$pgid" 2>/dev/null || true
    done <"$OWNED_PGIDS"
  fi

  # 3. Collect ONLY containers positively registered in owned-containers.txt OR
  #    matching an exact io.workspaces-mcp.instance value in owned-instances.txt.
  local candidates_file="$EVIDENCE_DIR/.cleanup-candidates.tmp"
  : >"$candidates_file"
  if [ -s "$OWNED_CONTAINERS" ]; then
    cat "$OWNED_CONTAINERS" >>"$candidates_file"
  fi
  if [ -s "$OWNED_INSTANCES" ]; then
    while IFS= read -r inst; do
      [ -z "$inst" ] && continue
      local found=""
      if ! found=$(timeout --signal=TERM --kill-after=10 30 "$REAL_PODMAN" ps --all --quiet \
        --filter "label=io.workspaces-mcp.instance=${inst}" 2>/dev/null); then
        inventory_status="UNAVAILABLE"
        cleanup_rc=1
      elif [ -n "$found" ]; then
        echo "$found" >>"$candidates_file"
      fi
    done <"$OWNED_INSTANCES"
  fi

  if [ -s "$candidates_file" ]; then
    while IFS= read -r cid; do
      [ -z "$cid" ] && continue
      if timeout --signal=TERM --kill-after=10 30 "$REAL_PODMAN" container exists "$cid" >/dev/null 2>&1; then
        if timeout --signal=TERM --kill-after=10 30 "$REAL_PODMAN" rm -f --time=0 "$cid" >/dev/null 2>&1; then
          removed_containers+=("$cid")
        else
          failed_removals+=("$cid")
          cleanup_rc=1
        fi
      fi
    done < <(sort -u "$candidates_file")
  fi
  rm -f "$candidates_file"

  # 4. Verify zero run-owned containers remain (failing closed if inventory fails).
  if [ -s "$OWNED_INSTANCES" ]; then
    while IFS= read -r inst; do
      [ -z "$inst" ] && continue
      local left=""
      if ! left=$(timeout --signal=TERM --kill-after=10 30 "$REAL_PODMAN" ps --all --quiet \
        --filter "label=io.workspaces-mcp.instance=${inst}" 2>/dev/null); then
        inventory_status="UNAVAILABLE"
        cleanup_rc=1
      elif [ -n "$left" ]; then
        while IFS= read -r lcid; do
          [ -n "$lcid" ] && remaining_owned+=("$lcid")
        done <<< "$left"
        cleanup_rc=1
      fi
    done <"$OWNED_INSTANCES"
  fi

  # 5. Remove detached qualification worktree (never touches user repo).
  if [ -d "$WORKTREE" ]; then
    timeout --signal=TERM --kill-after=10 30 git -C "$REPO_ROOT" worktree remove --force "$WORKTREE" >/dev/null 2>&1 || cleanup_rc=1
  fi

  python3 - "$cleanup_json" "$RUN_ID" "$cleanup_rc" "$inventory_status" \
    "${#removed_containers[@]}" "${#failed_removals[@]}" "${#remaining_owned[@]}" <<'PY'
import json, sys, datetime
out, run_id, rc, inv, n_rem, n_fail, n_left = sys.argv[1:]
doc = {
    "run_id": run_id,
    "cleanup_exit_code": int(rc),
    "inventory_status": inv,
    "removed_owned_containers_count": int(n_rem),
    "failed_removals_count": int(n_fail),
    "remaining_owned_containers_count": int(n_left),
    "status": "PASS" if int(rc) == 0 and inv == "OK" and int(n_left) == 0 else "FAIL",
    "finished_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
open(out, "w").write(json.dumps(doc, indent=2) + "\n")
PY

  if [ "$cleanup_rc" -eq 0 ] && [ "$inventory_status" = "OK" ]; then
    CLEANUP_VERIFIED=1
    return 0
  fi
  return 1
}

cleanup_trap() {
  local orig_rc=$?
  if [ "$CLEANUP_RAN" -eq 1 ]; then
    exit "$orig_rc"
  fi
  CLEANUP_RAN=1
  set +e
  local c_rc=0
  run_owned_cleanup || c_rc=$?
  if [ "$orig_rc" -ne 0 ]; then
    exit "$orig_rc"
  fi
  exit "$c_rc"
}
trap cleanup_trap EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Build transparent podman-trace wrapper (P1-04 & P1-05): records every worker's
# container_id, image_id, actual OCIRuntime, instance/workspace labels, gate, and
# repetition (including short-lived sign-in workers) and registers container IDs.
PODMAN_TRACE="$EVIDENCE_DIR/bin/podman-trace"
cat >"$PODMAN_TRACE" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
REAL_PODMAN="${WSMCP_REAL_PODMAN:?}"
REGISTRY="${WSMCP_WORKER_REGISTRY:?}"
OWNED_CONTAINERS="${WSMCP_OWNED_CONTAINERS:?}"
GATE="${WSMCP_CURRENT_GATE:-unknown}"
REP="${WSMCP_CURRENT_REP:-1}"

cmd="${1:-}"
if [ "$cmd" = "run" ]; then
  cname=""
  inst=""
  ws=""
  args=("$@")
  for ((i=0; i<${#args[@]}; i++)); do
    a="${args[$i]}"
    case "$a" in
      --name=*) cname="${a#--name=}" ;;
      --name) cname="${args[$((i+1))]:-}" ;;
      --label=io.workspaces-mcp.instance=*) inst="${a#--label=io.workspaces-mcp.instance=}" ;;
      --label=io.workspaces-mcp.workspace=*) ws="${a#--label=io.workspaces-mcp.workspace=}" ;;
      --label)
        nxt="${args[$((i+1))]:-}"
        case "$nxt" in
          io.workspaces-mcp.instance=*) inst="${nxt#io.workspaces-mcp.instance=}" ;;
          io.workspaces-mcp.workspace=*) ws="${nxt#io.workspaces-mcp.workspace=}" ;;
        esac ;;
    esac
  done
  if [ -n "$cname" ]; then
    echo "$cname" >>"$OWNED_CONTAINERS"
    # Background inspector captures actual OCIRuntime & immutable Image ID as soon as container exists.
    (
      for _ in $(seq 1 80); do
        if info=$("$REAL_PODMAN" inspect --format '{{.Id}}|{{.Image}}|{{.OCIRuntime}}|{{index .Config.Labels "io.workspaces-mcp.instance"}}|{{index .Config.Labels "io.workspaces-mcp.workspace"}}' "$cname" 2>/dev/null); then
          IFS='|' read -r cid img rt l_inst l_ws <<< "$info"
          [ -n "$cid" ] && echo "$cid" >>"$OWNED_CONTAINERS"
          python3 - "$REGISTRY" "$cid" "$cname" "$img" "$rt" "${l_inst:-$inst}" "${l_ws:-$ws}" "$GATE" "$REP" <<'PY'
import datetime, json, sys
reg, cid, cname, img, rt, inst, ws, gate, rep = sys.argv[1:]
rec = {
    "action": "start",
    "ts_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    "container_id": cid,
    "container_name": cname,
    "image_id": img,
    "oci_runtime": rt,
    "instance": inst,
    "workspace": ws,
    "gate": gate,
    "repetition": rep,
}
with open(reg, "a") as fh:
    fh.write(json.dumps(rec) + "\n")
PY
          exit 0
        fi
        sleep 0.05
      done
    ) &
  fi
  exec "$REAL_PODMAN" "$@"
elif [ "$cmd" = "rm" ]; then
  rc=0
  "$REAL_PODMAN" "$@" || rc=$?
  python3 - "$REGISTRY" "$GATE" "$REP" "$rc" "$@" <<'PY'
import datetime, json, sys
reg, gate, rep, rc = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
target = sys.argv[-1] if len(sys.argv) > 5 else ""
rec = {
    "action": "remove",
    "ts_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    "target": target,
    "exit_code": rc,
    "gate": gate,
    "repetition": rep,
}
with open(reg, "a") as fh:
    fh.write(json.dumps(rec) + "\n")
PY
  exit "$rc"
else
  exec "$REAL_PODMAN" "$@"
fi
WRAPPER
chmod 0700 "$PODMAN_TRACE"

export WSMCP_REAL_PODMAN="$REAL_PODMAN"
export WSMCP_WORKER_REGISTRY="$WORKER_REGISTRY"
export WSMCP_OWNED_CONTAINERS="$OWNED_CONTAINERS"

record_args() {
  local args_file="$1"; shift
  printf '%q ' "$@" >"$args_file"
  printf '\n' >>"$args_file"
}

run_in_group() {
  local limit_sec="$1"; shift
  local out="$1"; shift
  local err="$1"; shift
  local rc=0
  setsid timeout --signal=TERM --kill-after=30 "$limit_sec" "$@" >"$out" 2>"$err" &
  local pid=$!
  echo "$pid" >>"$OWNED_PGIDS"
  wait "$pid" || rc=$?
  return "$rc"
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
  run_in_group "$limit_sec" "$out" "$err" "$@" || rc=$?
  echo "$rc" >"$rc_file"
  if [ "$rc" -ne 0 ]; then
    echo "FAIL: command exited with code $rc (timeout=${limit_sec}s)" | tee "$val_file"
    exit "$rc"
  fi
  echo "PASS: command exited 0 (timeout=${limit_sec}s)" >"$val_file"
  echo "[$name] PASS exit=0"
}

run_json_gate() {
  local name="$1"; shift
  local limit_sec="$1"; shift
  local gate_label="$1"; shift
  local rep_label="$1"; shift
  local validator_mode="$1"; shift
  local validator_extra="$1"; shift
  local args_file="$EVIDENCE_DIR/${name}.args.txt"
  local out="$EVIDENCE_DIR/${name}.json"
  local err="$EVIDENCE_DIR/${name}.stderr.log"
  local rc_file="$EVIDENCE_DIR/${name}.exitcode"
  local val_file="$EVIDENCE_DIR/${name}.validation.txt"
  record_args "$args_file" "$@"
  export WSMCP_CURRENT_GATE="$gate_label"
  export WSMCP_CURRENT_REP="$rep_label"
  local rc=0
  run_in_group "$limit_sec" "$out" "$err" "$@" || rc=$?
  echo "$rc" >"$rc_file"

  # P2-05: Validate partial reports even when producer fails, preserving original rc.
  local v_rc=0
  if [ -s "$out" ]; then
    # shellcheck disable=SC2086
    python3 "$WORKTREE/scripts/qualify_validate.py" "$validator_mode" "$out" $validator_extra >"$val_file" 2>&1 || v_rc=$?
  else
    echo "FAIL: producer exited $rc with empty JSON output" >"$val_file"
    v_rc=1
  fi
  cat "$val_file"

  # P1-05: Capture post-gate inventory; fail closed if inventory unavailable.
  if ! capture_inventory "$EVIDENCE_DIR/${name}.post-inventory.txt"; then
    echo "FAIL: post-gate inventory unavailable after $name" >&2
    exit 1
  fi

  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
  if [ "$v_rc" -ne 0 ]; then
    exit "$v_rc"
  fi
}

# ---------------------------------------------------------------------------
# G0: Baseline inventory, clean detached worktree, KVM, krun probe, events observer
# ---------------------------------------------------------------------------
if ! capture_inventory "$EVIDENCE_DIR/baseline-inventory.txt"; then
  echo "FAIL: baseline container inventory unavailable" >&2
  exit 1
fi

df -BG "$EVIDENCE_DIR" >"$EVIDENCE_DIR/g0-storage.txt"
AVAIL_KB=$(df -Pk "$EVIDENCE_DIR" | awk 'NR==2 {print $4}')
if [ "$AVAIL_KB" -lt 2097152 ]; then
  echo "FAIL: insufficient free space in $EVIDENCE_DIR (${AVAIL_KB} KiB)" | tee "$EVIDENCE_DIR/g0-storage.validation.txt"
  exit 1
fi
echo "PASS: available_kib=$AVAIL_KB" >"$EVIDENCE_DIR/g0-storage.validation.txt"

# P1-08: Create clean detached worktree at exact TARGET_SHA (user tree untouched).
git -C "$REPO_ROOT" worktree add --detach "$WORKTREE" "$TARGET_SHA" >"$EVIDENCE_DIR/g0-worktree.stdout.log" 2>"$EVIDENCE_DIR/g0-worktree.stderr.log"
cd "$WORKTREE"
ACTUAL_SHA="$(git rev-parse HEAD)"
if [ "$ACTUAL_SHA" != "$TARGET_SHA" ]; then
  echo "FAIL: worktree SHA mismatch $ACTUAL_SHA != $TARGET_SHA" >&2
  exit 1
fi
if [ -n "$(git status --porcelain)" ]; then
  echo "FAIL: detached worktree is not clean" >&2
  exit 1
fi

# Start independent podman events observer for P1-04 reconciliation.
"$REAL_PODMAN" events --format json \
  --filter event=create --filter event=start --filter event=die --filter event=remove \
  >"$PODMAN_EVENTS" 2>"$EVIDENCE_DIR/podman-events.stderr.log" &
EVENTS_PID=$!

# Functional KVM ioctl check.
python3 - <<'PY' >"$EVIDENCE_DIR/g0-kvm.stdout.log" 2>"$EVIDENCE_DIR/g0-kvm.stderr.log"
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
echo "PASS: KVM_GET_API_VERSION=12" >"$EVIDENCE_DIR/g0-kvm.validation.txt"

command -v krun >"$EVIDENCE_DIR/g0-krun-path.txt"
ldconfig -p | grep libkrun >"$EVIDENCE_DIR/g0-libkrun.txt"

# Record full toolchain, build config, linker, and build-input digests (P1-08).
{
  echo "run_id=$RUN_ID"
  echo "commit=$ACTUAL_SHA"
  echo "script_path=$SCRIPT_PATH"
  echo "script_sha256=$ACTUAL_SCRIPT_SHA256"
  echo "rustc_verbose=$(rustc -vV | tr '\n' ';')"
  echo "cargo=$(cargo --version)"
  echo "podman=$("$REAL_PODMAN" --version)"
  echo "uname=$(uname -a)"
  echo "cargo_target_dir=$CARGO_TARGET_DIR"
  echo "rustflags=${RUSTFLAGS:-<unset>}"
  echo "cargo_lock_sha256=$(sha256sum Cargo.lock | awk '{print $1}')"
  echo "examples_containerfile_sha256=$(sha256sum examples/Containerfile | awk '{print $1}')"
  echo "google_containerfile_sha256=$(sha256sum workers/google-workspace/Containerfile | awk '{print $1}')"
} >"$EVIDENCE_DIR/g0-provenance.txt"

# ---------------------------------------------------------------------------
# G1: Rust formatting, Clippy, tests, release build, binary < 10 MiB & SHA-256
# ---------------------------------------------------------------------------
run_cmd g1-fmt 300 cargo fmt --check
run_cmd g1-clippy 600 cargo clippy --all-targets --locked -- -D warnings
run_cmd g1-test 600 cargo test --locked --no-fail-fast
run_cmd g1-build 900 cargo build --release --locked --bins --examples

RELEASE_BIN="$CARGO_TARGET_DIR/release/workspaces-mcp"
FAKE_GOOGLE_BIN="$CARGO_TARGET_DIR/release/examples/fake_google"
STRIPPED_TMP="$EVIDENCE_DIR/workspaces-mcp-stripped"
strip -o "$STRIPPED_TMP" "$RELEASE_BIN"
BIN_BYTES=$(stat -c '%s' "$STRIPPED_TMP")
BIN_SHA256=$(sha256sum "$RELEASE_BIN" | awk '{print $1}')
STRIPPED_SHA256=$(sha256sum "$STRIPPED_TMP" | awk '{print $1}')
rm -f "$STRIPPED_TMP"
{
  echo "build_command=cargo build --release --locked --bins --examples"
  echo "release_binary=$RELEASE_BIN"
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
# G2 (README step 1): Build static musl mock_worker + examples/Containerfile
#     (P1-07), run krun probe, and run MicroVM isolation (check_microvm.py)
# ---------------------------------------------------------------------------
if ! rustup target list --installed | grep -Fxq "x86_64-unknown-linux-musl"; then
  echo "FAIL: Rust target x86_64-unknown-linux-musl is not installed" >&2
  exit 1
fi
run_cmd g2-build-mock-worker 600 cargo build --release --locked \
  --example mock_worker --target x86_64-unknown-linux-musl

MUSL_MOCK_BIN="$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/examples/mock_worker"
MUSL_MOCK_SHA256=$(sha256sum "$MUSL_MOCK_BIN" | awk '{print $1}')
# P1-07: Verify zero dynamic runtime dependencies.
if command -v readelf >/dev/null 2>&1; then
  if readelf -d "$MUSL_MOCK_BIN" 2>/dev/null | grep -q "(NEEDED)"; then
    echo "FAIL: mock_worker has dynamic NEEDED dependencies" >&2
    exit 1
  fi
fi
{
  echo "mock_worker_target=x86_64-unknown-linux-musl"
  echo "mock_worker_sha256=$MUSL_MOCK_SHA256"
} >"$EVIDENCE_DIR/g2-mock-binary.txt"

# Stage into worktree target path expected by reviewed examples/Containerfile.
mkdir -p "$WORKTREE/target/x86_64-unknown-linux-musl/release/examples"
cp "$MUSL_MOCK_BIN" "$WORKTREE/target/x86_64-unknown-linux-musl/release/examples/mock_worker"

MOCK_IMAGE_TAG="localhost/workspaces-mcp-mock:${RUN_ID}"
run_cmd g2-build-mock-image 300 "$REAL_PODMAN" build --pull=never \
  --label "io.workspaces-mcp.commit=$ACTUAL_SHA" \
  --label "io.workspaces-mcp.run=$RUN_ID" \
  -t "$MOCK_IMAGE_TAG" -f examples/Containerfile .

MOCK_IMAGE_ID=$("$REAL_PODMAN" image inspect --format '{{.Id}}' "$MOCK_IMAGE_TAG")
MOCK_IMAGE_COMMIT=$("$REAL_PODMAN" image inspect --format '{{index .Config.Labels "io.workspaces-mcp.commit"}}' "$MOCK_IMAGE_ID")
if [ "$MOCK_IMAGE_COMMIT" != "$ACTUAL_SHA" ]; then
  echo "FAIL: mock image commit label '$MOCK_IMAGE_COMMIT' != '$ACTUAL_SHA'" >&2
  exit 1
fi

# Verify actual krun execution on the immutable mock image before running gates.
PROBE_INST="${RUN_ID}-probe"
PROBE_NAME="wsmcp-${PROBE_INST}"
register_instance "$PROBE_INST"
echo "$PROBE_NAME" >>"$OWNED_CONTAINERS"
"$REAL_PODMAN" create --name "$PROBE_NAME" --runtime krun --network none \
  --label "io.workspaces-mcp.instance=$PROBE_INST" \
  --label "io.workspaces-mcp.workspace=probe" \
  "$MOCK_IMAGE_ID" >"$EVIDENCE_DIR/g0-probe-create.stdout.log" 2>"$EVIDENCE_DIR/g0-probe-create.stderr.log"
PROBE_RUNTIME=$("$REAL_PODMAN" inspect --format '{{.OCIRuntime}}' "$PROBE_NAME")
echo "probe_oci_runtime=$PROBE_RUNTIME" >"$EVIDENCE_DIR/g0-probe-runtime.txt"
if [ "$PROBE_RUNTIME" != "krun" ]; then
  echo "FAIL: probe OCIRuntime=$PROBE_RUNTIME != krun" | tee "$EVIDENCE_DIR/g0-probe.validation.txt"
  exit 1
fi
# Send empty stdin EOF so mock_worker exits cleanly inside krun.
timeout --signal=TERM --kill-after=10 60 "$REAL_PODMAN" start --attach "$PROBE_NAME" </dev/null \
  >"$EVIDENCE_DIR/g0-probe.stdout.log" 2>"$EVIDENCE_DIR/g0-probe.stderr.log"
"$REAL_PODMAN" rm "$PROBE_NAME" >/dev/null
echo "PASS: krun probe OCIRuntime=krun exited cleanly" >"$EVIDENCE_DIR/g0-probe.validation.txt"

G2_INST="${RUN_ID}-g2"
register_instance "$G2_INST"
run_json_gate g2-microvm 300 g2 1 "microvm" "" \
  python3 scripts/check_microvm.py --binary "$RELEASE_BIN" --podman "$PODMAN_TRACE" \
  --runtime krun --image "$MOCK_IMAGE_ID" --instance "$G2_INST"

# ---------------------------------------------------------------------------
# G3 (README step 1/2): Synthetic 100-cycle idle qualification BEFORE Google image
# ---------------------------------------------------------------------------
G3_INST="${RUN_ID}-g3"
register_instance "$G3_INST"
run_json_gate g3-idle-synthetic 1800 g3 1 \
  "resource" "$ACTUAL_SHA $BIN_SHA256 krun $MOCK_IMAGE_ID synthetic-mock" \
  python3 scripts/measure_idle.py --binary "$RELEASE_BIN" --podman "$PODMAN_TRACE" \
  --runtime krun --image "$MOCK_IMAGE_ID" --instance "$G3_INST" \
  --cycles 100 --settle 30 --seconds 180

# ---------------------------------------------------------------------------
# G4 (README step 2): Build Google worker image + Managed Google worker
# ---------------------------------------------------------------------------
GOOGLE_IMAGE_TAG="localhost/workspaces-mcp-google:${RUN_ID}"
run_cmd g4-build-google-image 900 "$REAL_PODMAN" build \
  --label "io.workspaces-mcp.commit=$ACTUAL_SHA" \
  --label "io.workspaces-mcp.run=$RUN_ID" \
  -t "$GOOGLE_IMAGE_TAG" -f workers/google-workspace/Containerfile .

GOOGLE_IMAGE_ID=$("$REAL_PODMAN" image inspect --format '{{.Id}}' "$GOOGLE_IMAGE_TAG")
GOOGLE_IMAGE_COMMIT=$("$REAL_PODMAN" image inspect --format '{{index .Config.Labels "io.workspaces-mcp.commit"}}' "$GOOGLE_IMAGE_ID")
if [ "$GOOGLE_IMAGE_COMMIT" != "$ACTUAL_SHA" ]; then
  echo "FAIL: google image commit label '$GOOGLE_IMAGE_COMMIT' != '$ACTUAL_SHA'" >&2
  exit 1
fi
{
  echo "mock_image_tag=$MOCK_IMAGE_TAG"
  echo "mock_image_id=$MOCK_IMAGE_ID"
  echo "mock_image_commit=$MOCK_IMAGE_COMMIT"
  echo "google_image_tag=$GOOGLE_IMAGE_TAG"
  echo "google_image_id=$GOOGLE_IMAGE_ID"
  echo "google_image_commit=$GOOGLE_IMAGE_COMMIT"
} >"$EVIDENCE_DIR/image-provenance.txt"

G4_INST="${RUN_ID}-g4"
register_instance "$G4_INST"
run_json_gate g4-google-worker 300 g4 1 "google-worker" "" \
  python3 scripts/check_google_worker.py --binary "$RELEASE_BIN" --podman "$PODMAN_TRACE" \
  --runtime krun --image "$GOOGLE_IMAGE_ID" --fake-google "$FAKE_GOOGLE_BIN" --instance "$G4_INST"

# ---------------------------------------------------------------------------
# G5: Ten consecutive two-account native runs (krun)
# ---------------------------------------------------------------------------
for i in $(seq 1 10); do
  G5_INST="${RUN_ID}-g5-r${i}"
  register_instance "$G5_INST"
  run_json_gate "g5-native-2-run${i}" 300 g5 "$i" "native" "2" \
    python3 scripts/check_native.py --binary "$RELEASE_BIN" --podman "$PODMAN_TRACE" \
    --runtime krun --image "$GOOGLE_IMAGE_ID" --fake-google "$FAKE_GOOGLE_BIN" \
    --accounts 2 --instance "$G5_INST"
done

# ---------------------------------------------------------------------------
# G6: Ten consecutive six-account native runs (krun)
# ---------------------------------------------------------------------------
for i in $(seq 1 10); do
  G6_INST="${RUN_ID}-g6-r${i}"
  register_instance "$G6_INST"
  run_json_gate "g6-native-6-run${i}" 420 g6 "$i" "native" "6" \
    python3 scripts/check_native.py --binary "$RELEASE_BIN" --podman "$PODMAN_TRACE" \
    --runtime krun --image "$GOOGLE_IMAGE_ID" --fake-google "$FAKE_GOOGLE_BIN" \
    --accounts 6 --instance "$G6_INST"
done

# ---------------------------------------------------------------------------
# G7: Native mock-relay 100-cycle idle qualification (mock image, no --fake-google)
# ---------------------------------------------------------------------------
G7_INST="${RUN_ID}-g7"
register_instance "$G7_INST"
run_json_gate g7-idle-native-mock 2400 g7 1 \
  "resource" "$ACTUAL_SHA $BIN_SHA256 krun $MOCK_IMAGE_ID native-mock-relay" \
  python3 scripts/measure_idle.py --binary "$RELEASE_BIN" --podman "$PODMAN_TRACE" \
  --runtime krun --native --image "$MOCK_IMAGE_ID" --instance "$G7_INST" \
  --cycles 100 --settle 30 --seconds 180

# ---------------------------------------------------------------------------
# Final reconciliation: worker runtimes + complete manifest + cleanup BEFORE PASS
# ---------------------------------------------------------------------------
python3 "$WORKTREE/scripts/qualify_validate.py" workers \
  "$WORKER_REGISTRY" "$PODMAN_EVENTS" krun "$OWNED_INSTANCES" \
  >"$EVIDENCE_DIR/worker-runtime-reconciliation.validation.txt" 2>&1
cat "$EVIDENCE_DIR/worker-runtime-reconciliation.validation.txt"

python3 "$WORKTREE/scripts/qualify_validate.py" manifest "$EVIDENCE_DIR" \
  >"$EVIDENCE_DIR/manifest-reconciliation.validation.txt" 2>&1
cat "$EVIDENCE_DIR/manifest-reconciliation.validation.txt"

# Run cleanup explicitly BEFORE emitting final PASS (P1-05).
CLEANUP_RAN=1
if ! run_owned_cleanup; then
  echo "FAIL: post-run cleanup verification failed. See $EVIDENCE_DIR/cleanup-status.json" >&2
  exit 1
fi

echo "FINAL_STATUS=PASS evidence_dir=$EVIDENCE_DIR run_id=$RUN_ID commit=$ACTUAL_SHA"
