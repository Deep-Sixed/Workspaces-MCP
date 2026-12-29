#!/usr/bin/env bash
# Standalone P70 KVM/krun qualification runner for Workspaces MCP.
#
# Usage:
#   scripts/qualify_p70.sh --sha <40-hex-commit-sha> \
#     --expected-script-sha256 <64-hex> \
#     --expected-validator-sha256 <64-hex> \
#     [--evidence-root <dir>]
#
# Enforces P1-01..P1-08, Residual P1-07, and P2-03..P2-08:
#   - Inherited Git/Cargo/Rust/linker/wrapper environment sanitized BEFORE git discovery
#   - Mandatory explicit 40-hex commit SHA plus mandatory runner & validator SHA-256
#   - Invoked artifacts verified byte-for-byte against the pinned detached worktree
#   - Symlink-free, fd-verified, private (0700), owner-verified, git-excluded evidence dir
#   - Isolated CARGO_TARGET_DIR and recorded effective Cargo configs, tool identities & inputs
#   - Static x86_64-unknown-linux-musl mock_worker retained & verified via readelf -h/-d/-l
#   - Global-option-aware two-step trace-podman (create -> inspect -> exec start)
#     checking runtime/image/instance/workspace BEFORE attach, with 3-tuple ownership
#   - Pidfd + exact run-token cleanup & observer shutdown (no cmdline fallback, bounded deadlines)
#   - README order (37 gates): G0 -> G1 -> G2 -> G3 (synthetic idle) ->
#     G4 (Google image + managed worker) -> G5 (10x 2-acct native) ->
#     G6 (10x 6-acct native) -> G7 (native mock-relay idle) ->
#     worker-runtime-reconciliation -> cleanup-verification
#   - Zero Python assert statements; canonical plan & retained artifact manifest reconciliation
set -euo pipefail
umask 077

# P1-08: Sanitize inherited compiler, Cargo, linker, wrapper, and Git overrides
# BEFORE any git discovery or path resolution.
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER \
  RUSTC RUSTDOC RUSTDOCFLAGS RUSTUP_TOOLCHAIN RUSTC_BOOTSTRAP \
  CC CXX CFLAGS CXXFLAGS LDFLAGS AR RANLIB LINK LD_PRELOAD LD_LIBRARY_PATH \
  CARGO_BUILD_TARGET CARGO_BUILD_RUSTFLAGS CARGO_BUILD_JOBS \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER \
  GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_ALTERNATE_OBJECT_DIRECTORIES \
  GIT_OBJECT_DIRECTORY GIT_COMMON_DIR GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM \
  GIT_CONFIG_NOSYSTEM GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_CONFIG || true
while IFS='=' read -r var_name _; do
  case "$var_name" in
    CARGO_HOME) ;;
    GIT_*|RUSTC_*|CARGO_*)
      unset "$var_name" || true ;;
  esac
done < <(env)
export CARGO_INCREMENTAL=0

# Canonicalize paths BEFORE any directory change (P1-08).
SCRIPT_PATH="$(readlink -f "$0")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"
INVOKED_VALIDATOR="$(readlink -f "$SCRIPT_DIR/qualify_validate.py")"
REPO_ROOT="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel)"
REPO_ROOT="$(readlink -f "$REPO_ROOT")"

TARGET_SHA=""
EVIDENCE_ROOT="${EVIDENCE_ROOT:-$REPO_ROOT/evidence}"
EXPECTED_SCRIPT_SHA256=""
EXPECTED_VALIDATOR_SHA256=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --sha)
      TARGET_SHA="${2:-}"; shift 2 ;;
    --evidence-root)
      EVIDENCE_ROOT="${2:-}"; shift 2 ;;
    --expected-script-sha256)
      EXPECTED_SCRIPT_SHA256="${2:-}"; shift 2 ;;
    --expected-validator-sha256)
      EXPECTED_VALIDATOR_SHA256="${2:-}"; shift 2 ;;
    *)
      echo "FAIL: unknown argument: $1" >&2
      echo "Usage: $0 --sha <40-hex-sha> --expected-script-sha256 <64-hex> --expected-validator-sha256 <64-hex> [--evidence-root <dir>]" >&2
      exit 1 ;;
  esac
done

# P1-08: Require explicit full 40-hex commit SHA and BOTH mandatory checksums.
if ! [[ "$TARGET_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "FAIL: --sha must be an explicit 40-character lowercase hex commit SHA (got: '${TARGET_SHA}')" >&2
  exit 1
fi
if ! [[ "$EXPECTED_SCRIPT_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "FAIL: --expected-script-sha256 must be a mandatory 64-character lowercase hex SHA-256" >&2
  exit 1
fi
if ! [[ "$EXPECTED_VALIDATOR_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "FAIL: --expected-validator-sha256 must be a mandatory 64-character lowercase hex SHA-256" >&2
  exit 1
fi

ACTUAL_SCRIPT_SHA256="$(sha256sum "$SCRIPT_PATH" | awk '{print $1}')"
if [ "$ACTUAL_SCRIPT_SHA256" != "$EXPECTED_SCRIPT_SHA256" ]; then
  echo "FAIL: runbook SHA-256 mismatch: actual=$ACTUAL_SCRIPT_SHA256 expected=$EXPECTED_SCRIPT_SHA256" >&2
  exit 1
fi
if [ ! -f "$INVOKED_VALIDATOR" ]; then
  echo "FAIL: validator not found at $INVOKED_VALIDATOR" >&2
  exit 1
fi
ACTUAL_VALIDATOR_SHA256="$(sha256sum "$INVOKED_VALIDATOR" | awk '{print $1}')"
if [ "$ACTUAL_VALIDATOR_SHA256" != "$EXPECTED_VALIDATOR_SHA256" ]; then
  echo "FAIL: validator SHA-256 mismatch: actual=$ACTUAL_VALIDATOR_SHA256 expected=$EXPECTED_VALIDATOR_SHA256" >&2
  exit 1
fi

REAL_PODMAN="${PODMAN_BIN:-$(command -v podman || true)}"
if [ -z "$REAL_PODMAN" ] || [ ! -x "$REAL_PODMAN" ]; then
  echo "FAIL: podman executable not found" >&2
  exit 1
fi

# P1-05: Generate unique qualification-run identity and unguessable process token.
RUN_ID="q$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
RUN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export WSMCP_QUAL_RUN_TOKEN="$RUN_TOKEN"

RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_SUBDIR="${TARGET_SHA:0:12}-${RUN_STAMP}-${RUN_ID}"

# P1-08: Symlink-free, fd-verified evidence root & run directory preparation.
EVIDENCE_DIR="$(python3 "$INVOKED_VALIDATOR" prepare-evidence-dir "$EVIDENCE_ROOT" "$REPO_ROOT" "$RUN_SUBDIR")"
test -w "$EVIDENCE_DIR"
export WSMCP_EVIDENCE_DIR="$EVIDENCE_DIR"
exec {EVIDENCE_DIR_FD}<"$EVIDENCE_DIR"

verify_evidence_dir() {
  local fd_path
  fd_path="$(readlink "/proc/self/fd/$EVIDENCE_DIR_FD")" || {
    echo "FAIL: retained EVIDENCE_DIR_FD is invalid" >&2
    return 1
  }
  if [ "$fd_path" != "$EVIDENCE_DIR" ]; then
    echo "FAIL: EVIDENCE_DIR moved or replaced: fd=$fd_path expected=$EVIDENCE_DIR" >&2
    return 1
  fi
  python3 "$VALIDATOR_BIN" verify-evidence-dir "$EVIDENCE_DIR" >/dev/null
}

WORKTREE="$EVIDENCE_DIR/worktree"
export CARGO_TARGET_DIR="$EVIDENCE_DIR/target"
SCRATCH_DIR="$EVIDENCE_DIR/scratch"

OWNED_INSTANCES="$EVIDENCE_DIR/owned-instances.txt"
AUX_INSTANCES="$EVIDENCE_DIR/auxiliary-instances.txt"
OWNED_CONTAINERS="$EVIDENCE_DIR/owned-containers.txt"
ACTIVE_PROCS="$EVIDENCE_DIR/active-procs.jsonl"
WORKER_REGISTRY="$EVIDENCE_DIR/worker-registry.jsonl"
PODMAN_EVENTS="$EVIDENCE_DIR/podman-events.jsonl"
EVENTS_PID_FILE="$EVIDENCE_DIR/events-pid.txt"
EXECUTION_ORDER="$EVIDENCE_DIR/execution-order.jsonl"
VALIDATOR_BIN="$INVOKED_VALIDATOR"
write_ev_file() {
  local name="$1"
  python3 "$VALIDATOR_BIN" write-ev "$EVIDENCE_DIR" "$name"
}

append_ev_line() {
  local name="$1"
  local line="$2"
  local mode="${3:-}"
  if [ "$mode" = "--unique" ]; then
    python3 "$VALIDATOR_BIN" append-ev --unique "$EVIDENCE_DIR" "$name" "$line"
  else
    python3 "$VALIDATOR_BIN" append-ev "$EVIDENCE_DIR" "$name" "$line"
  fi
}

for _ev_init_file in \
  owned-instances.txt \
  auxiliary-instances.txt \
  owned-containers.txt \
  active-procs.jsonl \
  worker-registry.jsonl \
  podman-events.jsonl \
  events-pid.txt \
  execution-order.jsonl; do
  write_ev_file "$_ev_init_file" </dev/null
done
verify_evidence_dir
EVENTS_PID=""
OBSERVER_STOP_ATTEMPTED=0
ORDER_SEQ=0
CLEANUP_RAN=0

register_instance() {
  append_ev_line "owned-instances.txt" "$1" --unique
}

register_aux_instance() {
  append_ev_line "auxiliary-instances.txt" "$1" --unique
}

record_order() {
  local gate="$1"
  local rc="$2"
  ORDER_SEQ=$((ORDER_SEQ + 1))
  local line
  line="$(python3 - "$ORDER_SEQ" "$gate" "$rc" <<'PY'
import datetime, json, sys, time
seq, gate, rc = sys.argv[1:]
rec = {
    "seq": int(seq),
    "gate": gate,
    "exit_code": int(rc),
    "ts_ns": time.time_ns(),
    "ts_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
}
print(json.dumps(rec))
PY
)"
  append_ev_line "execution-order.jsonl" "$line"
}

# Bounded strict-JSON inventory capture anchored to EVIDENCE_DIR; NEVER treats podman failure as empty (P1-05/S2/S4).
capture_inventory() {
  local out_arg="$1"
  local out_name
  out_name="$(basename "$out_arg")"
  python3 "$VALIDATOR_BIN" capture-inventory "$EVIDENCE_DIR" "$REAL_PODMAN" "$out_name"
}

ensure_cleanup_deadline_mono() {
  if [ -z "${WSMCP_CLEANUP_DEADLINE_MONO:-}" ]; then
    WSMCP_CLEANUP_DEADLINE_MONO="$(python3 -c 'import os, time; d = float(os.environ.get("WSMCP_CLEANUP_DEADLINE_SEC", "90")); print(f"{time.monotonic() + max(0.5, min(300.0, d)):.6f}")')"
    export WSMCP_CLEANUP_DEADLINE_MONO
  fi
}

run_owned_cleanup() {
  ensure_cleanup_deadline_mono
  python3 "$VALIDATOR_BIN" cleanup \
    "$EVIDENCE_DIR" "$REAL_PODMAN" "$REPO_ROOT" "$WORKTREE" \
    "$RUN_ID" "$RUN_TOKEN" "$$" "$EVENTS_PID_FILE"
}

stop_observer_bounded() {
  local stop_json="$1"
  local obs_rc=125
  local stop_rc=0
  local confirmed="false"
  local reaped=0
  local term_limit="13.0"
  local kill_after="2.0"
  local poll_limit="2.0"
  if [ -n "${WSMCP_CLEANUP_DEADLINE_MONO:-}" ]; then
    local limits
    limits="$(python3 -c 'import os, time
rem = float(os.environ["WSMCP_CLEANUP_DEADLINE_MONO"]) - time.monotonic()
if rem <= 0.05:
    print("0 0")
else:
    budget = min(15.0, rem)
    ka = min(1.0, budget * 0.25)
    tl = max(0.05, budget - ka)
    print(f"{tl:.3f} {ka:.3f}")
' 2>/dev/null || echo "0 0")"
    term_limit="${limits%% *}"
    kill_after="${limits#* }"
  fi
  OBSERVER_STOP_ATTEMPTED=1
  if [ "$term_limit" = "0" ]; then
    stop_rc=124
  else
    timeout --signal=TERM --kill-after="$kill_after" "$term_limit" \
      python3 "$VALIDATOR_BIN" stop-observer "$EVENTS_PID_FILE" "$stop_json" "$RUN_TOKEN" "$EVIDENCE_DIR" || stop_rc=$?
  fi
  if [ -s "$stop_json" ]; then
    confirmed="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if (d.get("verification") in ("verified_pidfd_token", "already_exited") and d.get("terminated_confirmed") is True and d.get("process_state") in ("confirmed_terminated", "already_exited") and d.get("remaining_alive") == 0) else "false")' "$stop_json" 2>/dev/null || echo false)"
  fi
  if [ -n "$EVENTS_PID" ] && [ "$confirmed" = "true" ]; then
    if [ -n "${WSMCP_CLEANUP_DEADLINE_MONO:-}" ]; then
      poll_limit="$(python3 -c 'import os, time; rem = float(os.environ["WSMCP_CLEANUP_DEADLINE_MONO"]) - time.monotonic(); print(f"{max(0.0, min(2.0, rem)):.3f}")' 2>/dev/null || echo "0")"
    fi
    # Never issue an unbounded wait on a live process; poll /proc until gone or zombie first.
    if python3 - "$EVENTS_PID" "$poll_limit" <<'PY'
import pathlib, sys, time
pid = int(sys.argv[1])
budget = float(sys.argv[2])
if budget <= 0:
    sys.exit(1)
stat_path = pathlib.Path(f"/proc/{pid}/stat")
deadline = time.monotonic() + budget
while time.monotonic() < deadline:
    try:
        text = stat_path.read_text()
        state = text.rsplit(") ", 1)[1].split()[0]
        if state == "Z":
            sys.exit(0)
    except FileNotFoundError:
        sys.exit(0)
    except Exception:
        sys.exit(1)
    time.sleep(0.05)
sys.exit(1)
PY
    then
      obs_rc=0
      wait "$EVENTS_PID" || obs_rc=$?
      reaped=1
    else
      if [ "$stop_rc" -eq 0 ]; then
        stop_rc=1
      fi
    fi
  fi
  if [ "$reaped" -eq 1 ]; then
    EVENTS_PID=""
  fi
  # Retain events-pid.txt whenever observer termination is not confirmed and reaped.
  if [ "$stop_rc" -eq 0 ] && [ "$confirmed" = "true" ] && [ "$reaped" -eq 1 ]; then
    if ! python3 "$VALIDATOR_BIN" write-ev "$EVIDENCE_DIR" "$(basename "$EVENTS_PID_FILE")" </dev/null; then
      stop_rc=1
    fi
  fi
  STOP_OBSERVER_RC="$stop_rc"
  STOP_OBSERVER_EXIT="$obs_rc"
  return "$stop_rc"
}

cleanup_trap() {
  local orig_rc=$?
  if [ "$CLEANUP_RAN" -eq 1 ]; then
    exit "$orig_rc"
  fi
  CLEANUP_RAN=1
  set +e
  ensure_cleanup_deadline_mono
  if [ -n "$EVENTS_PID" ] && [ "$OBSERVER_STOP_ATTEMPTED" -eq 0 ]; then
    stop_observer_bounded "$EVIDENCE_DIR/observer-stop.json" >/dev/null 2>&1 || true
  fi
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

# ---------------------------------------------------------------------------
# G0: Baseline inventory, storage, detached worktree, pin verification
# ---------------------------------------------------------------------------
if ! capture_inventory "baseline-inventory.txt"; then
  echo "FAIL: baseline container inventory unavailable" >&2
  exit 1
fi

df -BG "$EVIDENCE_DIR" | write_ev_file "g0-storage.txt"
AVAIL_KB=$(df -Pk "$EVIDENCE_DIR" | awk 'NR==2 {print $4}')
if [ "$AVAIL_KB" -lt 2097152 ]; then
  echo "FAIL: insufficient free space in $EVIDENCE_DIR (${AVAIL_KB} KiB)" | write_ev_file "g0-storage.validation.txt"
  echo "FAIL: insufficient free space in $EVIDENCE_DIR (${AVAIL_KB} KiB)" >&2
  exit 1
fi
echo "PASS: available_kib=$AVAIL_KB" | write_ev_file "g0-storage.validation.txt"

# P1-08: Bounded clean detached worktree creation at exact TARGET_SHA (user tree untouched).
verify_evidence_dir
python3 "$VALIDATOR_BIN" run-supervised "$EVIDENCE_DIR" 60 \
  "g0-worktree.stdout.log" "g0-worktree.stderr.log" "g0-worktree.exitcode" "gate" -- \
  git -C "$REPO_ROOT" worktree add --detach "$WORKTREE" "$TARGET_SHA"
WT_RC="$(cat "$EVIDENCE_DIR/g0-worktree.exitcode")"
if [ "$WT_RC" -ne 0 ]; then
  echo "FAIL: git worktree add exited $WT_RC" >&2
  exit "$WT_RC"
fi
cd "$WORKTREE"
ACTUAL_SHA="$(git rev-parse HEAD)"
if [ "$ACTUAL_SHA" != "$TARGET_SHA" ]; then
  echo "FAIL: worktree SHA mismatch $ACTUAL_SHA != $TARGET_SHA" >&2
  exit 1
fi
STATUS_RC=0
STATUS_OUT="$(git status --porcelain)" || STATUS_RC=$?
if [ "$STATUS_RC" -ne 0 ]; then
  echo "FAIL: git status --porcelain failed with exit $STATUS_RC" >&2
  exit 1
fi
if [ -n "$STATUS_OUT" ]; then
  echo "FAIL: detached worktree is not clean: $STATUS_OUT" >&2
  exit 1
fi

# Verify pinned worktree artifacts match invoked SHA-256 values byte-for-byte.
WORKTREE_SCRIPT_SHA256="$(sha256sum "$WORKTREE/scripts/qualify_p70.sh" | awk '{print $1}')"
WORKTREE_VALIDATOR_SHA256="$(sha256sum "$WORKTREE/scripts/qualify_validate.py" | awk '{print $1}')"
if [ "$WORKTREE_SCRIPT_SHA256" != "$EXPECTED_SCRIPT_SHA256" ]; then
  echo "FAIL: worktree qualify_p70.sh SHA-256 $WORKTREE_SCRIPT_SHA256 != expected $EXPECTED_SCRIPT_SHA256" >&2
  exit 1
fi
if [ "$WORKTREE_VALIDATOR_SHA256" != "$EXPECTED_VALIDATOR_SHA256" ]; then
  echo "FAIL: worktree qualify_validate.py SHA-256 $WORKTREE_VALIDATOR_SHA256 != expected $EXPECTED_VALIDATOR_SHA256" >&2
  exit 1
fi
python3 "$VALIDATOR_BIN" retain-bin "$EVIDENCE_DIR" "$WORKTREE/scripts/qualify_validate.py" "qualify_validate.py"
VALIDATOR_BIN="$EVIDENCE_DIR/bin/qualify_validate.py"

# Thin podman-trace wrapper delegating to global-option-aware Python tracer (P1-04).
PODMAN_TRACE="$EVIDENCE_DIR/bin/podman-trace"
python3 "$VALIDATOR_BIN" write-ev --subdir bin --mode 0700 "$EVIDENCE_DIR" "podman-trace" <<WRAPPER
#!/usr/bin/env bash
exec python3 "$VALIDATOR_BIN" trace-podman "\$@"
WRAPPER

export WSMCP_REAL_PODMAN="$REAL_PODMAN"
export WSMCP_WORKER_REGISTRY="$WORKER_REGISTRY"
export WSMCP_OWNED_CONTAINERS="$OWNED_CONTAINERS"
export WSMCP_ALLOWED_INSTANCES="$OWNED_INSTANCES"

record_args() {
  local args_name="$1"; shift
  local rendered
  rendered="$(printf '%q ' "$@")"
  printf '%s\n' "$rendered" | write_ev_file "$(basename "$args_name")"
}

# P1-05/S3: Launch every gate via pidfd-supervised Python helper anchored to EVIDENCE_DIR.
# Zero numeric kill/wait fallback paths; registration/deregistration failures exit 125.
run_in_group() {
  local limit_sec="$1"; shift
  local out_name="$1"; shift
  local err_name="$1"; shift
  local rc_name="$1"; shift
  python3 "$VALIDATOR_BIN" run-supervised "$EVIDENCE_DIR" "$limit_sec" \
    "$(basename "$out_name")" "$(basename "$err_name")" "$(basename "$rc_name")" "gate" -- "$@"
}

run_cmd() {
  local name="$1"; shift
  local limit_sec="$1"; shift
  verify_evidence_dir
  local args_name="${name}.args.txt"
  local out_name="${name}.stdout.log"
  local err_name="${name}.stderr.log"
  local rc_name="${name}.exitcode"
  local val_name="${name}.validation.txt"
  record_args "$args_name" "$@"
  run_in_group "$limit_sec" "$out_name" "$err_name" "$rc_name" "$@"
  local rc
  rc="$(cat "$EVIDENCE_DIR/$rc_name")"
  record_order "$name" "$rc"
  if [ "$rc" -ne 0 ]; then
    local msg="FAIL: command exited with code $rc (timeout=${limit_sec}s)"
    echo "$msg" | write_ev_file "$val_name"
    echo "$msg"
    exit "$rc"
  fi
  echo "PASS: command exited 0 (timeout=${limit_sec}s)" | write_ev_file "$val_name"
  echo "[$name] PASS exit=0"
}

run_json_gate() {
  local name="$1"; shift
  local limit_sec="$1"; shift
  verify_evidence_dir
  local gate_label="$1"; shift
  local rep_label="$1"; shift
  local expected_image="$1"; shift
  local expected_instance="$1"; shift
  local allowed_workspaces="$1"; shift
  local validator_mode="$1"; shift
  local -a validator_args=()
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--" ]; then
      shift
      break
    fi
    validator_args+=("$1")
    shift
  done
  local args_name="${name}.args.txt"
  local out_name="${name}.json"
  local out="$EVIDENCE_DIR/$out_name"
  local err_name="${name}.stderr.log"
  local rc_name="${name}.exitcode"
  local val_name="${name}.validation.txt"
  local val_file="$EVIDENCE_DIR/$val_name"
  record_args "$args_name" "$@"
  export WSMCP_EXPECTED_RUNTIME="krun"
  export WSMCP_EXPECTED_IMAGE="$expected_image"
  export WSMCP_EXPECTED_INSTANCE="$expected_instance"
  export WSMCP_ALLOWED_WORKSPACES="$allowed_workspaces"
  export WSMCP_CURRENT_GATE="$gate_label"
  export WSMCP_CURRENT_REP="$rep_label"
  run_in_group "$limit_sec" "$out_name" "$err_name" "$rc_name" "$@"
  local rc
  rc="$(cat "$EVIDENCE_DIR/$rc_name")"
  record_order "$name" "$rc"

  # P2-05: Validate partial reports even when producer fails, preserving original rc.
  local v_rc=0
  if [ -s "$out" ]; then
    local val_text=""
    val_text="$(python3 "$VALIDATOR_BIN" "$validator_mode" "$out" "${validator_args[@]}" 2>&1)" || v_rc=$?
    printf '%s\n' "$val_text" | write_ev_file "$val_name"
  else
    echo "FAIL: producer exited $rc with empty JSON output" | write_ev_file "$val_name"
    v_rc=1
  fi
  cat "$val_file"

  if ! capture_inventory "${name}.post-inventory.txt"; then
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

run_barrier_container() {
  local inst="$1"
  local name="$2"
  local image_id="$3"
  local prefix="$4"
  local out_cid_var="$5"
  local create_out_name="${prefix}-create.stdout.log"
  local create_err_name="${prefix}-create.stderr.log"
  local create_rc_name="${prefix}-create.exitcode"
  run_in_group 30 "$create_out_name" "$create_err_name" "$create_rc_name" \
    "$REAL_PODMAN" --runtime=krun create \
    --name "$name" --network none --group-add=keep-groups \
    --label "io.workspaces-mcp.instance=$inst" \
    --label "io.workspaces-mcp.workspace=probe" \
    "$image_id"
  local create_rc
  create_rc="$(cat "$EVIDENCE_DIR/$create_rc_name")"
  if [ "$create_rc" -ne 0 ]; then
    echo "FAIL: barrier $prefix create exited $create_rc" >&2
    exit "$create_rc"
  fi
  local cid
  cid="$(tr -d '[:space:]' <"$EVIDENCE_DIR/$create_out_name")"
  if ! [[ "$cid" =~ ^[0-9a-f]{64}$ ]]; then
    echo "FAIL: barrier create returned invalid container ID '$cid'" >&2
    exit 1
  fi
  local info_json
  info_json="$(timeout --signal=TERM --kill-after=10 15 "$REAL_PODMAN" inspect --type container --format json "$cid")"
  local rt
  rt="$(python3 - "$info_json" "$cid" "$inst" "$image_id" <<'PY'
import json, sys
raw, want_cid, want_inst, want_img = sys.argv[1:]
data = json.loads(raw)
obj = data[0] if isinstance(data, list) else data
if obj.get("Id") != want_cid:
    sys.stderr.write(f"FAIL: barrier inspect ID mismatch {obj.get('Id')} != {want_cid}\n")
    sys.exit(1)
got_img = str(obj.get("Image") or "").strip().lower()
if not got_img.startswith("sha256:"):
    got_img = f"sha256:{got_img}"
if got_img != want_img.lower():
    sys.stderr.write(f"FAIL: barrier inspect Image mismatch {got_img} != {want_img}\n")
    sys.exit(1)
labels = (obj.get("Config") or {}).get("Labels") or {}
if labels.get("io.workspaces-mcp.instance") != want_inst:
    sys.stderr.write("FAIL: barrier inspect instance mismatch\n")
    sys.exit(1)
if labels.get("io.workspaces-mcp.workspace") != "probe":
    sys.stderr.write("FAIL: barrier inspect workspace mismatch\n")
    sys.exit(1)
print(obj.get("OCIRuntime") or "")
PY
)"
  if [ "$rt" != "krun" ]; then
    echo "FAIL: barrier $prefix OCIRuntime=$rt != krun" >&2
    exit 1
  fi
  # Register 3-tuple container ownership ONLY after inspect confirmed ownership.
  append_ev_line "owned-containers.txt" "$cid $inst probe"
  if [ "$prefix" = "g0-probe" ]; then
    printf 'probe_oci_runtime=%s\nprobe_container_id=%s\n' "$rt" "$cid" | write_ev_file "g0-probe-runtime.txt"
  fi
  run_in_group 60 "${prefix}.stdout.log" "${prefix}.stderr.log" "${prefix}.exitcode" \
    "$REAL_PODMAN" start --attach "$cid" </dev/null
  local run_rc
  run_rc="$(cat "$EVIDENCE_DIR/${prefix}.exitcode")"
  if [ "$run_rc" -ne 0 ]; then
    echo "FAIL: barrier $prefix start exited $run_rc" >&2
    exit "$run_rc"
  fi
  if [ "$prefix" = "g0-probe" ]; then
    if ! grep -q "synthetic worker diagnostics" "$EVIDENCE_DIR/g0-probe.stderr.log"; then
      echo "FAIL: g0-probe stderr missing 'synthetic worker diagnostics' boot marker" >&2
      exit 1
    fi
  fi
  timeout --signal=TERM --kill-after=10 30 "$REAL_PODMAN" rm -f --time=0 "$cid" >/dev/null
  python3 "$VALIDATOR_BIN" wait-event "$PODMAN_EVENTS" "$cid" remove 15 \
    | write_ev_file "${prefix}-event.validation.txt"
  printf -v "$out_cid_var" '%s' "$cid"
}

# Verify Podman event logger is active before starting observer.
EVENT_LOGGER="$(timeout --signal=TERM --kill-after=5 15 "$REAL_PODMAN" info --format '{{.Host.EventLogger}}')"
if [ -z "$EVENT_LOGGER" ] || [ "$EVENT_LOGGER" = "none" ]; then
  echo "FAIL: podman events_logger is '$EVENT_LOGGER' (must be active for worker reconciliation)" >&2
  exit 1
fi
EVENTS_START_TS="$(date +%s)"
python3 "$VALIDATOR_BIN" exec-in-ev "$EVIDENCE_DIR" "podman-events.jsonl" "podman-events.stderr.log" -- \
  "$REAL_PODMAN" events --format json --filter type=container --since "$EVENTS_START_TS" &
EVENTS_PID=$!
python3 "$VALIDATOR_BIN" register-observer "$EVIDENCE_DIR" "$EVENTS_PID" "$RUN_TOKEN"

# Functional KVM ioctl check.
run_in_group 15 "g0-kvm.stdout.log" "g0-kvm.stderr.log" "g0-kvm.exitcode" \
  python3 -c 'import fcntl, os, sys
fd = os.open("/dev/kvm", os.O_RDWR)
try:
    ver = fcntl.ioctl(fd, 0xAE00)
    if ver != 12:
        print(f"FAIL: unexpected KVM API version {ver}", file=sys.stderr)
        sys.exit(1)
    print(f"KVM functional: API version {ver}")
finally:
    os.close(fd)
'
KVM_RC="$(cat "$EVIDENCE_DIR/g0-kvm.exitcode")"
record_order "g0-kvm" "$KVM_RC"
if [ "$KVM_RC" -ne 0 ]; then
  echo "FAIL: KVM check exited $KVM_RC" | write_ev_file "g0-kvm.validation.txt"
  echo "FAIL: KVM check exited $KVM_RC" >&2
  exit "$KVM_RC"
fi
echo "PASS: KVM_GET_API_VERSION=12" | write_ev_file "g0-kvm.validation.txt"

command -v krun | write_ev_file "g0-krun-path.txt"
ldconfig -p | grep libkrun | write_ev_file "g0-libkrun.txt"

# P1-08: Strict JSON provenance collection (fails immediately on any empty/failing command).
python3 - "$EVIDENCE_DIR/g0-provenance.json" "$RUN_ID" "$ACTUAL_SHA" \
  "$SCRIPT_PATH" "$ACTUAL_SCRIPT_SHA256" "$INVOKED_VALIDATOR" "$ACTUAL_VALIDATOR_SHA256" \
  "$REAL_PODMAN" "$CARGO_TARGET_DIR" "$EVENT_LOGGER" <<'PY' | write_ev_file "g0-provenance.json"
import hashlib, json, os, pathlib, platform, re, shutil, subprocess, sys

out, run_id, commit, script_path, script_sha, val_path, val_sha, podman, target_dir, event_logger = sys.argv[1:]

def must_cmd(cmd):
    res = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=15)
    text = res.stdout.strip()
    if not text:
        sys.stderr.write(f"FAIL: empty provenance output for {cmd}\n")
        sys.exit(1)
    return text

def file_sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()

def tool_id(name_or_path):
    resolved = name_or_path if os.path.isabs(name_or_path) else shutil.which(name_or_path)
    if not resolved or not os.path.isfile(resolved):
        return {"path": resolved or "<absent>", "sha256": "<absent>"}
    return {"path": os.path.realpath(resolved), "sha256": file_sha(resolved)}

cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", str(pathlib.Path.home() / ".cargo")))
effective_cargo_configs = {}
search_dirs = [cargo_home]
cur = pathlib.Path.cwd().resolve()
while True:
    search_dirs.append(cur / ".cargo")
    if cur == cur.parent:
        break
    cur = cur.parent
for d in search_dirs:
    for name in ("config.toml", "config"):
        cfg = d / name
        effective_cargo_configs[str(cfg)] = file_sha(cfg) if cfg.is_file() else "<absent>"

google_cf = pathlib.Path("workers/google-workspace/Containerfile").read_text()
from_match = re.search(r"^FROM\s+(\S+@sha256:[0-9a-f]{64})", google_cf, flags=re.M)
git_match = re.search(r"git fetch[^\n]*\s+(https://\S+)\s+([0-9a-f]{40})", google_cf)
if not from_match or not git_match:
    sys.stderr.write("FAIL: could not parse pinned FROM digest and upstream commit from Google Containerfile\n")
    sys.exit(1)
apk_pins = re.findall(r"apk add[^\n\\]*(?:\\\n[^\n\\]*)*", google_cf)
examples_cf_sha = file_sha("examples/Containerfile")
google_cf_sha = file_sha("workers/google-workspace/Containerfile")
cargo_lock_sha = file_sha("Cargo.lock")

tool_identities = {
    "rustc": tool_id("rustc"),
    "cargo": tool_id("cargo"),
    "podman": tool_id(podman),
    "readelf": tool_id("readelf"),
    "strip": tool_id("strip"),
    "git": tool_id("git"),
    "python3": tool_id("python3"),
    "krun": tool_id("krun"),
}
for opt in ("cc", "ld", "musl-gcc"):
    if shutil.which(opt):
        tool_identities[opt] = tool_id(opt)

doc = {
    "run_id": run_id,
    "commit": commit,
    "script_path": script_path,
    "script_sha256": script_sha,
    "validator_path": val_path,
    "validator_sha256": val_sha,
    "rustc_verbose": must_cmd(["rustc", "-vV"]).replace("\n", "; "),
    "cargo": must_cmd(["cargo", "--version"]),
    "podman": must_cmd([podman, "--version"]),
    "event_logger": event_logger,
    "uname": must_cmd(["uname", "-a"]),
    "kernel": platform.release(),
    "machine": platform.machine(),
    "cargo_target_dir": target_dir,
    "effective_cargo_configs": effective_cargo_configs,
    "tool_identities": tool_identities,
    "cargo_lock_sha256": cargo_lock_sha,
    "examples_containerfile_sha256": examples_cf_sha,
    "google_containerfile_sha256": google_cf_sha,
    "external_build_inputs": {
        "google_base_image": from_match.group(1),
        "google_upstream_repo": git_match.group(1),
        "google_upstream_commit": git_match.group(2),
        "google_apk_add_directives": apk_pins,
        "examples_containerfile_sha256": examples_cf_sha,
        "google_containerfile_sha256": google_cf_sha,
        "cargo_toml_sha256": file_sha("Cargo.toml"),
        "cargo_lock_sha256": cargo_lock_sha,
    },
    "readelf": must_cmd(["readelf", "--version"]).splitlines()[0],
    "strip": must_cmd(["strip", "--version"]).splitlines()[0],
    "git": must_cmd(["git", "--version"]),
    "python3": must_cmd(["python3", "--version"]),
    "env_controls": {
        "CARGO_INCREMENTAL": os.environ.get("CARGO_INCREMENTAL", ""),
        "CARGO_HOME": str(cargo_home),
        "RUSTFLAGS": "<unset>" if "RUSTFLAGS" not in os.environ else os.environ["RUSTFLAGS"],
        "RUSTC": "<unset>" if "RUSTC" not in os.environ else os.environ["RUSTC"],
        "RUSTUP_TOOLCHAIN": "<unset>" if "RUSTUP_TOOLCHAIN" not in os.environ else os.environ["RUSTUP_TOOLCHAIN"],
        "RUSTC_BOOTSTRAP": "<unset>" if "RUSTC_BOOTSTRAP" not in os.environ else os.environ["RUSTC_BOOTSTRAP"],
        "CC": "<unset>" if "CC" not in os.environ else os.environ["CC"],
        "LD_PRELOAD": "<unset>" if "LD_PRELOAD" not in os.environ else os.environ["LD_PRELOAD"],
        "LD_LIBRARY_PATH": "<unset>" if "LD_LIBRARY_PATH" not in os.environ else os.environ["LD_LIBRARY_PATH"],
        "RUSTC_WRAPPER": "<unset>" if "RUSTC_WRAPPER" not in os.environ else os.environ["RUSTC_WRAPPER"],
        "CARGO_ENCODED_RUSTFLAGS": "<unset>" if "CARGO_ENCODED_RUSTFLAGS" not in os.environ else os.environ["CARGO_ENCODED_RUSTFLAGS"],
    },
}
print(json.dumps(doc, indent=2))
PY

# ---------------------------------------------------------------------------
# G1: Rust formatting, Clippy, tests, script tests, release build, binary < 10 MiB
# ---------------------------------------------------------------------------
run_cmd g1-fmt 300 cargo fmt --check
run_cmd g1-clippy 600 cargo clippy --all-targets --locked -- -D warnings
run_cmd g1-test 600 cargo test --locked --no-fail-fast
run_cmd g1-script-tests 180 env \
  -u WSMCP_REAL_PODMAN -u WSMCP_WORKER_REGISTRY -u WSMCP_OWNED_CONTAINERS \
  -u WSMCP_ALLOWED_INSTANCES -u WSMCP_EXPECTED_RUNTIME -u WSMCP_EXPECTED_IMAGE \
  -u WSMCP_EXPECTED_INSTANCE -u WSMCP_ALLOWED_WORKSPACES -u WSMCP_QUAL_RUN_TOKEN \
  -u WSMCP_CURRENT_GATE -u WSMCP_CURRENT_REP \
  python3 -m unittest -v scripts/test_qualify_p70.py
run_cmd g1-build 900 cargo build --release --locked --bins --examples

RELEASE_BIN="$CARGO_TARGET_DIR/release/workspaces-mcp"
FAKE_GOOGLE_BIN="$CARGO_TARGET_DIR/release/examples/fake_google"
STRIPPED_BIN="$EVIDENCE_DIR/bin/workspaces-mcp"
python3 "$VALIDATOR_BIN" retain-bin --strip "$EVIDENCE_DIR" "$RELEASE_BIN" "workspaces-mcp"
BIN_BYTES=$(stat -c '%s' "$STRIPPED_BIN")
BIN_SHA256=$(sha256sum "$RELEASE_BIN" | awk '{print $1}')
STRIPPED_SHA256=$(sha256sum "$STRIPPED_BIN" | awk '{print $1}')

python3 - "$RELEASE_BIN" "$BIN_SHA256" \
  "$STRIPPED_BIN" "$STRIPPED_SHA256" "$BIN_BYTES" <<'PY' | write_ev_file "g1-binary-metadata.json"
import json, sys
rbin, rsha, sbin, ssha, sbytes = sys.argv[1:]
doc = {
    "build_command": "cargo build --release --locked --bins --examples",
    "release_binary": rbin,
    "release_binary_sha256": rsha,
    "stripped_binary": sbin,
    "stripped_binary_sha256": ssha,
    "stripped_binary_bytes": int(sbytes),
}
print(json.dumps(doc, indent=2))
PY

if [ "$BIN_BYTES" -ge $((10 * 1024 * 1024)) ]; then
  record_order "g1-binary-size" 1
  echo "FAIL: stripped binary ${BIN_BYTES} bytes >= 10 MiB" | write_ev_file "g1-binary-size.validation.txt"
  echo "FAIL: stripped binary ${BIN_BYTES} bytes >= 10 MiB" >&2
  exit 1
fi
record_order "g1-binary-size" 0
echo "PASS: stripped_binary_bytes=${BIN_BYTES} sha256=${STRIPPED_SHA256} (< 10 MiB)" | write_ev_file "g1-binary-size.validation.txt"

# ---------------------------------------------------------------------------
# G2 (README step 1): Static musl mock_worker + retained ELF -h/-d/-l check +
#     examples/Containerfile + krun observer-readiness probe + check_microvm.py
# ---------------------------------------------------------------------------
if ! rustup target list --installed | grep -Fxq "x86_64-unknown-linux-musl"; then
  echo "FAIL: Rust target x86_64-unknown-linux-musl is not installed" >&2
  exit 1
fi
run_cmd g2-build-mock-worker 600 cargo build --release --locked \
  --example mock_worker --target x86_64-unknown-linux-musl

MUSL_MOCK_BIN="$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/examples/mock_worker"
RETAINED_MOCK_BIN="$EVIDENCE_DIR/bin/mock_worker"
python3 "$VALIDATOR_BIN" retain-bin "$EVIDENCE_DIR" "$MUSL_MOCK_BIN" "mock_worker"
python3 "$VALIDATOR_BIN" verify-elf "$RETAINED_MOCK_BIN" \
  "$EVIDENCE_DIR/g2-mock-readelf-h.stdout.log" \
  "$EVIDENCE_DIR/g2-mock-readelf-d.stdout.log" \
  "$EVIDENCE_DIR/g2-mock-readelf-l.stdout.log" \
  "$EVIDENCE_DIR/g2-mock-binary.json" \
  "$EVIDENCE_DIR"

mkdir -p "$WORKTREE/target/x86_64-unknown-linux-musl/release/examples"
cp "$RETAINED_MOCK_BIN" "$WORKTREE/target/x86_64-unknown-linux-musl/release/examples/mock_worker"

MOCK_IMAGE_TAG="localhost/workspaces-mcp-mock:${RUN_ID}"
MOCK_IID_TMP="$WORKTREE/.mock-image.iid"
MOCK_IID_FILE="$EVIDENCE_DIR/g2-mock-image.iid"
run_cmd g2-build-mock-image 300 "$REAL_PODMAN" build --pull=never \
  --iidfile "$MOCK_IID_TMP" \
  --label "io.workspaces-mcp.commit=$ACTUAL_SHA" \
  --label "io.workspaces-mcp.run=$RUN_ID" \
  -t "$MOCK_IMAGE_TAG" -f examples/Containerfile .
write_ev_file "g2-mock-image.iid" <"$MOCK_IID_TMP"
rm -f "$MOCK_IID_TMP"
rm -f "$WORKTREE/target/x86_64-unknown-linux-musl/release/examples/mock_worker"

timeout --signal=TERM --kill-after=10 30 "$REAL_PODMAN" image inspect --format json "$MOCK_IMAGE_TAG" \
  | write_ev_file "g2-mock-image-inspect.json"
MOCK_IMAGE_ID="$(python3 - "$MOCK_IID_FILE" "$EVIDENCE_DIR/g2-mock-image-inspect.json" "$ACTUAL_SHA" "$RUN_ID" <<'PY'
import json, pathlib, sys
iid_raw = pathlib.Path(sys.argv[1]).read_text().strip().lower()
ins = json.loads(pathlib.Path(sys.argv[2]).read_text())
obj = ins[0] if isinstance(ins, list) else ins
want_sha, want_run = sys.argv[3], sys.argv[4]
def norm(v):
    d = str(v).strip().lower()
    d = d[7:] if d.startswith("sha256:") else d
    if len(d) != 64 or any(c not in "0123456789abcdef" for c in d):
        sys.exit(f"FAIL: invalid image digest {v!r}")
    return f"sha256:{d}"
a, b = norm(iid_raw), norm(obj.get("Id"))
if a != b:
    sys.exit(f"FAIL: mock iidfile {a} != inspect {b}")
labels = ((obj.get("Config") or {}).get("Labels")) or {}
if labels.get("io.workspaces-mcp.commit") != want_sha or labels.get("io.workspaces-mcp.run") != want_run:
    sys.exit(f"FAIL: mock image labels mismatch: {labels}")
print(a)
PY
)"

PROBE_INST="${RUN_ID}-probe"
PROBE_NAME="wsmcp-${PROBE_INST}"
register_aux_instance "$PROBE_INST"
PROBE_CID=""
run_barrier_container "$PROBE_INST" "$PROBE_NAME" "$MOCK_IMAGE_ID" "g0-probe" PROBE_CID
record_order "g0-probe" 0
echo "PASS: krun probe OCIRuntime=krun cid=${PROBE_CID} observer_ready=true" | write_ev_file "g0-probe.validation.txt"

G2_INST="${RUN_ID}-g2"
register_instance "$G2_INST"
run_json_gate g2-microvm 300 g2 1 "$MOCK_IMAGE_ID" "$G2_INST" "alpha,beta" "microvm" -- \
  python3 scripts/check_microvm.py --binary "$STRIPPED_BIN" --podman "$PODMAN_TRACE" \
  --runtime krun --image "$MOCK_IMAGE_ID" --instance "$G2_INST" --scratch-dir "$SCRATCH_DIR"

# ---------------------------------------------------------------------------
# G3 (README step 1/2): Synthetic 100-cycle idle qualification BEFORE Google image
# ---------------------------------------------------------------------------
G3_INST="${RUN_ID}-g3"
register_instance "$G3_INST"
run_json_gate g3-idle-synthetic 1800 g3 1 "$MOCK_IMAGE_ID" "$G3_INST" "alpha,beta" \
  "resource" "$ACTUAL_SHA" "$STRIPPED_SHA256" "$BIN_BYTES" "krun" "$MOCK_IMAGE_ID" "synthetic-mock" "$G3_INST" "$STRIPPED_BIN" -- \
  python3 scripts/measure_idle.py --binary "$STRIPPED_BIN" --podman "$PODMAN_TRACE" \
  --runtime krun --image "$MOCK_IMAGE_ID" --instance "$G3_INST" --scratch-dir "$SCRATCH_DIR" \
  --cycles 100 --settle 30 --seconds 180

# ---------------------------------------------------------------------------
# G4 (README step 2): Build Google worker image + Managed Google worker
# ---------------------------------------------------------------------------
GOOGLE_IMAGE_TAG="localhost/workspaces-mcp-google:${RUN_ID}"
GOOGLE_IID_TMP="$WORKTREE/.google-image.iid"
GOOGLE_IID_FILE="$EVIDENCE_DIR/g4-google-image.iid"
run_cmd g4-build-google-image 900 "$REAL_PODMAN" build \
  --iidfile "$GOOGLE_IID_TMP" \
  --label "io.workspaces-mcp.commit=$ACTUAL_SHA" \
  --label "io.workspaces-mcp.run=$RUN_ID" \
  -t "$GOOGLE_IMAGE_TAG" -f workers/google-workspace/Containerfile .
write_ev_file "g4-google-image.iid" <"$GOOGLE_IID_TMP"
rm -f "$GOOGLE_IID_TMP"

timeout --signal=TERM --kill-after=10 30 "$REAL_PODMAN" image inspect --format json "$GOOGLE_IMAGE_TAG" \
  | write_ev_file "g4-google-image-inspect.json"
GOOGLE_IMAGE_ID="$(python3 - "$GOOGLE_IID_FILE" "$EVIDENCE_DIR/g4-google-image-inspect.json" "$ACTUAL_SHA" "$RUN_ID" <<'PY'
import json, pathlib, sys
iid_raw = pathlib.Path(sys.argv[1]).read_text().strip().lower()
ins = json.loads(pathlib.Path(sys.argv[2]).read_text())
obj = ins[0] if isinstance(ins, list) else ins
want_sha, want_run = sys.argv[3], sys.argv[4]
def norm(v):
    d = str(v).strip().lower()
    d = d[7:] if d.startswith("sha256:") else d
    if len(d) != 64 or any(c not in "0123456789abcdef" for c in d):
        sys.exit(f"FAIL: invalid image digest {v!r}")
    return f"sha256:{d}"
a, b = norm(iid_raw), norm(obj.get("Id"))
if a != b:
    sys.exit(f"FAIL: google iidfile {a} != inspect {b}")
labels = ((obj.get("Config") or {}).get("Labels")) or {}
if labels.get("io.workspaces-mcp.commit") != want_sha or labels.get("io.workspaces-mcp.run") != want_run:
    sys.exit(f"FAIL: google image labels mismatch: {labels}")
print(a)
PY
)"
python3 - \
  "$MOCK_IMAGE_TAG" "$MOCK_IMAGE_ID" "$ACTUAL_SHA" \
  "$GOOGLE_IMAGE_TAG" "$GOOGLE_IMAGE_ID" "$ACTUAL_SHA" <<'PY' | write_ev_file "image-provenance.json"
import json, sys
mt, mi, mc, gt, gi, gc = sys.argv[1:]
doc = {
    "mock_image_tag": mt,
    "mock_image_id": mi,
    "mock_image_commit": mc,
    "google_image_tag": gt,
    "google_image_id": gi,
    "google_image_commit": gc,
}
print(json.dumps(doc, indent=2))
PY

G4_INST="${RUN_ID}-g4"
register_instance "$G4_INST"
run_json_gate g4-google-worker 300 g4 1 "$GOOGLE_IMAGE_ID" "$G4_INST" "alpha,beta" "google-worker" -- \
  python3 scripts/check_google_worker.py --binary "$STRIPPED_BIN" --podman "$PODMAN_TRACE" \
  --runtime krun --image "$GOOGLE_IMAGE_ID" --fake-google "$FAKE_GOOGLE_BIN" \
  --instance "$G4_INST" --scratch-dir "$SCRATCH_DIR"

# ---------------------------------------------------------------------------
# G5: Ten consecutive two-account native runs (krun)
# ---------------------------------------------------------------------------
for i in $(seq 1 10); do
  G5_INST="${RUN_ID}-g5-r${i}"
  register_instance "$G5_INST"
  run_json_gate "g5-native-2-run${i}" 300 g5 "$i" "$GOOGLE_IMAGE_ID" "$G5_INST" "account-1,account-2,account-3" "native" "2" -- \
    python3 scripts/check_native.py --binary "$STRIPPED_BIN" --podman "$PODMAN_TRACE" \
    --runtime krun --image "$GOOGLE_IMAGE_ID" --fake-google "$FAKE_GOOGLE_BIN" \
    --accounts 2 --instance "$G5_INST" --scratch-dir "$SCRATCH_DIR"
done

# ---------------------------------------------------------------------------
# G6: Ten consecutive six-account native runs (krun)
# ---------------------------------------------------------------------------
for i in $(seq 1 10); do
  G6_INST="${RUN_ID}-g6-r${i}"
  register_instance "$G6_INST"
  run_json_gate "g6-native-6-run${i}" 420 g6 "$i" "$GOOGLE_IMAGE_ID" "$G6_INST" \
    "account-1,account-2,account-3,account-4,account-5,account-6,account-7" "native" "6" -- \
    python3 scripts/check_native.py --binary "$STRIPPED_BIN" --podman "$PODMAN_TRACE" \
    --runtime krun --image "$GOOGLE_IMAGE_ID" --fake-google "$FAKE_GOOGLE_BIN" \
    --accounts 6 --instance "$G6_INST" --scratch-dir "$SCRATCH_DIR"
done

# ---------------------------------------------------------------------------
# G7: Native mock-relay 100-cycle idle qualification (mock image, no --fake-google)
# ---------------------------------------------------------------------------
G7_INST="${RUN_ID}-g7"
register_instance "$G7_INST"
run_json_gate g7-idle-native-mock 2400 g7 1 "$MOCK_IMAGE_ID" "$G7_INST" "alpha,beta" \
  "resource" "$ACTUAL_SHA" "$STRIPPED_SHA256" "$BIN_BYTES" "krun" "$MOCK_IMAGE_ID" "native-mock-relay" "$G7_INST" "$STRIPPED_BIN" -- \
  python3 scripts/measure_idle.py --binary "$STRIPPED_BIN" --podman "$PODMAN_TRACE" \
  --runtime krun --native --image "$MOCK_IMAGE_ID" --instance "$G7_INST" --scratch-dir "$SCRATCH_DIR" \
  --cycles 100 --settle 30 --seconds 180

# ---------------------------------------------------------------------------
# Observer completion barrier: confirm all events flushed, then stop via pidfd
# ---------------------------------------------------------------------------
BARRIER_INST="${RUN_ID}-barrier"
BARRIER_NAME="wsmcp-${BARRIER_INST}"
register_aux_instance "$BARRIER_INST"
BARRIER_CID=""
run_barrier_container "$BARRIER_INST" "$BARRIER_NAME" "$MOCK_IMAGE_ID" "observer-barrier" BARRIER_CID

STOP_OBSERVER_RC=0
STOP_OBSERVER_EXIT=125
verify_evidence_dir
ensure_cleanup_deadline_mono
stop_observer_bounded "$EVIDENCE_DIR/observer-stop.json" || true

python3 - "$EVIDENCE_DIR/observer-stop.json" \
  "$EVENT_LOGGER" "$PROBE_CID" "$BARRIER_CID" "$STOP_OBSERVER_EXIT" "$STOP_OBSERVER_RC" <<'PY' | write_ev_file "observer-status.json"
import json, sys
stop_path, logger, pcid, bcid, obs_rc_raw, stop_rc_raw = sys.argv[1:]
stop_doc = json.loads(open(stop_path, encoding="utf-8").read())
obs_rc = int(obs_rc_raw)
stop_rc = int(stop_rc_raw)
alive = stop_doc.get("alive_before_stop") is True
stop_sig = stop_doc.get("stop_signal")
rem_alive = stop_doc.get("remaining_alive")
terminated_confirmed = stop_doc.get("terminated_confirmed") is True
process_state = stop_doc.get("process_state")
timed_out = stop_doc.get("timed_out")
ok = (
    stop_rc == 0
    and bool(logger)
    and logger != "none"
    and bool(pcid)
    and bool(bcid)
    and alive
    and stop_sig == "SIGTERM"
    and terminated_confirmed
    and process_state == "confirmed_terminated"
    and timed_out is False
    and rem_alive == 0
    and obs_rc in (0, 143)
)
doc = {
    "status": "PASS" if ok else "FAIL",
    "event_logger": logger,
    "probe_container_id": pcid,
    "probe_barrier_seen": bool(pcid),
    "completion_container_id": bcid,
    "completion_barrier_seen": bool(bcid),
    "alive_before_stop": alive,
    "stop_signal": stop_sig,
    "terminated_confirmed": terminated_confirmed,
    "process_state": process_state,
    "timed_out": timed_out,
    "remaining_alive": rem_alive,
    "observer_exit_code": obs_rc,
    "stop_verification": stop_doc.get("verification"),
}
print(json.dumps(doc, indent=2))
if not ok:
    sys.stderr.write(f"FAIL: observer status check failed: {doc}\n")
    sys.exit(1)
PY

# ---------------------------------------------------------------------------
# Gate 36: Write canonical gate expectations & run worker reconciliation
# ---------------------------------------------------------------------------
python3 - "$VALIDATOR_BIN" "$RUN_ID" \
  "$MOCK_IMAGE_ID" "$GOOGLE_IMAGE_ID" "$PROBE_CID" "$BARRIER_CID" <<'PY' | write_ev_file "gate-expectations.json"
import importlib.util, json, sys
mod_path, run_id, mock_img, google_img, probe_cid, barrier_cid = sys.argv[1:]
spec = importlib.util.spec_from_file_location("qualify_validate", mod_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
doc = mod.build_canonical_plan(run_id, mock_img, google_img, probe_cid, barrier_cid)
print(json.dumps(doc, indent=2))
PY

W_REC_OUT=""
W_REC_RC=0
W_REC_OUT="$(python3 "$VALIDATOR_BIN" workers \
  "$WORKER_REGISTRY" "$PODMAN_EVENTS" "$EVIDENCE_DIR/gate-expectations.json" "$EVIDENCE_DIR" 2>&1)" || W_REC_RC=$?
printf '%s\n' "$W_REC_OUT" | write_ev_file "worker-runtime-reconciliation.validation.txt"
printf '%s\n' "$W_REC_OUT"
if [ "$W_REC_RC" -ne 0 ]; then
  record_order "worker-runtime-reconciliation" "$W_REC_RC"
  exit "$W_REC_RC"
fi
record_order "worker-runtime-reconciliation" 0

# ---------------------------------------------------------------------------
# Gate 37: Run cleanup explicitly BEFORE final manifest verification and PASS
# ---------------------------------------------------------------------------
CLEANUP_RAN=1
if ! run_owned_cleanup; then
  CL_MSG="FAIL: post-run cleanup verification failed. See $EVIDENCE_DIR/cleanup-status.json"
  echo "$CL_MSG" | write_ev_file "cleanup-verification.validation.txt"
  echo "$CL_MSG" >&2
  record_order "cleanup-verification" 1
  exit 1
fi
echo "PASS: cleanup verified (zero owned pids, zero owned containers, scratch & worktree removed)" \
  | write_ev_file "cleanup-verification.validation.txt"
record_order "cleanup-verification" 0

verify_evidence_dir
M_REC_OUT=""
M_REC_RC=0
M_REC_OUT="$(python3 "$VALIDATOR_BIN" manifest "$EVIDENCE_DIR" \
  "$ACTUAL_SHA" "$EXPECTED_SCRIPT_SHA256" "$EXPECTED_VALIDATOR_SHA256" 2>&1)" || M_REC_RC=$?
printf '%s\n' "$M_REC_OUT" | write_ev_file "manifest-reconciliation.validation.txt"
printf '%s\n' "$M_REC_OUT"
if [ "$M_REC_RC" -ne 0 ]; then
  exit "$M_REC_RC"
fi

echo "FINAL_STATUS=PASS evidence_dir=$EVIDENCE_DIR run_id=$RUN_ID commit=$ACTUAL_SHA"
