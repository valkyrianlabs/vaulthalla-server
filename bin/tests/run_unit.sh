#!/usr/bin/env bash
# DB-backed unit tests (vh_unit_tests) against per-run databases: `make test`.
#
#   bin/tests/run_unit.sh [--build-dir DIR] [--keep-db] [-j N] [-- <gtest args>]   e.g. -- --gtest_filter='RoleParity*'
#
# Linux runs N processes at once (-j, default VH_UNIT_JOBS or 4), each a shard of whole suites (VH_UNIT_SHARD, 3N of
# them) with a database of its own (vh_harness_unit_<run>_s<i>, owned by the vh_harness role), created for this run
# and always dropped; each shard's output goes to <build>/unit-logs/shard-<i>.log, printed when all are done. -j 1
# runs one process on one database and streams its output (macOS always does). The suites recreate their schema
# themselves, so the databases start empty. The tests run as you, not root (permission tests would mean something
# else as root); the role's settings are read from the root-only file and handed only to the test process's
# environment. Nothing is installed, no role is rotated, no other database is touched.
#
# Live R2 tests (LiveR2.*, tests/helpers/live_bucket.hpp, never CI) are opt-in: they read VH_LIVE_TESTS=1 and the R2
# admin key from the environment, which the `env -i` below clears. Only with VH_LIVE_TESTS=1 in the caller's
# environment are exactly the variables in LIVE_ENV_VARS handed through: on a pipe (never argv, never a file), to the
# test process only; without it the live tests skip. E.g.
#   (eval "$(grep -E '^export VH_R2_ADMIN_' .bashrc)"; VH_LIVE_TESTS=1 bin/tests/run_unit.sh -- --gtest_filter='Live*')
#
# macOS: no host setup and no sudo. The build environment is tools/macos/env.sh and the database a disposable cluster
# of the run's own (tools/macos/test-db.sh in a per-run directory on a free port), always removed afterwards
# (--keep-db leaves it running). The live-test opt-in works the same way.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ITEST_TAG=unit
# shellcheck source=bin/tests/lib/itest.sh
. "$SCRIPT_DIR/lib/itest.sh"

BUILD_DIR="$REPO_ROOT/build-itest"
KEEP_DB=false
TIMEOUT_SECS="${VH_UNIT_TIMEOUT:-3600}"
GTEST_ARGS=()
JOBS="${VH_UNIT_JOBS:-4}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-dir) BUILD_DIR="$(itest_abspath "$2")"; shift 2 ;;
    --keep-db) KEEP_DB=true; shift ;;
    --) shift; GTEST_ARGS=("$@"); break ;;
    -j|--jobs) JOBS="$2"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) itest_die "unknown option: $1 (gtest arguments go after --)" ;;
  esac
done

if [[ "$(uname -s)" == Darwin ]]; then itest_preflight_darwin; else itest_preflight; fi
itest_log "building vh_unit_tests in $BUILD_DIR"
itest_ensure_build "$BUILD_DIR" core/vh_unit_tests core/vh_unit_test_helpers  # the helpers the derive/preview suites spawn
BIN="$BUILD_DIR/core/vh_unit_tests"
[[ -x "$BIN" ]] || itest_die "not built: $BIN"

[[ "$JOBS" =~ ^[1-9][0-9]?$ ]] || itest_die "-j takes 1-99 jobs, got: $JOBS"
RUN_ID="$(date -u +%Y%m%dt%H%M%S)_$$"
DB_NAME="vh_harness_unit_${RUN_ID}"
DB_NAMES=()  # the databases this run created (Linux), each dropped by cleanup
PG_DIR=""  # macOS: the per-run cluster's directory, set before tools/macos/test-db.sh starts it
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [[ -n "$PG_DIR" ]]; then
    if [[ "$KEEP_DB" == true ]]; then
      itest_log "keeping the cluster (--keep-db); remove it with: VH_TEST_PG_DIR=$PG_DIR tools/macos/test-db.sh down"
    elif VH_TEST_PG_DIR="$PG_DIR" "$REPO_ROOT/tools/macos/test-db.sh" down 2>/dev/null; then
      itest_log "test cluster removed: $PG_DIR"
    else
      itest_log "error: could not remove the test cluster in $PG_DIR"; rc=1
    fi
  fi
  local db
  for db in ${DB_NAMES[@]+"${DB_NAMES[@]}"}; do
    if [[ "$KEEP_DB" == true ]]; then
      itest_log "keeping $db (--keep-db); drop it with: sudo -u postgres dropdb --force $db"
    elif itest_drop_db "$db"; then
      itest_log "database dropped: $db"
    else
      itest_log "error: could not drop $db"; rc=1
    fi
  done
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The opt-in switch, the R2 admin key (each run creates and deletes one vh-test-* bucket), the optional Cloudflare API
# token of the event-notification test, the B2 test key, and the AWS bucket and sign-in someone set up for one run.
LIVE_ENV_VARS=(VH_LIVE_TESTS VH_R2_ADMIN_ACCESS_KEY VH_R2_ADMIN_SECRET_KEY VH_R2_ADMIN_ENDPOINT VH_R2_ADMIN_REGION
               VH_CF_API_TOKEN VH_B2_TEST_KEY_ID VH_B2_TEST_APP_KEY VH_AWS_TEST)
# Prints `export NAME=<quoted value>` lines for the live variables that are set (nothing unless VH_LIVE_TESTS=1).
live_env_exports() {
  [[ "${VH_LIVE_TESTS:-}" == 1 ]] || return 0
  local v
  for v in "${LIVE_ENV_VARS[@]}"; do
    [[ -n "${!v:-}" ]] && printf 'export %s=%q\n' "$v" "${!v}"
  done
  return 0
}

if [[ "$(uname -s)" == Darwin ]]; then
  # A per-run directory and port, so a cluster someone started by hand (tools/macos/test-db.sh up) is never reused
  # or torn down. cleanup removes the directory, after a partial start too.
  PG_DIR="${TMPDIR:-/tmp}"
  PG_DIR="${PG_DIR%/}/vh-unit-pg-$$"
  PG_PORT="${VH_TEST_PG_PORT:-$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')}"
  DB_EXPORTS="$(VH_TEST_PG_DIR="$PG_DIR" VH_TEST_PG_PORT="$PG_PORT" "$REPO_ROOT/tools/macos/test-db.sh" up)" \
    || itest_die "could not start the test cluster (tools/macos/test-db.sh up)"
  itest_log "test cluster 127.0.0.1:$PG_PORT in $PG_DIR; running $BIN ${GTEST_ARGS[*]-}"
  # The live variables pass (from this environment, never argv) only with the opt-in, as on Linux.
  PASS_VARS=""
  if [[ "${VH_LIVE_TESTS:-}" == 1 ]]; then PASS_VARS="$(IFS=,; echo "${LIVE_ENV_VARS[*]}")"; fi
  set +e
  printf '%s\n' "$DB_EXPORTS" | itest_exec_darwin "$TIMEOUT_SECS" "$PASS_VARS" \
    "$REPO_ROOT/deploy/config/config.yaml" "$(dirname "$BIN")" "$BIN" ${GTEST_ARGS[@]+"${GTEST_ARGS[@]}"}
  rc=$?
  set -e
  exit "$rc"
fi

# Root reads the settings file, then drops back to the invoking user with the settings in the environment only.
# stdin carries the live-test exports (usually nothing); the tests themselves get /dev/null.
# run_shard DB SHARD: runs the binary on DB; SHARD ("<i>/<n>", or empty for the whole binary) becomes VH_UNIT_SHARD.
run_shard() {
  live_env_exports | sudo -n env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 bash -c '
    set -a; . "$1"; set +a
    live_exports="$(cat)"; eval "$live_exports"; unset live_exports
    export VH_TEST_DB_NAME="$2" VH_PATH_TO_CONFIG="$3" HOME="$4"
    [[ -n "$9" ]] && export VH_UNIT_SHARD="$9"
    uid="$5" gid="$6" dir="$7" timeout_s="$8"
    shift 9
    cd "$dir"
    exec setpriv --reuid="$uid" --regid="$gid" --init-groups -- timeout --signal=TERM --kill-after=30 "$timeout_s" "$@" </dev/null
  ' bash "$ITEST_DB_ENV" "$1" "$REPO_ROOT/deploy/config/config.yaml" "$HOME" "$(id -u)" "$(id -g)" \
    "$(dirname "$BIN")" "$TIMEOUT_SECS" "$2" "$BIN" ${GTEST_ARGS[@]+"${GTEST_ARGS[@]}"}
}

if [[ "$JOBS" == 1 ]]; then
  itest_create_db "$DB_NAME"
  DB_NAMES+=("$DB_NAME")
  itest_log "database $DB_NAME; running $BIN ${GTEST_ARGS[*]-}"
  run_shard "$DB_NAME" ""
  exit $?
fi

# Three shards per job, started as jobs free up: a shard with a slow suite doesn't hold the run's end on its own.
SHARDS=$((JOBS * 3))
LOG_DIR="$BUILD_DIR/unit-logs"
rm -rf "$LOG_DIR" && mkdir -p "$LOG_DIR"
for ((i = 0; i < SHARDS; i++)); do
  itest_create_db "${DB_NAME}_s$i"
  DB_NAMES+=("${DB_NAME}_s$i")
done
itest_log "$SHARDS shards, $JOBS at a time, on ${DB_NAME}_s*; running $BIN ${GTEST_ARGS[*]-} (logs: $LOG_DIR)"
running=0
for ((i = 0; i < SHARDS; i++)); do
  if [[ "$running" -ge "$JOBS" ]]; then wait -n || true; running=$((running - 1)); fi
  (
    rc=0
    run_shard "${DB_NAME}_s$i" "$i/$SHARDS" >"$LOG_DIR/shard-$i.log" 2>&1 || rc=$?
    echo "$rc" >"$LOG_DIR/shard-$i.rc"
  ) &
  running=$((running + 1))
done
wait
rc=0
for ((i = 0; i < SHARDS; i++)); do
  printf '\n===== shard %d/%d (%s) =====\n' "$i" "$SHARDS" "$LOG_DIR/shard-$i.log"
  cat "$LOG_DIR/shard-$i.log"
done
for ((i = 0; i < SHARDS; i++)); do
  shard_rc="$(cat "$LOG_DIR/shard-$i.rc" 2>/dev/null || echo missing)"
  [[ "$shard_rc" == 0 ]] || rc=1
  itest_log "shard $i/$SHARDS exited $shard_rc"
done
exit "$rc"
