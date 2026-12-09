#!/usr/bin/env bash
# Regression pins (GH #205): a database owned by a STACK must be backed up, listed,
# restored, deleted and verified like one owned by a site.
#
# BUG: since v2.242.0 a `databases` row has exactly one owner, a site OR a stack
# (chk_databases_owner; site_id is NULL for stack-owned rows). The scheduled policy
# executor was moved to LEFT JOIN sites + LEFT JOIN docker_stacks, but the manual
# backup, the list, delete, restore, the 6-hourly verifier and the onboarding
# "has a backup" check still did a plain `JOIN sites`. Result: the stack database
# showed up as a Quick Backup button, clicking it answered "Database not found", and
# its backups never appeared in the DB Backups tab nor got verified.
#
# SOURCE pins, no running panel needed.   run: bash tests/stack-database-backups-pin-e2e.sh
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$REPO/panel/backend/src"
FILES=(
  "$SRC/routes/backup_orchestrator.rs"
  "$SRC/routes/backup_schedules.rs"
  "$SRC/services/backup_verifier.rs"
  "$SRC/services/backup_policy_executor.rs"
  "$SRC/routes/iac.rs"
)

PASS=0
FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

echo "── 1. no backup path reaches a database only through its site ──"
for f in "${FILES[@]}"; do
  [ -f "$f" ] || { bad "missing $f"; continue; }
  # An inner `JOIN sites` on the database's site_id drops every stack-owned row.
  hits=$(grep -nE '(^|[^T] )JOIN sites s ON (d\.site_id = s\.id|s\.id = d\.site_id)' "$f" | grep -v 'LEFT JOIN' || true)
  if [ -z "$hits" ]; then
    ok "$(basename "$f"): no inner JOIN sites on databases.site_id"
  else
    bad "$(basename "$f"): inner JOIN sites on databases.site_id: $hits"
  fi
done

echo "── 2. each of those paths also joins the stack owner ──"
# manual create, list, delete, restore, verifier, setup-status, policy executor
want_orch=4; want_sched=1; want_ver=1; want_exec=1; want_iac=1
check_count() {
  local f="$1" want="$2" n
  n=$(grep -cE 'LEFT JOIN docker_stacks st ON (d\.stack_id = st\.id|st\.id = d\.stack_id)' "$f")
  if [ "$n" -ge "$want" ]; then ok "$(basename "$f"): $n stack-owner join(s) (>= $want)"
  else bad "$(basename "$f"): $n stack-owner join(s), want >= $want"; fi
}
check_count "$SRC/routes/backup_orchestrator.rs" $want_orch
check_count "$SRC/routes/backup_schedules.rs" $want_sched
check_count "$SRC/services/backup_verifier.rs" $want_ver
check_count "$SRC/services/backup_policy_executor.rs" $want_exec
check_count "$SRC/routes/iac.rs" $want_iac

echo "── 3. ownership is checked on the COALESCEd owner, not on sites alone ──"
n=$(grep -c 'COALESCE(s.user_id, st.user_id)' "$SRC/routes/backup_orchestrator.rs")
if [ "$n" -ge 4 ]; then ok "backup_orchestrator.rs: $n owner checks via COALESCE(s.user_id, st.user_id)"
else bad "backup_orchestrator.rs: $n owner checks, want >= 4"; fi

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
