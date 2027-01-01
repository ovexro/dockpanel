#!/usr/bin/env bash
# Regression pins: the panel must not stop listening to the agent after 60 seconds
# while the agent is still doing a backup, a restore, a verification or an image pull.
#
# BUG (found 2026-12-09 while testing #183 on a VPS): `AgentHandle::post` gives up
# after 60s ("agent request timed out after 60s"). A 1.2 GB site needs ~75s for its
# archive, and the agent cuts it in two `tar` passes of up to 300s each. The agent
# does not notice the panel has gone: it finishes, the archive sits on disk, and the
# panel has already recorded the backup as failed (the policy executor then retried
# and took a SECOND archive). The same plain `post` carried database dumps, backup
# verification, auto-rollback restores, the pre-deploy/pre-delete snapshots and the
# Docker app deploy, whose image pull has no relation to a 60s budget (seen with n8n).
#
# The fix gives each of them a named budget (services/agent.rs):
#   BACKUP_OP_TIMEOUT_SECS (660)  - detached tasks, longer than the agent's own limit
#   DB_RESTORE_TIMEOUT_SECS (270) - handlers that await the call themselves; the
#                                   router cuts every request at 300s
#
# SOURCE pins, no running panel needed.   run: bash tests/backend-long-ops-timeout-pin-e2e.sh
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$REPO/panel/backend/src"
AGENT_SVC="$SRC/services/agent.rs"

PASS=0
FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

# long_call <file> <anchor> <constant> <label> [before] [after]
# EVERY occurrence of <anchor> (a fixed string) must sit in a window that calls
# `post_long` with <constant> and no plain `.post(`. A call that moved or was removed
# makes the anchor vanish, which fails too: re-scope the pin rather than lose it.
long_call() {
  local file="$SRC/$1" anchor="$2" const="$3" label="$4" before="${5:-3}" after="${6:-4}"
  local lines n win
  lines=$(grep -n -F -- "$anchor" "$file" 2>/dev/null | cut -d: -f1)
  if [ -z "$lines" ]; then
    bad "$label (anchor not found in $1)"
    return
  fi
  for n in $lines; do
    local from=$((n - before))
    [ "$from" -lt 1 ] && from=1
    win=$(sed -n "${from},$((n + after))p" "$file")
    if grep -q 'post_long' <<< "$win" \
      && grep -q "$const" <<< "$win" \
      && ! grep -Eq '\.post\(' <<< "$win"; then
      ok "$label (line $n)"
    else
      bad "$label (line $n: not post_long with $const)"
    fi
  done
}

echo "── 1. the budgets exist and are ordered ──"
b=$(grep -E '^pub const BACKUP_OP_TIMEOUT_SECS: u64 = ' "$AGENT_SVC" | grep -oE '[0-9]+' | tail -1)
d=$(grep -E '^pub const DB_RESTORE_TIMEOUT_SECS: u64 = ' "$AGENT_SVC" | grep -oE '[0-9]+' | tail -1)
if [ -n "${b:-}" ] && [ "$b" -ge 600 ]; then
  ok "BACKUP_OP_TIMEOUT_SECS = $b, longer than the agent's 300s tar pass (it must outlast the agent's own limit)"
else
  bad "BACKUP_OP_TIMEOUT_SECS missing or below 600 (got '${b:-none}')"
fi
if [ -n "${d:-}" ] && [ "$d" -gt 60 ] && [ "$d" -lt 300 ]; then
  ok "DB_RESTORE_TIMEOUT_SECS = $d, above the plain 60s and below the router's 300s cut"
else
  bad "DB_RESTORE_TIMEOUT_SECS missing or outside 61..299 (got '${d:-none}')"
fi

echo "── 2. detached tasks wait BACKUP_OP_TIMEOUT_SECS ──"
B=BACKUP_OP_TIMEOUT_SECS
long_call routes/backups.rs         '"/backups/{}/create", domain_clone'              $B "manual site backup"
long_call routes/backups.rs         '"/backups/{}/restore/{}", domain_clone, filename' $B "manual site restore" 3 12
long_call routes/deploy.rs          '"/backups/{}/create", domain'                    $B "pre-deploy snapshot"
long_call routes/deploy.rs          'let restore_path = format!("/backups/{}/restore/{}", domain, filename)' $B "auto-rollback restore" 1 3
long_call services/backup_policy_executor.rs '"/backups/{domain}/create"'             $B "scheduled site backup (both attempts)" 1 1
# GH #225: the dump path is chosen first (container `/db-backups/dump` or an
# external server's `/external-db/dump`), so the anchor is the call that uses it.
# The wait is `budget`: BACKUP_OP_TIMEOUT_SECS for a container dump, the longer
# EXTERNAL_DB_DUMP_TIMEOUT_SECS (client-image pull + dump) for an external one.
long_call services/backup_policy_executor.rs 'post_long(dump_path'                     budget "scheduled database dump (both attempts)" 0 0
PE_BUDGET=$(sed -n '/let budget = if dump_path == "\/external-db\/dump" {/,/};/p' "$SRC/services/backup_policy_executor.rs")
if grep -q 'EXTERNAL_DB_DUMP_TIMEOUT_SECS' <<< "$PE_BUDGET" && grep -q "$B" <<< "$PE_BUDGET"; then
  ok "scheduled database dump budget: $B, or EXTERNAL_DB_DUMP_TIMEOUT_SECS for an external server"
else
  bad "scheduled database dump budget is not BACKUP_OP_TIMEOUT_SECS / EXTERNAL_DB_DUMP_TIMEOUT_SECS"
fi
long_call services/backup_verifier.rs '"/backups/verify/site"'                        $B "scheduled site verification" 1 1
long_call services/backup_verifier.rs '"/backups/verify/volume"'                      $B "scheduled volume verification" 1 1
long_call routes/backup_orchestrator.rs '"/backups/verify/site"'                      $B "on-demand site verification" 1 1
long_call routes/backup_orchestrator.rs '"/backups/verify/volume"'                    $B "on-demand volume verification" 1 1
long_call routes/docker_apps.rs     '"/apps/deploy"'                                  $B "app deploy (image pull)" 1 1

long_call routes/deploy.rs          'post_long("/deploy/atomic"'                       DEPLOY_TIMEOUT_SECS "atomic site deploy" 0 0
long_call routes/deploy.rs          'post_long("/deploy/run"'                          DEPLOY_TIMEOUT_SECS "site deploy" 0 0

# The anchors above name the calls somebody remembered. The per-site schedule
# (backup_scheduler.rs) was not among them and kept the 60s cap until 2027-01. This arm takes EVERY backup-create call, wherever it is.
echo "── 2b. no backup-create call anywhere uses the 60s post ──"
n_calls=0
while IFS=: read -r file line _; do
  n_calls=$((n_calls + 1))
  from=$((line - 3))
  [ "$from" -lt 1 ] && from=1
  win=$(sed -n "${from},$((line + 6))p" "$file")
  rel=${file#"$SRC/"}
  if grep -q 'post_long' <<< "$win" \
    && grep -q '_TIMEOUT_SECS' <<< "$win" \
    && ! grep -Eq '\.post\(' <<< "$win"; then
    ok "backup create waits with a named budget ($rel:$line)"
  else
    bad "backup create uses the 60s post or no named budget ($rel:$line)"
  fi
done < <(grep -rnE '/backups/[{][a-z_]*[}]/create' "$SRC" --include='*.rs')
[ "$n_calls" -ge 6 ] || bad "only $n_calls backup-create calls found: the sweep has gone blind"

# A backup that now waits as long as the agent works holds its scheduler's tick for that
# long: matching only the current minute would drop whatever fell due behind it.
echo "── 2c. a long backup does not make the next due schedule vanish ──"
for f in services/backup_scheduler.rs services/backup_policy_executor.rs; do
  body=$(cat "$SRC/$f")
  if grep -q 'due\.advance(now)' <<< "$body" \
    && grep -Eq 'minutes\.iter\(\)\.any\(\|m\| cron_matches_now\(' <<< "$body" \
    && ! grep -Eq 'cron_matches_now\([^)]*&now\)' <<< "$body"; then
    ok "$f examines every minute since its last tick"
  else
    bad "$f matches only the current minute"
  fi
done

echo "── 3. handlers that await the call themselves stay under the router's 300s ──"
D=DB_RESTORE_TIMEOUT_SECS
long_call routes/backup_orchestrator.rs 'post_long(dump_path'                          $D "manual database backup" 0 0
long_call routes/backup_orchestrator.rs 'let agent_path = format!("/volume-backups/{}/restore/{}", backup.container_name' $D "volume restore" 1 8
long_call routes/sites.rs           '"reason": "pre-delete"'                          $D "pre-delete snapshot" 6 6

echo
printf 'passed %d, failed %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
