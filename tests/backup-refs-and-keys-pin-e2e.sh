#!/usr/bin/env bash
# Regression pin: remote-backup hardening (audit zone 3).
#  - S3 keys reach curl's config file through ONE checked writer (a newline in a key
#    used to add directives such as `output = "<path>"`)
#  - prune matches a site's exact archive name, not the `{domain}-` prefix
#  - a backup policy cannot name another admin's server or destination
#  - the verification and drill lists are scoped to the caller's servers
#  - schedule/policy crons are checked by content, and the onboarding status counts only the caller's backups
#   run: bash tests/backup-refs-and-keys-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SVC="$REPO/panel/agent/src/services/remote_backup.rs"
RT="$REPO/panel/agent/src/routes/remote_backup.rs"
ORC="$REPO/panel/backend/src/routes/backup_orchestrator.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

n=$(grep -c 'format!("user = ' "$SVC")
[ "$n" -eq 1 ] && ok "one place builds the curl user directive" || bad "curl user directive built in $n places"
n=$(grep -c 's3_credentials_file("' "$SVC")
[ "$n" -ge 4 ] && ok "upload, test, list and delete all use the checked writer" || bad "only $n callers of s3_credentials_file"
grep -q "c == '\"' || c == '\\\\\\\\' || c.is_control()" "$SVC" && ok "writer refuses quote, backslash and control characters" || bad "writer check missing"

grep -q 'is_site_archive_of(f, &body.domain)' "$RT" && ok "prune matches the exact archive name" || bad "prune does not use is_site_archive_of"
grep -q 'format!("{}-", body.domain)' "$RT" && bad "prune still matches by {domain}- prefix" || ok "prefix match is gone"

for fn in create_policy update_policy; do
  body=$(awk -v f="pub async fn $fn" 'index($0,f){g=1} g{print} g&&/^}/{exit}' "$ORC")
  grep -q 'check_policy_refs(' <<<"$body" && ok "$fn checks server and destination ownership" || bad "$fn does not check ownership"
done
for fn in list_verifications list_drills; do
  body=$(awk -v f="pub async fn $fn" 'index($0,f){g=1} g{print} g&&/^}/{exit}' "$ORC")
  grep -q 'sv.user_id = \$3' <<<"$body" && ok "$fn is scoped to the caller's servers" || bad "$fn is not scoped"
done
SCH="$REPO/panel/backend/src/routes/backup_schedules.rs"
grep -q 'is_valid_cron(field)' "$ORC" && ok "policy cron is checked by content" || bad "policy cron is shape-only"
grep -q 'is_valid_cron_5(&body.schedule)' "$SCH" && ok "per-site schedule uses the same cron check" || bad "per-site schedule is not content-checked"
body=$(awk '/pub async fn setup_status/{g=1} g{print}' "$SCH")
grep -q 'COUNT(\*) FROM database_backups"' <<<"$body" && bad "setup_status counts every user's database backups" || ok "setup_status scopes database backups to the caller"
grep -q 'COUNT(\*) FROM volume_backups"' <<<"$body" && bad "setup_status counts every user's volume backups" || ok "setup_status scopes volume backups to the caller"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
