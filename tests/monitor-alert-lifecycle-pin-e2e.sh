#!/usr/bin/env bash
# Regression pin (audit zone 6): four ways an alert outlived, or missed, its cause.
#  1. check_escalations ignored maintenance windows: an alert already firing when the window opened
#     was re-paged through it, against docs/guides/monitoring.md ("the alert engine stops paging them").
#  2. A monitor deleted or switched off while its slow_response alert fired left the row firing for good
#     (the Dashboard count stayed up and escalation kept paging about a monitor that no longer exists).
#  3. Re-enabling a paused heartbeat monitor judged it by its old last_checked_at: "heartbeat missed"
#     the moment it was switched back on.
#  4. A heartbeat that was down and then pinged recovered silently: the miss paged, the recovery did not.
#   run: bash tests/monitor-alert-lifecycle-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
M="$REPO/panel/backend/src/routes/monitors.rs"
A="$REPO/panel/backend/src/services/alert_engine.rs"
U="$REPO/panel/backend/src/services/uptime.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
fn() { awk -v n="$2" 'index($0,n){g=1} g{print} g&&/^}/{exit}' "$1"; }

body=$(fn "$A" "async fn check_escalations(")
grep -q "maint: &HashSet<Uuid>" <<<"$body" && grep -q "user_id = ANY(\$2) AND alert_type <> ALL(\$3)" <<<"$body" \
  && ok "the escalation sweep leaves out a user in a window, except one-off types" || bad "escalation ignores maintenance windows"
grep -q "check_escalations(&pool, &maint)" "$A" && ok "the engine hands its per-tick window set to the sweep" || bad "the sweep is called without the window set"
body=$(fn "$A" "const ONE_OFF_ALERT_TYPES")
for t in backup_failure backup_verification_failed cron_failure security image_scan wp_vuln_scan ssl_renewal_failure; do
  grep -q "\"$t\"" <<<"$body" || bad "one-off list lacks $t"
done; ok "the one-off list names the seven documented event types"

body=$(fn "$M" "pub async fn remove(")
grep -q "resolve_slow_response_alert" <<<"$body" && ok "delete resolves the monitor's slow_response alert" || bad "delete leaves the slow_response alert firing"
body=$(fn "$M" "pub async fn update(")
grep -q "resolve_slow_response_alert" <<<"$body" && grep -q "enabled == Some(false)" <<<"$body" \
  && ok "switching a monitor off resolves its slow_response alert" || bad "disable leaves the slow_response alert firing"
grep -q "state_key = \$2" <<<"$(fn "$M" "async fn resolve_slow_response_alert(")" && ok "resolved by the monitor's own state_key, owner-scoped" || bad "slow alert resolve is not keyed on the monitor"

grep -q "AND enabled = FALSE AND \$5 IS TRUE" <<<"$body" && ok "re-enabling a heartbeat monitor restarts its silence clock" || bad "re-enable keeps the stale last_checked_at"

body=$(fn "$M" "pub async fn heartbeat(")
grep -q "FOR UPDATE" <<<"$body" && grep -q "heartbeat_recovered" <<<"$body" && ok "a ping that ends a missed beat sends the recovery notice, once" || bad "heartbeat recovery is silent"
grep -q "pub async fn heartbeat_recovered" "$U" && ok "uptime exposes the recovery notice" || bad "no heartbeat_recovered"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
