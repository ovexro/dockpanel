#!/usr/bin/env bash
# Regression pin (audit zone 6): four ways an alert outlived, or missed, its cause.
#  1. check_escalations ignored maintenance windows: an alert already firing when the window opened
#     was re-paged through it, against docs/guides/monitoring.md ("the alert engine stops paging them").
#  2. A monitor deleted or switched off while its slow_response alert fired left the row firing for good
#     (the Dashboard count stayed up and escalation kept paging about a monitor that no longer exists).
#  3. Re-enabling a paused heartbeat monitor judged it by its old last_checked_at: "heartbeat missed"
#     the moment it was switched back on.
#  4. A heartbeat that was down and then pinged recovered silently: the miss paged, the recovery did not.
#  5. PagerDuty never resolved anything: no dedup_key was ever sent (the API refuses a resolve without
#     one) and a monitor recovery went out as a trigger. Firing, escalation and recovery now share a key.
#  6. A site deleted or its SSL revoked left its ssl_expiry alert firing (alerts.site_id is SET NULL, the
#     ssl sweep only visits sites that still have a cert); a service switched to disabled/uninstalled left
#     its service_down alert firing (the sweep skipped those states before reaching any resolve arm).
#  7. The same for a stack's and a registered certificate's ssl_expiry alert (server-keyed): a stack
#     removed, moved to another domain or off ACME, or a certificate no stack serves / deleted, left it firing.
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
N="$REPO/panel/backend/src/services/notifications.rs"
grep -q 'body\["dedup_key"\]' "$N" && ok "PagerDuty payloads carry a dedup_key" || bad "PagerDuty payloads carry no dedup_key"
grep -q "resolving && dedup_key.is_none()" "$N" && ok "a resolve without a key is skipped, never sent as a trigger" || bad "a keyless resolve is still posted"
body=$(fn "$N" "pub async fn try_fire_alert("); grep -q "Some(&pd_key)" <<<"$body" && ok "the firing page carries the alert's key" || bad "try_fire_alert sends no key"
body=$(fn "$N" "pub async fn resolve_alert("); grep -q "Some(&pd_key)" <<<"$body" && ok "the recovery carries the same key" || bad "resolve_alert sends no key"
grep -q "pagerduty_dedup_key" "$A" && ok "escalation re-pages carry the same key" || bad "escalation re-pages open new PagerDuty incidents"
grep -q 'DockPanel Resolved: {}' "$U" && grep -q 'dockpanel:monitor:{}' "$U" && ok "a monitor recovery is a resolve on the monitor's key" || bad "a monitor recovery is sent as a trigger"
S="$REPO/panel/backend/src/routes/sites.rs"; R="$REPO/panel/backend/src/routes/ssl.rs"
body=$(fn "$S" "pub async fn remove("); b1=${body%%DELETE FROM sites WHERE id*}
grep -q "close_site_ssl_alert" <<<"$b1" && ok "deleting a site closes its ssl_expiry alert BEFORE the row (and its link) is gone" || bad "site delete leaves the ssl_expiry alert firing"
body=$(fn "$R" "pub async fn revoke("); grep -q "close_site_ssl_alert" <<<"$body" && ok "revoking SSL closes the site's ssl_expiry alert" || bad "ssl revoke leaves the ssl_expiry alert firing"
body=$(fn "$N" "pub async fn close_site_ssl_alert("); grep -q "DELETE FROM alert_state" <<<"$body" && grep -q "resolve_alert" <<<"$body" \
  && ok "the close drops the warning-ladder stamp and resolves with a notice" || bad "close_site_ssl_alert is incomplete"
body=$(fn "$A" "async fn check_service_health("); grep -q 'status == "not_installed" || status == "disabled"' <<<"$body" && grep -q "service_down" <<<"${body%%status == \"stopped\"*}" \
  && ok "a service that becomes disabled/uninstalled resolves its service_down alert" || bad "a disabled service keeps its service_down alert firing"
ST="$REPO/panel/backend/src/routes/stacks.rs"; TC="$REPO/panel/backend/src/routes/tls_certificates.rs"
body=$(fn "$N" "pub async fn close_server_ssl_alert("); grep -q "DELETE FROM alert_state WHERE server_id" <<<"$body" && grep -q "resolve_alert" <<<"$body" \
  && ok "the server-keyed close drops the ladder stamp and resolves under the same state_key" || bad "close_server_ssl_alert is incomplete"
body=$(fn "$ST" "pub async fn remove("); grep -q "close_stack_ssl_alerts" <<<"$body" && ok "removing a stack closes its expiry alert and its certificate's" || bad "stack remove leaves its ssl_expiry alerts firing"
body=$(fn "$ST" "pub async fn update("); grep -q "close_stack_ssl_alerts" <<<"$body" && grep -q 'vacating.is_some() || tls.mode != "acme"' <<<"$body" \
  && ok "editing a stack off its domain / off ACME closes the old expiry alert" || bad "stack update leaves the old ssl_expiry alert firing"
body=$(fn "$ST" "async fn close_stack_ssl_alerts("); grep -q "stack_ssl_expiry_state_key" <<<"$body" && grep -q "registered_cert_expiry_state_key" <<<"$body" && grep -q "still_served" <<<"$body" \
  && ok "the stack close uses the fire-side keys and keeps a certificate another stack still serves" || bad "close_stack_ssl_alerts is incomplete"
body=$(fn "$TC" "pub async fn remove("); grep -q "close_server_ssl_alert" <<<"$body" && ok "deleting a registered certificate closes its expiry alert" || bad "certificate delete leaves its ssl_expiry alert firing"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
