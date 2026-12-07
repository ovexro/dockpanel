#!/usr/bin/env bash
# Regression pin: three defects in what the panel tells people and what it lets an admin remove.
#  A. Email bodies interpolated monitor names, alert messages, build errors and scanned paths as HTML.
#  B. A critical alert was appended to ANY incident under 5 minutes old, a hand-written public one too.
#  C. Uninstalling PHP did not look at the sites still running on it (they answered 502).
#   run: bash tests/alert-html-incident-php-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
S="$REPO/panel/backend/src"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
fn() { awk -v n="$2" 'index($0,n){g=1} g{print} g&&/^}/{exit}' "$1"; }
has() { grep -qF -- "$2" "$S/$1"; }
need() { if has "$1" "$2"; then ok "$3"; else bad "$3"; fi; }

echo "── A. email bodies escape what they interpolate ──"
defs=$(grep -rhE '^\s*(pub(\(crate\))? )?fn (html_escape|esc)\(' "$S" | wc -l)
[ "$defs" -eq 1 ] && has helpers.rs 'pub fn html_escape(' && ok "one HTML escaper, in helpers.rs" || bad "HTML escaper copies: $defs"
n=$(grep -cF '(html_escape(title), html_escape(message))' "$S/services/notifications.rs")
[ "$n" -eq 2 ] && ok "firing and resolved alert mail" || bad "alert mail escapes $n of 2 bodies"
n=$(grep -cF '.replace("{{message}}", &html_escape(message))' "$S/services/notifications.rs")
[ "$n" -eq 2 ] && ok "operator email templates, both senders" || bad "templates escape $n of 2 senders"
need services/alert_engine.rs 'html_escape(&row.message)' "escalation mail"
need services/uptime.rs 'html_escape(&monitor.url)' "monitor mail"
need services/auto_healer.rs 'incident_msg = crate::helpers::html_escape' "auto-healer mail"
need services/auto_healer.rs 'path = crate::helpers::html_escape' "canary mail"
need services/security_hardening.rs 'reason = crate::helpers::html_escape' "lockdown mail"
need services/security_hardening.rs 'html_escape(&geo.isp)' "new-IP mail"
need routes/git_deploys.rs 'notify_err = crate::helpers::html_escape' "deploy-failure mail"
need routes/git_deploys.rs '&crate::helpers::html_escape(&msg), None' "triggered-deploy mail"
need services/status_notices.rs '&crate::helpers::html_escape(&notice.message)' "status-page subscriber mail"

echo "── B. alerts only fold into incidents the panel opened ──"
body=$(fn "$S/services/alert_engine.rs" "async fn fire_alert_with_retry(")
grep -qF 'AND (alert_id IS NOT NULL OR monitor_id IS NOT NULL)' <<<"$body" && ok "correlation requires an origin" || bad "correlation takes hand-written incidents"

echo "── C. PHP in use is not uninstalled ──"
body=$(fn "$S/routes/sites.rs" "pub async fn php_uninstall(")
grep -qF 'ensure_php_unused(&state.db, server_id, Some(&body.version)).await?' <<<"$body" && ok "one version: refused while used" || bad "version uninstall unguarded"
body=$(fn "$S/routes/system.rs" "pub async fn uninstall_php(")
grep -qF 'ensure_php_unused(&state.db, server_id, None).await?' <<<"$body" && ok "all PHP: refused while used" || bad "full uninstall unguarded"

echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
