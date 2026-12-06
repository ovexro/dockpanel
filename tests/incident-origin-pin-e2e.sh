#!/usr/bin/env bash
# Regression pin (audit zone 6): a panel-opened status-page incident is closed by the thing that opened it.
# Monitor incidents were closed by matching the title "<name> is down" (a rename while down orphaned the
# incident on the public page), alert incidents were never closed when the alert resolved. Origin is now a
# foreign key (monitor_id / alert_id) and the closing lives in database triggers.
#   run: bash tests/incident-origin-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
U="$REPO/panel/backend/src/services/uptime.rs"
A="$REPO/panel/backend/src/services/alert_engine.rs"
MIG=$(ls "$REPO"/panel/backend/migrations/*incident_origin_links.sql 2>/dev/null | head -1)
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
fn() { awk -v n="$2" 'index($0,n){g=1} g{print} g&&/^}/{exit}' "$1"; }

body=$(fn "$U" "async fn create_auto_incident("); grep -q "monitor_id" <<<"$body" && ok "monitor incident records its monitor" || bad "monitor incident has no origin"
body=$(fn "$U" "async fn resolve_auto_incident("); grep -q "monitor_id = \$1" <<<"$body" && ! grep -q "title = \$1" <<<"$body" && ok "recovery matches monitor_id, not the title" || bad "recovery still matches the title"
grep -q "alert_id" "$A" && ok "alert incident records its alert" || bad "alert incident has no origin"
[ -n "$MIG" ] && ok "migration present" || bad "no migration"
if [ -n "$MIG" ]; then
  grep -q "AFTER UPDATE OF status ON alerts" "$MIG" && ok "alert resolve closes the incident (trigger, every path)" || bad "no alert trigger"
  grep -q "BEFORE DELETE ON monitors" "$MIG" && ok "monitor delete closes the incident (trigger)" || bad "no monitor trigger"
fi
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
