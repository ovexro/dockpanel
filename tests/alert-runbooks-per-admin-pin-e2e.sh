#!/usr/bin/env bash
# Regression pin (audit zone 6): alert_runbooks rows belong to one admin. The table was global, so any
# admin could overwrite the runbook text that rides in every admin's alert emails/Slack/webhooks.
# Resolution is own row -> shared (user_id NULL, pre-existing rows) -> compiled-in default.
# Measured live with two admins (probe: ~/work/tools/dockpanel-audit/runbooks.py).
#   run: bash tests/alert-runbooks-per-admin-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$REPO/panel/backend"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
has() { grep -q -- "$1" "$2" && ok "$3" || bad "$3"; }

has "ADD COLUMN user_id UUID" "$B/migrations/20261206000002_alert_runbooks_per_user.sql" "migration adds the owner column"
has "(user_id = \$2 OR user_id IS NULL)" "$B/src/services/alert_runbooks.rs" "lookup reads own + shared rows only"
has "ON CONFLICT (user_id, alert_type) WHERE user_id IS NOT NULL DO UPDATE" "$B/src/routes/alerts.rs" "upsert writes only the caller's row"
has "WHERE alert_type = \$1 AND user_id = \$2" "$B/src/routes/alerts.rs" "delete removes only the caller's row"
has "load_runbook_payload(pool, row.user_id" "$B/src/services/alert_engine.rs" "escalation re-pages use the alert owner's runbook"
has "load_runbook_payload(pool, user_id" "$B/src/services/notifications.rs" "initial page uses the alert owner's runbook"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
