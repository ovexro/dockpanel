#!/usr/bin/env bash
# Regression pin (audit zone 7): reseller_profiles.used_users was decremented only by the reseller's own
# delete. An admin deleting or promoting a reseller's sub-user left the slot taken for good, so the
# reseller hit "User quota exceeded" with free capacity. The release is now a DB trigger on every path.
# Measured live (probe: ~/work/tools/dockpanel-audit/resel_slot.py): used stayed 2 before, fell to 1/1/0 after.
#   run: bash tests/reseller-user-slot-release-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$REPO/panel/backend"
M="$B/migrations/20261206000003_reseller_user_slot_release.sql"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
has() { grep -q -- "$1" "$2" && ok "$3" || bad "$3"; }

has "AFTER DELETE ON users" "$M" "a delete of a reseller's user releases the slot"
has "AFTER UPDATE OF reseller_id ON users" "$M" "clearing reseller_id (promotion) releases the slot"
has "SET used_users = (SELECT COUNT(\*) FROM users" "$M" "migration repairs counters that already drifted"
if grep -q "used_users = GREATEST(used_users - 1, 0) WHERE user_id" "$B/src/routes/reseller_dashboard.rs"; then
  bad "reseller delete no longer decrements in the handler (would double-release)"
else ok "reseller delete no longer decrements in the handler (would double-release)"; fi
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
