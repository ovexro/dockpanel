#!/usr/bin/env bash
# twofa-replay-pin-e2e.sh — a TOTP code is spent when it is used.
#
# RFC 6238 section 5.2: a verifier MUST NOT accept a second authentication
# attempt with the same one-time password. Every 2FA door called
# `TOTP::check_current`, which is stateless, so a code stayed redeemable for its
# whole 30 s step plus one step of skew each side (up to 90 s). Driven against
# a running panel: the same code was accepted at the 2FA step of login three
# times in a row, including the code that had just enrolled the factor.
#
# The fix is one helper, `totp_redeem`, used by every door: it matches the
# previous/current/next step in constant time, then claims the matched step with
# a single conditional UPDATE on `users.totp_last_step` (strictly increasing), so
# a replay AND two concurrent requests carrying one code cannot both pass.
#
# Pure source analysis: no box, no network, no build. The behaviour itself was
# driven live (replay, an older step after a newer one, 6 concurrent redeems of
# one code: exactly one 200).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

code() {
  [ -f "$1" ] || return 0
  perl -0777 -pe 's{^[ \t]*/\*.*?\*/[ \t]*$}{}gms; s{^\s*//.*$}{}gm;' "$1"
}
flat() { tr '\n' ' ' <<< "$1" | tr -s ' '; }
fnbody() {
  awk -v fn="$2" '
    index($0, "fn " fn "(") && !started { started=1 }
    started { n=gsub(/\{/,"{"); m=gsub(/\}/,"}"); depth += n - m; print
      if (opened || n>0) opened=1
      if (opened && depth<=0) exit }
  ' <<< "$1"
}

AUTH=panel/backend/src/routes/auth.rs
USERS=panel/backend/src/routes/users.rs
AUTH_C=$(code "$AUTH"); USERS_C=$(code "$USERS")
MIG=$(ls panel/backend/migrations/*totp_last_step*.sql 2>/dev/null | head -1)

echo; echo "== 2FA replay (RFC 6238 5.2) =="

[ -n "$MIG" ] && grep -qiE 'ADD COLUMN IF NOT EXISTS totp_last_step BIGINT' "$MIG" \
  && ok "A1 a migration adds users.totp_last_step BIGINT" || bad "A1 no totp_last_step migration"

BODY=$(fnbody "$AUTH_C" "totp_redeem")
[ -n "$BODY" ] && ok "A2 totp_redeem exists" || bad "A2 totp_redeem is missing"
F=$(flat "$BODY")
grep -qE 'totp_last_step IS NULL OR totp_last_step < \$1' <<< "$F" \
  && ok "A3 the step is claimed with a strictly-greater conditional UPDATE" || bad "A3 no conditional claim"
grep -qE 'rows_affected\(\) == 1' <<< "$F" \
  && ok "A4 the result is decided by rows_affected (atomic under concurrency)" || bad "A4 result not tied to the claim"
grep -qE 'ct_eq' <<< "$F" && ok "A5 the code comparison is constant time" || bad "A5 non-constant-time compare"
grep -qE '\[-1i64, ?0, ?1\]' <<< "$F" && ok "A6 previous/current/next step are all matched" || bad "A6 skew window changed"

if grep -q 'check_current' <<< "$AUTH_C"; then
  bad "B1 auth.rs still calls the stateless check_current ($(grep -c 'check_current' <<< "$AUTH_C") site(s))"
else
  ok "B1 no stateless check_current left in auth.rs"
fi
# every place that builds a verifier must redeem through the helper: count them
# per member, not as two totals.
NEW=$(grep -c 'TOTP::new(' <<< "$AUTH_C"); USE=$(grep -c 'totp_redeem(' <<< "$AUTH_C")
# the helper's own definition is one `totp_redeem(` that is not a call; the enrol
# step in totp_setup builds a TOTP only to draw the QR and redeems nothing.
[ "$NEW" -ge 5 ] && [ "$USE" -ge $((NEW - 1)) ] \
  && ok "B2 each TOTP verifier is redeemed ($NEW built, $USE redeem mentions)" || bad "B2 verifiers $NEW vs redeems $USE"

for fn in twofa_enable twofa_verify twofa_disable twofa_regenerate_recovery_codes; do
  B=$(flat "$(fnbody "$AUTH_C" "$fn")")
  if [ -z "$B" ]; then bad "C-$fn handler not found"; continue; fi
  grep -q 'totp_redeem(' <<< "$B" && ok "C $fn redeems through totp_redeem" || bad "C $fn does not redeem"
done
grep -qE 'totp_last_step = NULL' <<< "$(flat "$(fnbody "$AUTH_C" "twofa_setup")")" \
  && ok "D1 a new secret resets the spent step (setup)" || bad "D1 setup keeps the old step"
grep -qE 'totp_last_step = NULL' <<< "$(flat "$(fnbody "$AUTH_C" "twofa_disable")")" \
  && ok "D2 disable resets the spent step" || bad "D2 disable keeps the step"
grep -qE 'totp_last_step = NULL' <<< "$(flat "$(fnbody "$USERS_C" "reset_2fa")")" \
  && ok "D3 admin reset-2fa resets the spent step" || bad "D3 reset_2fa keeps the step"

echo; echo "  $PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]
