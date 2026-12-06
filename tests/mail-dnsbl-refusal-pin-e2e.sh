#!/usr/bin/env bash
# Regression pin for mail DNSBL retired-zone removal and open-resolver refusal reporting.
#
#   1. Retired SORBS DNSBL zones (dnsbl.sorbs.net, spam.dnsbl.sorbs.net) must not
#      be queried.
#   2. 127.255.255.0/24 refusal return codes must be classified as
#      DnsblOutcome::Refused (refused: true, reason: "open_resolver_blocked"),
#      not silently collapsed into unreachable "no answer".
#   3. Mail.tsx must distinguish refused open-resolver queries from unreachable
#      no-answer entries.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

BACKEND_MAIL=panel/backend/src/routes/mail.rs
FRONTEND_MAIL=panel/frontend/src/pages/Mail.tsx

for f in "$BACKEND_MAIL" "$FRONTEND_MAIL"; do
  [ -f "$f" ] || { echo "missing subject $f"; exit 1; }
done

code_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { exit }
      print heldline
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    { print }
  ' "$1" | grep -vE '^[[:space:]]*(///|//!|//|\*|/\*)'
}

tests_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { in_tests = 1; print heldline }
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    in_tests { print }
  ' "$1"
}

has()   { grep -qF -- "$2" <<<"$1"; }
hasre() { grep -qE -- "$2" <<<"$1"; }

detect_dead_sorbs_zone() {
  hasre "$1" '(dnsbl|spam\.dnsbl)\.sorbs\.net'
}

BACKEND_MAIL_CODE=$(code_of "$BACKEND_MAIL")
BACKEND_MAIL_TESTS=$(tests_of "$BACKEND_MAIL")
FRONTEND_MAIL_CODE=$(grep -vE '^[[:space:]]*//' "$FRONTEND_MAIL")

echo "── §0 instrument and negative control ──"
if [ "$(wc -l <<<"$BACKEND_MAIL_CODE")" -gt 1500 ]; then
  ok "code_of preserved production code in panel/backend/src/routes/mail.rs"
else
  bad "code_of stripped too much production code"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'let blacklists = vec![("dnsbl.sorbs.net", "SORBS")];\n' > "$TMP/bad_rbl.rs"
if detect_dead_sorbs_zone "$(code_of "$TMP/bad_rbl.rs")"; then
  ok "CONTROL: detector catches planted retired SORBS zone"
else
  bad "CONTROL: detector failed to catch planted retired SORBS zone"
fi

echo
echo "── §1 DNSBL retired SORBS removal & refusal classification ──"
if ! detect_dead_sorbs_zone "$BACKEND_MAIL_CODE"; then
  ok "retired SORBS DNSBL zones removed from panel/backend/src/routes/mail.rs"
else
  bad "retired SORBS DNSBL zones still present in panel/backend/src/routes/mail.rs"
fi

if has "$BACKEND_MAIL_CODE" 'enum DnsblOutcome' \
   && has "$BACKEND_MAIL_CODE" 'DnsblOutcome::Refused' \
   && has "$BACKEND_MAIL_CODE" '"refused": refused' \
   && has "$BACKEND_MAIL_CODE" '"open_resolver_blocked"' \
   && has "$BACKEND_MAIL_TESTS" 'dnsbl_outcome_classifies_refusal_listing_and_clean'; then
  ok "backend DNSBL check classifies 127.255.255.0/24 as Refused (open_resolver_blocked) with unit tests"
else
  bad "backend DNSBL refusal classification or unit tests missing"
fi

if has "$FRONTEND_MAIL_CODE" 'refused?: boolean' \
   && has "$FRONTEND_MAIL_CODE" 'query refused (public DNS blocked — use a local resolver)' \
   && has "$FRONTEND_MAIL_CODE" 'no answer'; then
  ok "Mail.tsx distinguishes refused open-resolver DNSBL responses from unreachable no-answer"
else
  bad "Mail.tsx missing refused DNSBL guidance or lost no-answer fallback"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
