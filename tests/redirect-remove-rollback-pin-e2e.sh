#!/usr/bin/env bash
#
# Regression pin: removing a redirect that nginx then rejects is an error and puts the
# rule back, instead of answering ok.
#
# WHAT WAS WRONG. remove_redirect rewrote /etc/nginx/redirects/<domain>.conf, ran
# `nginx -t` and, when the test failed, did nothing: the panel showed the redirect as
# gone while nginx still served it (it never reloaded), and the rejected file stayed on
# disk. remove_protection had the same flaw and was fixed in v2.265.1; this is its twin.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

NGX=panel/agent/src/routes/nginx.rs
[ -f "$NGX" ] || { bad "MISSING SUBJECT FILE: $NGX"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }

# Body of remove_redirect only (up to the next section banner), comments stripped.
BODY=$(awk '/^async fn remove_redirect\(/{f=1} f&&/^\/\/ ─/{exit} f' "$NGX" | sed 's://.*$::' | tr -d ' \t\n')
[ -n "$BODY" ] || { bad "remove_redirect not found"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }

chk() { # <needle> <want: has|hasnt> <label>
  case "$BODY" in
    *"$1"*) [ "$2" = has ] && ok "$3" || bad "$3" ;;
    *)      [ "$2" = has ] && bad "$3" || ok "$3" ;;
  esac
}

echo "remove_redirect"
chk 'std::fs::write(&redirects_file,&content)' has "a rejected config puts the original rule file back"
chk 'theredirectwaskept' has "the answer says the redirect was kept"
chk 'StatusCode::BAD_REQUEST' has "a rejected config is an error status, not ok"
chk '_=>{}' hasnt "no empty arm swallows a failed nginx -t"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
