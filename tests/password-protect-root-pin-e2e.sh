#!/usr/bin/env bash
#
# Regression pin: password protection of the whole site (path `/`, the UI default)
# produces an nginx config that passes `nginx -t`, and a rule nginx rejects does not
# stay on disk.
#
# WHAT WAS WRONG. Protecting `/` wrote `location / { ... }` into an included file, but
# the vhost already has a `location /`: nginx answered "duplicate location" and the
# request failed with "Nginx config test failed", yet the file stayed on disk, so every
# later test and reload on that box failed with it. Removing a protection answered ok
# even when nginx -t failed, so the panel showed a site as open while nginx still
# enforced the rule. Found on a real VPS (v2.265.1), not by a unit test.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

NGX=panel/agent/src/routes/nginx.rs
[ -f "$NGX" ] || { bad "MISSING SUBJECT FILE: $NGX"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }
NF=$(sed 's://.*$::' "$NGX" | tr -d ' \t\n')

chk() { # <flat> <needle> <want: has|hasnt> <label>
  case "$1" in
    *"$2"*) [ "$3" = has ] && ok "$4" || bad "$4" ;;
    *)      [ "$3" = has ] && bad "$4" || ok "$4" ;;
  esac
}

echo "§1 whole-site rule"
chk "$NF" 'fnroot_auth_block' has "the whole-site rule has its own builder"
chk "$NF" 'letroot=path=="/"' has "path / takes the whole-site form, not a location block"
chk "$NF" 'auth_basic$dp_auth_realm;' has "the rule is server-level auth_basic with a variable realm"
chk "$NF" 'set$dp_auth_realmoff;' has "the ACME challenge path is exempt, so certificate renewal is not answered 401"
chk "$NF" 'fnstrip_root_auth' has "removing / strips the whole-site rule"
chk "$NF" 'ifroot{existing_auth.contains(ROOT_AUTH_MARKER)}' has "a second protect of / is recognised as already present"
chk "$NF" 'paths.push("/".to_string())' has "the list reports / when the whole-site rule is present"

echo
echo "§2 a rejected rule does not stay on disk"
chk "$NF" 'passwordprotectionreverted' has "a protect that nginx rejects is reverted"
chk "$NF" 'std::fs::write(&auth_file,&existing_auth)' has "the auth file is restored from the content read before the write"
chk "$NF" 'thepasswordprotectionwaskept' has "a removal that nginx rejects is an error, not ok"
chk "$NF" 'std::fs::write(&auth_file,&content)' has "the removal puts the original rule back"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
