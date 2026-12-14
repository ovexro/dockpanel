#!/usr/bin/env bash
#
# Regression pin: an atomic git deploy of a repository without a public/ directory says so
# instead of reporting a clean "Zero-downtime deploy complete" over the old placeholder page.
#
# WHAT WAS WRONG. Static and PHP sites are served from public/. The non-atomic deploy already
# told the owner when the repository had none; the atomic path only linked public to the new
# release when current/public existed and otherwise said nothing: the deploy was a success,
# the site kept showing the placeholder (first deploy) or a link to nothing (a later release
# that dropped public/). Found on a real VPS (v2.265.1), not by a unit test.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

DEP=panel/agent/src/services/deploy.rs
[ -f "$DEP" ] || { bad "MISSING SUBJECT FILE: $DEP"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }

# Body of atomic_deploy only (to its closing brace at column 0), comments stripped.
AF=$(awk '/^pub async fn atomic_deploy\(/{f=1} f{print} f&&/^}/{exit}' "$DEP" | sed 's://.*$::' | tr -d ' \t\n')
[ -n "$AF" ] || { bad "atomic_deploy not found"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }

chk() { # <needle> <want: has|hasnt> <label>
  case "$AF" in
    *"$1"*) [ "$2" = has ] && ok "$3" || bad "$3" ;;
    *)      [ "$2" = has ] && bad "$3" || ok "$3" ;;
  esac
}

echo "atomic_deploy"
chk '}else{letmeta=std::fs::symlink_metadata(&public_link);' has "a release without current/public is looked at instead of skipped"
chk 'panel_owned(&public_link)' has "the placeholder case is told apart from a directory the owner filled"
chk 'NOTE:thisrepositoryhasnopublic/directory' has "the first-deploy case says visitors still get the placeholder"
chk 'NOTE:thisreleasehasnopublic/directory' has "a later release that dropped public/ says the document root points at nothing"
chk 'is_symlink()' has "an existing public link is recognised"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
