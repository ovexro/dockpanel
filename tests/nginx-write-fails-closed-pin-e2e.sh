#!/usr/bin/env bash
#
# Regression pin: the agent's nginx redirect / password-protection / rename
# handlers report a write that did not land as an error, not as success.
#
# WHAT WAS WRONG. These handlers wrote the site config include, the auth rule
# and the redirect file with `.ok()`: a failed write was discarded and the
# request answered "ok". For password protection that is a site the operator
# believes is closed and is open. The fail2ban jail migration wrote the new
# jail with `.ok()` and then deleted the old one, so a failed write left the
# renamed domain with no jail at all.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

SRC=panel/agent/src/routes/nginx.rs
[ -f "$SRC" ] || { bad "MISSING SUBJECT FILE: $SRC"; echo "PASS $PASS FAIL $FAIL"; exit 1; }
FLAT=$(sed 's://.*$::' "$SRC" | tr -d ' \t\n')

has()  { case "$FLAT" in *"$1"*) ok "$2" ;; *) bad "$2" ;; esac; }
hasnt(){ case "$FLAT" in *"$1"*) bad "$2" ;; *) ok "$2" ;; esac; }

echo "§1 a write that does not land is an error"
hasnt 'std::fs::write(&site_conf,new_content).ok()' \
      "no site-config include write is discarded with .ok()"
has   'Couldnotincludetheredirectinthesiteconfig' \
      "add-redirect: a failed include write fails the request"
has   'Couldnotremovetheredirect:' \
      "remove-redirect: a failed write fails the request"
has   'Couldnotwritethepassword-protectionrule' \
      "password-protect: a failed auth-rule write fails the request"
has   'Couldnotincludethepassword-protectionruleinthesiteconfig' \
      "password-protect: a failed include write fails the request"
has   'Couldnotremovethepassword-protectionrule' \
      "remove protection: a failed write fails the request"
hasnt 'std::fs::write(&auth_file,cleaned).ok()' \
      "remove protection does not discard the write result"
hasnt 'std::fs::write(&auth_file,format!("{existing_auth}{auth_block}")).ok()' \
      "password-protect does not discard the auth-rule write result"
hasnt 'std::fs::write(&redirects_file,format!("{cleaned}\n")).ok()' \
      "remove-redirect does not discard the write result"

echo
echo "§2 rename: the old jail is deleted only after the new one is written"
has   'matchstd::fs::write(&new_jail_path,updated){Ok(())=>{journal.rewrote(&old_jail_path,&jail_content,&new_jail_path,displaced_jail,false);journal.fail2ban_touched=true;std::fs::remove_file(&old_jail_path).ok();}' \
      "the old fail2ban jail is removed only in the Ok arm of the new jail's write"
hasnt 'std::fs::write(&new_jail_path,updated).ok();' \
      "the new jail write is not discarded"

echo
echo "§3 rename: a moved auth/htpasswd/SSL file that fails to move is logged"
has   'Couldnotmove{old_plain}to{new_plain}' \
      "a password file that did not move is logged with its consequence"
has   'Couldnotmove{old_file}to{new_file}' \
      "a redirect/auth config that did not move is logged"
has   'Couldnotmove{old_ssl}to{new_ssl}' \
      "a certificate directory that did not move is logged"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
