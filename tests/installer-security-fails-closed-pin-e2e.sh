#!/usr/bin/env bash
#
# Regression pin: the agent's service installer and security routes report a
# write or chmod that did not land as an error, not as success.
#
# WHAT WAS WRONG. The tunnel token file kept a looser mode when its chmod failed
# (the token was then readable beyond root); the panel's database dump went into
# a directory whose chmod to 0700 was discarded; Fail2Ban and the certbot
# renewal timer were reported installed over a config that was never written;
# and the forensic snapshot listed files it had not written.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

INST=panel/agent/src/routes/service_installer.rs
SEC=panel/agent/src/routes/security.rs
for f in "$INST" "$SEC"; do [ -f "$f" ] || { bad "MISSING SUBJECT FILE: $f"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }; done
IF=$(sed 's://.*$::' "$INST" | tr -d ' \t\n')
SF=$(sed 's://.*$::' "$SEC" | tr -d ' \t\n')

chk() { # <flat> <needle> <want: has|hasnt> <label>
  case "$1" in
    *"$2"*) [ "$3" = has ] && ok "$4" || bad "$4" ;;
    *)      [ "$3" = has ] && bad "$4" || ok "$4" ;;
  esac
}

echo "§1 service_installer.rs"
chk "$IF" 'Restricttokenfile' has   "the tunnel token file's chmod to 0600 is an error when it fails"
chk "$IF" 'let_=std::fs::set_permissions(token_env_path' hasnt "the token chmod result is not discarded"
chk "$IF" 'Fail2Baninstalledbutitsjailconfigcouldnotbewritten' has "a Fail2Ban jail config that cannot be written fails the install"
chk "$IF" 'let_=tokio::fs::write("/etc/fail2ban/jail.local"' hasnt "the jail.local write result is not discarded"
chk "$IF" 'Certbotinstalledbuttherenewalunit' has "a certbot renewal unit that cannot be written fails the install"
chk "$IF" 'std::fs::write("/etc/systemd/system/certbot.timer",timer_unit).ok()' hasnt "the certbot timer write result is not discarded"

echo
echo "§2 security.rs"
chk "$SF" 'Cannotrestrictthebackupdirectorytoroot' has "a DB-dump directory that cannot be made root-only means no dump is taken"
chk "$SF" 'let_=std::fs::set_permissions(backup_dir' hasnt "the DB-dump directory chmod result is not discarded"
chk "$SF" 'Cannotcreatethesnapshotdirectory' has "a forensic snapshot directory that cannot be created fails the request"
chk "$SF" '"files":written' has "the snapshot response lists only the files that were written"
chk "$SF" '"files":["processes.txt"' hasnt "the snapshot response is not a hard-coded file list"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
