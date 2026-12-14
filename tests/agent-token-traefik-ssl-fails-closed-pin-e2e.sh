#!/usr/bin/env bash
#
# Regression pin: the agent token, the Traefik config directory and the TLS key
# file report a write or chmod that did not land as an error, not as success.
#
# WHAT WAS WRONG. The agent token was written at the umask and chmodded after, with
# the chmod result thrown away (a window and a silent failure); a Traefik install
# went ahead over a config directory it could neither create nor make root-only; a
# private key that already existed with a looser mode stayed that way when the
# chmod failed; and an nginx rollback that could not be written or reloaded was
# reported as only "config invalid", hiding that the broken config was still live.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

MAIN=panel/agent/src/main.rs
TRA=panel/agent/src/services/traefik.rs
SSL=panel/agent/src/services/ssl.rs
DBB=panel/agent/src/services/database_backup.rs
for f in "$MAIN" "$TRA" "$SSL" "$DBB"; do [ -f "$f" ] || { bad "MISSING SUBJECT FILE: $f"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }; done
flat() { sed 's://.*$::' "$1" | tr -d ' \t\n'; }
MF=$(flat "$MAIN"); TF=$(flat "$TRA"); SF=$(flat "$SSL"); DF=$(flat "$DBB")

chk() { # <flat> <needle> <want: has|hasnt> <label>
  case "$1" in
    *"$2"*) [ "$3" = has ] && ok "$4" || bad "$4" ;;
    *)      [ "$3" = has ] && bad "$4" || ok "$4" ;;
  esac
}

echo "§1 main.rs (agent token)"
chk "$MF" 'fnwrite_token_file' has "one helper writes the token file"
chk "$MF" '.mode(0o600)' has "the token file is created 0600, not chmodded afterwards"
chk "$MF" 'std::fs::write(&token_path' hasnt "no plain fs::write of the token (umask window)"
chk "$MF" 'set_permissions(&token_path,std::fs::Permissions::from_mode(0o600)).ok()' hasnt "the token chmod result is not discarded"
chk "$MF" 'Couldnotrestrict{token_path}to0600' has "a token chmod that fails is logged as an error"

echo
echo "§2 traefik.rs"
chk "$TF" 'create_dir_all(TRAEFIK_CONFIG_DIR).ok()' hasnt "the config dir creation result is not discarded"
chk "$TF" 'CannotcreatetheTraefikconfigdirectory' has "a config dir that cannot be created fails the install"
chk "$TF" 'let_=std::fs::set_permissions(TRAEFIK_CONFIG_DIR' hasnt "the config dir chmod result is not discarded"
chk "$TF" 'CannotrestricttheTraefikconfigdirectorytoroot' has "a config dir that cannot be made root-only fails the install"

echo
echo "§3 ssl.rs"
chk "$SF" 'let_=tokio::fs::set_permissions(path' hasnt "the key file chmod result is not discarded"
chk "$SF" 'Failedtorestrictkeyfiletoowner' has "a key file that cannot be made owner-only fails the write"
chk "$SF" 'tokio::fs::write(&config_path,&fallback).await.ok()' hasnt "the rollback write result is not discarded"
chk "$SF" 'nginx::reload().await.ok()' hasnt "the rollback reload result is not discarded"
chk "$SF" 'theinvalidSSLconfigisstillondisk' has "a rollback that could not be written says the invalid config is still live"

echo
echo "§4 database_backup.rs (dump files)"
chk "$DF" 'fncreate_dump_dir' has "one helper creates the dump directory"
chk "$DF" 'Cannotrestrictthebackupdirectorytoroot' has "a dump directory that cannot be made root-only means no dump is taken"
chk "$DF" 'std::fs::create_dir_all(&dest_dir)' hasnt "no dump directory is created without the chmod"
chk "$DF" '.mode(0o600)' has "dump files are created 0600, not readable at the umask"
chk "$DF" 'File::create(&filepath' hasnt "no dump file is opened with plain File::create"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
