#!/usr/bin/env bash
#
# Regression pin: a Traefik install whose host port is already taken says so before it
# creates anything, and an install that cannot start leaves no half-installed container.
#
# WHAT WAS WRONG. Traefik publishes 127.0.0.1:8443 (HTTPS), and a panel that runs without
# a domain listens on 8443 itself. The install created the container, Docker refused the
# bind, and the operator got "Operation failed. Reference: <id>" (the agent's 500 is hidden
# by design) while the status read "installed" with a container that never ran. Found on a
# real VPS (v2.265.1), not by a unit test.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

SVC=panel/agent/src/services/traefik.rs
RTE=panel/agent/src/routes/traefik.rs
for f in "$SVC" "$RTE"; do
  [ -f "$f" ] || { bad "MISSING SUBJECT FILE: $f"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }
done
# Code before the first test module, comments stripped, whitespace removed.
SF=$(awk '/^#\[cfg\(test\)\]/{exit} {print}' "$SVC" | sed 's://.*$::' | tr -d ' \t\n')
RF=$(sed 's://.*$::' "$RTE" | tr -d ' \t\n')

chk() { # <flat> <needle> <want: has|hasnt> <label>
  case "$1" in
    *"$2"*) [ "$3" = has ] && ok "$4" || bad "$4" ;;
    *)      [ "$3" = has ] && bad "$4" || ok "$4" ;;
  esac
}

echo "§1 busy port is named before anything is created"
chk "$SF" 'constHOST_PORTS' has "the published host ports are one list"
chk "$SF" 'fnbusy_port_message' has "a function names the first busy port"
chk "$SF" 'ErrorKind::AddrInUse' has "only 'address in use' counts as a conflict"
chk "$SF" 'HOST_PORTS[1].0' has "the container bindings are built from the same list"
chk "$SF" 'host_port:Some("8443"' hasnt "no second hard-coded 8443 binding"
chk "$SF" 'pubasyncfninstall_blocked_by_port' has "the check is a public entry point of the service"
chk "$SF" 'and_then(|s|s.running).unwrap_or(false){returnNone;}' has "a RUNNING Traefik holds its own ports and is not a conflict"
chk "$SF" 'inspect_container(TRAEFIK_CONTAINER,None).await.is_ok(){returnNone;}' hasnt "a stopped container does not skip the check (it needs the ports free to start)"
chk "$RF" 'install_blocked_by_port' has "the install route runs the check first"
chk "$RF" 'StatusCode::CONFLICT' has "a busy port is a 409, so the panel shows the sentence instead of a reference id"

echo
echo "§2 a failed start leaves nothing behind"
chk "$SF" 'remove_container(TRAEFIK_CONTAINER,None).await;returnErr(format!("FailedtostartTraefik:{e}"))' has "a container created for this install is removed when it cannot start"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
