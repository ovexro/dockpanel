#!/usr/bin/env bash
# Regression pin for EL10/RHEL SELinux agent socket, container bind-mount :z
# option merging, and Roundcube SQLite DB permissions/labeling.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

UNIT=panel/agent/dockpanel-agent.service
HOST_ENV=panel/agent/src/services/host_env.rs
DOCKER_APPS=panel/agent/src/services/docker_apps.rs
GIT_BUILD=panel/agent/src/services/git_build.rs
AGENT_MAIL=panel/agent/src/routes/mail.rs
SETUP=scripts/setup.sh
UPDATE=scripts/update.sh
INSTALL_AGENT=scripts/install-agent.sh

for f in "$UNIT" "$HOST_ENV" "$DOCKER_APPS" "$GIT_BUILD" "$AGENT_MAIL" "$SETUP" "$UPDATE" "$INSTALL_AGENT"; do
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

sh_code_of() { grep -vE '^[[:space:]]*#' "$1"; }
has() { grep -qF -- "$2" <<<"$1"; }

detect_naive_bind_suffix() {
  has "$1" ':{vol}{bind_suffix}'
}

HOST_ENV_CODE=$(code_of "$HOST_ENV")
HOST_ENV_TESTS=$(tests_of "$HOST_ENV")
DOCKER_CODE=$(code_of "$DOCKER_APPS")
GIT_CODE=$(code_of "$GIT_BUILD")
MAIL_CODE=$(code_of "$AGENT_MAIL")
UNIT_TXT=$(cat "$UNIT")
SETUP_CODE=$(sh_code_of "$SETUP")
UPDATE_CODE=$(sh_code_of "$UPDATE")
INSTALL_CODE=$(sh_code_of "$INSTALL_AGENT")

echo "── §0 instrument and negative controls ──"
if [ "$(wc -l <<<"$HOST_ENV_CODE")" -gt 200 ] && [ "$(wc -l <<<"$DOCKER_CODE")" -gt 3000 ]; then
  ok "code_of preserved production code in host_env.rs and docker_apps.rs"
else
  bad "code_of stripped too much production code"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'binds.push(format!("{resolved_str}:{vol}{bind_suffix}"));\n' > "$TMP/bad_bind.rs"
if detect_naive_bind_suffix "$(code_of "$TMP/bad_bind.rs")"; then
  ok "CONTROL: detector catches naive :{vol}{bind_suffix} concatenation (breaks :ro -> :ro:z)"
else
  bad "CONTROL: detector failed to catch naive bind concatenation"
fi

echo
echo "── §1 Agent socket SELinux restorecon & policy module ──"
if has "$UNIT_TXT" 'restorecon /var/run/dockpanel/agent.sock'; then
  ok "dockpanel-agent.service ExecStartPost restores SELinux context on agent.sock"
else
  bad "dockpanel-agent.service ExecStartPost missing restorecon for agent.sock"
fi

for name_and_code in "setup.sh" "update.sh" "install-agent.sh"; do
  case "$name_and_code" in
    setup.sh) C="$SETUP_CODE" ;;
    update.sh) C="$UPDATE_CODE" ;;
    install-agent.sh) C="$INSTALL_CODE" ;;
  esac
  if has "$C" 'httpd_var_run_t' \
     && has "$C" 'container_file_t' \
     && has "$C" 'module dockpanel-agent 1.0;' \
     && has "$C" 'allow httpd_t unconfined_service_t:unix_stream_socket connectto;' \
     && has "$C" '"Permissive"'; then
    ok "$name_and_code configures SELinux contexts and dockpanel-agent policy module (Enforcing + Permissive)"
  else
    bad "$name_and_code missing SELinux contexts or dockpanel-agent policy module"
  fi
done

echo
echo "── §2 Shared Docker bind-mount :z option merging ──"
if has "$HOST_ENV_CODE" 'pub fn format_docker_bind(' \
   && has "$HOST_ENV_CODE" '{host}:{target}:{opts},z' \
   && has "$HOST_ENV_TESTS" 'format_docker_bind_merges_shared_z_option_cleanly'; then
  ok "host_env::format_docker_bind merges :z / ,z cleanly with unit tests"
else
  bad "host_env::format_docker_bind missing option-merging logic or unit tests"
fi

if ! detect_naive_bind_suffix "$DOCKER_CODE" \
   && ! detect_naive_bind_suffix "$GIT_CODE" \
   && has "$DOCKER_CODE" 'format_docker_bind(' \
   && has "$GIT_CODE" 'format_docker_bind(' \
   && has "$MAIL_CODE" 'format_docker_bind('; then
  ok "docker_apps.rs, git_build.rs, and webmail_install all use format_docker_bind"
else
  bad "one or more Docker bind sites still use naive suffix concatenation or lack format_docker_bind"
fi

if has "$MAIL_CODE" 'container_file_t' && has "$MAIL_CODE" '33:33'; then
  ok "webmail_install sets Roundcube SQLite DB dir ownership (33:33) and container_file_t label"
else
  bad "webmail_install missing Roundcube DB dir ownership or SELinux label"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
