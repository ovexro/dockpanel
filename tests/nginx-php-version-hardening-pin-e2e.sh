#!/usr/bin/env bash
# Regression pin for single-writer Nginx & PHP version-disclosure hardening.
#
#   1. Agent startup is the SOLE writer of /etc/nginx/conf.d/00-dockpanel-hardening.conf
#      (with nginx -t rollback) and 99-dockpanel-security.ini (expose_php = Off) —
#      no duplicated shell copies in scripts/setup.sh or scripts/update.sh.
#   2. Site, webmail, panel frontend, and website Nginx templates set
#      server_tokens off and hide X-Powered-By.
#   3. Agent startup and all four PHP install paths call write_php_security_ini()
#      (delegating to host_env::write_php_ini_dropin).
#   4. docs/guides/security-hardening.md documents the duplicate server_tokens
#      nginx -t rollback behaviour.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

AGENT_MAIL=panel/agent/src/routes/mail.rs
AGENT_MAIN=panel/agent/src/main.rs
AGENT_NGINX=panel/agent/src/services/nginx.rs
AGENT_PHP=panel/agent/src/routes/php.rs
AGENT_SI=panel/agent/src/routes/service_installer.rs
TPL_HTTP=panel/agent/src/templates/nginx/http.conf
TPL_HTTPS=panel/agent/src/templates/nginx/https.conf
TPL_PROXY=panel/agent/src/templates/nginx/proxy.conf
FE_NGINX=panel/frontend/nginx.conf
WEB_NGINX=website/client/nginx.conf
SETUP=scripts/setup.sh
UPDATE=scripts/update.sh
SEC_DOC=docs/guides/security-hardening.md

for f in "$AGENT_MAIL" "$AGENT_MAIN" "$AGENT_NGINX" "$AGENT_PHP" "$AGENT_SI" \
         "$TPL_HTTP" "$TPL_HTTPS" "$TPL_PROXY" "$FE_NGINX" "$WEB_NGINX" "$SETUP" "$UPDATE" "$SEC_DOC"; do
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

fn_body_of() {
  awk -v name="$2" '
    /^(pub(\(crate\))? )?(async )?fn / {
      if ($0 ~ "^(pub(\\(crate\\))? )?(async )?fn " name "\\(") { inside=1; print; next }
      inside=0
    }
    inside { print }
  ' <<<"$1"
}

has() { grep -qF -- "$2" <<<"$1"; }

detect_missing_hardening_directives() {
  ! (has "$1" 'server_tokens off;' && has "$1" 'fastcgi_hide_header X-Powered-By;' && has "$1" 'proxy_hide_header X-Powered-By;')
}

AGENT_MAIL_CODE=$(code_of "$AGENT_MAIL")
AGENT_MAIN_CODE=$(code_of "$AGENT_MAIN")
AGENT_NGINX_CODE=$(code_of "$AGENT_NGINX")
AGENT_NGINX_TESTS=$(tests_of "$AGENT_NGINX")
AGENT_PHP_CODE=$(code_of "$AGENT_PHP")
AGENT_SI_CODE=$(code_of "$AGENT_SI")
SETUP_CODE=$(sh_code_of "$SETUP")
UPDATE_CODE=$(sh_code_of "$UPDATE")
SEC_DOC_TXT=$(cat "$SEC_DOC")

echo "── §0 instrument and negative control ──"
if [ "$(wc -l <<<"$AGENT_NGINX_CODE")" -gt 800 ]; then
  ok "code_of preserved production code in panel/agent/src/services/nginx.rs"
else
  bad "code_of stripped too much production code"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'server_tokens off;\n' > "$TMP/bad_harden.conf"
if detect_missing_hardening_directives "$(cat "$TMP/bad_harden.conf")"; then
  ok "CONTROL: detector catches incomplete nginx hardening drop-in"
else
  bad "CONTROL: detector failed to catch incomplete nginx hardening drop-in"
fi

echo
echo "── §1 Single-writer agent hardening (Nginx + PHP) ──"
WEBMAIL_FN=$(fn_body_of "$AGENT_MAIL_CODE" webmail_nginx_block)
if has "$WEBMAIL_FN" 'proxy_hide_header X-Powered-By;'; then
  ok "webmail_nginx_block hides upstream X-Powered-By"
else
  bad "webmail_nginx_block missing proxy_hide_header X-Powered-By"
fi

HARDEN_FN=$(fn_body_of "$AGENT_NGINX_CODE" ensure_hardening_conf)
DROPIN_FN=$(fn_body_of "$AGENT_NGINX_CODE" ensure_dropin)
if [ -n "$HARDEN_FN" ] \
   && ! detect_missing_hardening_directives "$AGENT_NGINX_CODE" \
   && has "$AGENT_NGINX_CODE" '/etc/nginx/conf.d/00-dockpanel-hardening.conf' \
   && has "$HARDEN_FN" 'ensure_dropin(path, content).await' \
   && has "$DROPIN_FN" 'restore_or_remove' \
   && has "$AGENT_MAIN_CODE" 'services::nginx::ensure_hardening_conf().await' \
   && has "$AGENT_MAIN_CODE" 'routes::php::write_php_security_ini().await' \
   && has "$AGENT_NGINX_TESTS" 'hardening_dropin_and_templates_hide_version_headers'; then
  ok "agent startup reconciles both 00-dockpanel-hardening.conf (with nginx -t rollback) and 99-dockpanel-security.ini"
else
  bad "agent startup missing ensure_hardening_conf or write_php_security_ini"
fi

TPL_HTTP_TXT=$(cat "$TPL_HTTP")
TPL_HTTPS_TXT=$(cat "$TPL_HTTPS")
TPL_PROXY_TXT=$(cat "$TPL_PROXY")
FE_NGINX_TXT=$(cat "$FE_NGINX")
WEB_NGINX_TXT=$(cat "$WEB_NGINX")
HTTPS_TOKENS_COUNT=$(grep -cF 'server_tokens off;' <<<"$TPL_HTTPS_TXT" || true)

if has "$TPL_HTTP_TXT" 'server_tokens off;' \
   && has "$TPL_HTTP_TXT" 'fastcgi_hide_header X-Powered-By;' \
   && [ "$HTTPS_TOKENS_COUNT" -ge 2 ] \
   && has "$TPL_HTTPS_TXT" 'proxy_hide_header X-Powered-By;' \
   && has "$TPL_HTTPS_TXT" 'fastcgi_hide_header X-Powered-By;' \
   && has "$TPL_PROXY_TXT" 'server_tokens off;' \
   && has "$TPL_PROXY_TXT" 'proxy_hide_header X-Powered-By;' \
   && has "$FE_NGINX_TXT" 'server_tokens off;' \
   && has "$WEB_NGINX_TXT" 'server_tokens off;'; then
  ok "all Nginx site and frontend templates set server_tokens off and hide X-Powered-By"
else
  bad "one or more Nginx templates are missing server_tokens off or X-Powered-By hiding"
fi

PHP_WRITER_FN=$(fn_body_of "$AGENT_PHP_CODE" write_php_security_ini)
RPM_PHP_FN=$(fn_body_of "$AGENT_PHP_CODE" install_version_rpm)
REMI_PHP_FN=$(fn_body_of "$AGENT_PHP_CODE" install_version_remi)
DEB_PHP_FN=$(fn_body_of "$AGENT_PHP_CODE" install_version)
SI_PHP_FN=$(fn_body_of "$AGENT_SI_CODE" install_php)

if has "$PHP_WRITER_FN" 'host_env::write_php_ini_dropin' \
   && has "$PHP_WRITER_FN" '99-dockpanel-security.ini' \
   && has "$PHP_WRITER_FN" 'expose_php = Off' \
   && has "$RPM_PHP_FN" 'write_php_security_ini' \
   && has "$REMI_PHP_FN" 'write_php_security_ini' \
   && has "$DEB_PHP_FN" 'write_php_security_ini' \
   && has "$SI_PHP_FN" 'write_php_security_ini'; then
  ok "write_php_security_ini delegates to host_env::write_php_ini_dropin and is called on all four PHP install paths"
else
  bad "write_php_security_ini delegation or PHP install wiring incomplete"
fi

if ! has "$SETUP_CODE" '00-dockpanel-hardening.conf' \
   && ! has "$SETUP_CODE" '99-dockpanel-security.ini' \
   && ! has "$UPDATE_CODE" '00-dockpanel-hardening.conf' \
   && ! has "$UPDATE_CODE" '99-dockpanel-security.ini'; then
  ok "agent is the sole writer: setup.sh and update.sh carry no duplicate shell copies"
else
  bad "duplicate hardening drop-in copy found in setup.sh or update.sh"
fi

# A fresh install starts the agent before PHP exists; its startup pass then
# finds no PHP config directory. setup.sh must restart the agent after PHP.
INSTALL_REC_FN=$(awk '/^install_recommended_services\(\)/{f=1} f{print} f&&/^}/{exit}' <<<"$SETUP_CODE")
if has "$INSTALL_REC_FN" 'install_php' \
   && [ "$(awk '/^ *install_php$/{a=NR} /systemctl restart dockpanel-agent/{b=NR} END{print (a&&b&&b>a)?1:0}' <<<"$INSTALL_REC_FN")" = 1 ]; then
  ok "setup.sh restarts the agent after install_php so the startup pass writes the PHP drop-in"
else
  bad "setup.sh does not restart the agent after install_php (fresh installs keep expose_php On)"
fi

if has "$SEC_DOC_TXT" '00-dockpanel-hardening.conf' \
   && has "$SEC_DOC_TXT" 'server_tokens' \
   && has "$SEC_DOC_TXT" 'rolls back'; then
  ok "docs/guides/security-hardening.md documents duplicate server_tokens rollback behaviour"
else
  bad "docs/guides/security-hardening.md missing duplicate server_tokens rollback note"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
