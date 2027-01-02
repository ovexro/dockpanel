#!/usr/bin/env bash
# Regression pin for Postfix/Dovecot Certbot renewal deploy hook in mail.rs.
#
# DEFECT:
#   `POST /mail/install` configured Postfix and Dovecot to use Let's Encrypt
#   certificates without installing a Certbot deploy hook, so both daemons kept
#   serving expired TLS certs in memory after renewal.
#
# Run: bash tests/mail-certbot-deploy-hook-pin-e2e.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MAIL="$ROOT/panel/agent/src/routes/mail.rs"

PASS=0
FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

prod_code_of() {
  awk '/^[[:space:]]*#\[cfg\(test\)\]/ { exit } { print }' "$1" \
    | sed -E 's://.*$::'
}

fn_body_of() {
  local src="$1" fn_name="$2"
  awk -v pat="fn[[:space:]]+${fn_name}[[:space:]]*[(]" '
    $0 ~ pat { inside = 1; depth = 0 }
    inside {
      print
      o = gsub(/\{/, "{")
      c = gsub(/\}/, "}")
      depth += o - c
      if (depth <= 0 && o + c > 0) exit
    }
  ' <<<"$src"
}

has_hook_path() {
  local src="$1"
  grep -Fq '/etc/letsencrypt/renewal-hooks/deploy/dockpanel-mail-reload.sh' <<<"$src"
}

hook_reloads_both_daemons() {
  local src="$1"
  grep -Fq '#!/bin/sh' <<<"$src" \
    && grep -Fq 'systemctl reload postfix' <<<"$src" \
    && grep -Fq 'systemctl reload dovecot' <<<"$src"
}

hook_chmods_executable() {
  local src="$1"
  grep -Fq 'from_mode(0o755)' <<<"$src" \
    && grep -Fq 'set_permissions' <<<"$src"
}

install_calls_hook_helper() {
  local src="$1"
  local body
  body="$(fn_body_of "$src" "mail_install")"
  grep -Fq 'ensure_certbot_mail_deploy_hook().await;' <<<"$body"
}

uninstall_removes_hook() {
  local src="$1"
  local body
  body="$(fn_body_of "$src" "mail_uninstall")"
  grep -Fq 'remove_file(CERTBOT_MAIL_DEPLOY_HOOK)' <<<"$body"
}

echo "=== mail-certbot-deploy-hook pin ==="
PROD="$(prod_code_of "$MAIL")"

if has_hook_path "$PROD"; then
  ok "mail.rs defines /etc/letsencrypt/renewal-hooks/deploy/dockpanel-mail-reload.sh"
else
  bad "mail.rs missing Certbot deploy hook path"
fi

if hook_reloads_both_daemons "$PROD"; then
  ok "deploy hook has POSIX shebang and reloads both postfix and dovecot"
else
  bad "deploy hook does not reload both postfix and dovecot"
fi

if hook_chmods_executable "$PROD"; then
  ok "deploy hook helper sets 0755 executable permissions"
else
  bad "deploy hook helper missing 0755 executable permissions"
fi

if install_calls_hook_helper "$PROD"; then
  ok "mail_install() invokes ensure_certbot_mail_deploy_hook()"
else
  bad "mail_install() does not invoke ensure_certbot_mail_deploy_hook()"
fi

if uninstall_removes_hook "$PROD"; then
  ok "mail_uninstall() removes CERTBOT_MAIL_DEPLOY_HOOK"
else
  bad "mail_uninstall() does not remove CERTBOT_MAIL_DEPLOY_HOOK"
fi

echo "=== negative controls ==="
NEG_NO_DOVECOT='
fn render_certbot_mail_deploy_hook() -> &str {
    "#!/bin/sh\nsystemctl reload postfix 2>/dev/null || true\n"
}
'
if ! hook_reloads_both_daemons "$NEG_NO_DOVECOT"; then
  ok "negative control: omitting dovecot reload fails daemon reload detector"
else
  bad "negative control: missing dovecot reload escaped detector"
fi

NEG_NO_CHMOD='
async fn ensure_certbot_mail_deploy_hook_in(d: &Path) {
    let _ = write_file_atomic(p, body).await;
}
'
if ! hook_chmods_executable "$NEG_NO_CHMOD"; then
  ok "negative control: omitting 0o755 chmod fails executable detector"
else
  bad "negative control: missing chmod escaped detector"
fi

NEG_NO_UNINSTALL='
async fn mail_uninstall() {
    let _ = tokio::fs::remove_dir_all("/etc/dockpanel/mail").await;
}
'
if ! uninstall_removes_hook "$NEG_NO_UNINSTALL"; then
  ok "negative control: omitting hook removal in mail_uninstall fails detector"
else
  bad "negative control: missing uninstall cleanup escaped detector"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
