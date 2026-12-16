#!/usr/bin/env bash
# Regression pin for Postfix SMTPS (port 465) + startup heal, webmail
# sub_filter_types cleanup, and RHEL mail documentation accuracy.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

AGENT_MAIL=panel/agent/src/routes/mail.rs
AGENT_MAIN=panel/agent/src/main.rs
README=README.md
GETTING_STARTED=docs/getting-started.md
TESTING=docs/testing.md

for f in "$AGENT_MAIL" "$AGENT_MAIN" "$README" "$GETTING_STARTED" "$TESTING"; do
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

fn_body_of() {
  awk -v name="$2" '
    /^(pub(\(crate\))? )?(async )?fn / {
      if ($0 ~ "^(pub(\\(crate\\))? )?(async )?fn " name "\\(") { inside=1; print; next }
      inside=0
    }
    inside { print }
  ' <<<"$1"
}

has()   { grep -qF -- "$2" <<<"$1"; }
hasre() { grep -qE -- "$2" <<<"$1"; }

detect_submission_prefix_collision() { has "$1" 't.starts_with("submission")'; }
detect_redundant_sub_filter_text_html() { hasre "$1" 'sub_filter_types[^;]*text/html'; }
detect_stale_rhel_mail_refusal() { hasre "$1" 'mail server(\*\*|) still refuses|still refuses to install on the RHEL family'; }

AGENT_MAIL_CODE=$(code_of "$AGENT_MAIL")
AGENT_MAIL_TESTS=$(tests_of "$AGENT_MAIL")
AGENT_MAIN_CODE=$(code_of "$AGENT_MAIN")

echo "── §0 instrument and negative controls ──"
if [ "$(wc -l <<<"$AGENT_MAIL_CODE")" -gt 1500 ]; then
  ok "code_of preserved production code in panel/agent/src/routes/mail.rs"
else
  bad "code_of stripped too much production code"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

printf 'let has = lines.any(|l| { let t = l.trim_start(); !t.starts_with("#") && t.starts_with("submission") });\n' > "$TMP/bad_sub.rs"
if detect_submission_prefix_collision "$(code_of "$TMP/bad_sub.rs")"; then
  ok "CONTROL: detector catches planted starts_with(\"submission\") collision"
else
  bad "CONTROL: detector failed to catch planted starts_with(\"submission\") collision"
fi

printf 'sub_filter_types text/html application/json;\n' > "$TMP/bad_subfilter.rs"
if detect_redundant_sub_filter_text_html "$(code_of "$TMP/bad_subfilter.rs")"; then
  ok "CONTROL: detector catches planted sub_filter_types text/html duplicate warning"
else
  bad "CONTROL: detector failed to catch planted sub_filter_types text/html"
fi

printf 'the mail server still refuses there, and UFW refuses.\n' > "$TMP/bad_doc.md"
if detect_stale_rhel_mail_refusal "$(cat "$TMP/bad_doc.md")"; then
  ok "CONTROL: detector catches planted stale RHEL mail-refusal prose"
else
  bad "CONTROL: detector failed to catch planted stale RHEL mail-refusal prose"
fi

echo
echo "── §1 Postfix SMTPS port 465 & startup heal ──"
MASTER_HELPER=$(fn_body_of "$AGENT_MAIL_CODE" ensure_submission_and_submissions_master_cf)
if [ -n "$MASTER_HELPER" ] \
   && ! detect_submission_prefix_collision "$MASTER_HELPER" \
   && has "$MASTER_HELPER" 'split_whitespace().next() == Some("submission")' \
   && has "$MASTER_HELPER" 'Some("submissions" | "smtps" | "465")'; then
  ok "ensure_submission_and_submissions_master_cf uses exact first-token matching for 587 and 465"
else
  bad "ensure_submission_and_submissions_master_cf missing or regressed to prefix matching"
fi

if has "$MASTER_HELPER" '465 inet n - n - - smtpd' \
   && has "$MASTER_HELPER" 'smtpd_tls_wrappermode=yes' \
   && has "$MASTER_HELPER" 'smtpd_reject_unlisted_recipient=no'; then
  ok "465 SMTPS block is unchrooted (n), enables wrappermode, and uses numeric port 465"
else
  bad "465 SMTPS master.cf block is missing required directives"
fi

MAIL_INSTALL_FN=$(fn_body_of "$AGENT_MAIL_CODE" mail_install)
HEAL_SUB_FN=$(fn_body_of "$AGENT_MAIL_CODE" heal_postfix_submissions)
if has "$MAIL_INSTALL_FN" 'ensure_submission_and_submissions_master_cf' \
   && has "$HEAL_SUB_FN" 'ensure_submission_and_submissions_master_cf' \
   && has "$HEAL_SUB_FN" 'DockPanel mail configuration' \
   && has "$HEAL_SUB_FN" 'ensure_postfix_runtime_dir().await' \
   && has "$HEAL_SUB_FN" 'safe_command_unsandboxed("postfix", &[])' \
   && has "$HEAL_SUB_FN" '.arg("check")' \
   && ! has "$HEAL_SUB_FN" 'safe_command("postfix")' \
   && has "$AGENT_MAIN_CODE" 'routes::mail::heal_postfix_submissions()'; then
  ok "mail_install and startup heal_postfix_submissions configure 465 with unsandboxed postfix check rollback"
else
  bad "mail_install or startup heal_postfix_submissions wiring is incomplete or sandboxed"
fi

if has "$AGENT_MAIL_TESTS" 'master_cf_active_submissions_does_not_mask_missing_submission' \
   && has "$AGENT_MAIL_TESTS" 'master_cf_enables_both_submission_and_465_from_commented_stock'; then
  ok "agent routes/mail.rs carries unit tests for submission/465 master.cf logic"
else
  bad "agent routes/mail.rs is missing unit tests for submission/465 master.cf logic"
fi

echo
echo "── §2 Webmail Nginx sub_filter_types warning & RHEL mail docs ──"
WEBMAIL_FN=$(fn_body_of "$AGENT_MAIL_CODE" webmail_nginx_block)
if ! detect_redundant_sub_filter_text_html "$WEBMAIL_FN" \
   && has "$WEBMAIL_FN" 'sub_filter_types application/json application/javascript text/javascript;'; then
  ok "webmail_nginx_block omits redundant text/html from sub_filter_types"
else
  bad "webmail_nginx_block still emits redundant text/html in sub_filter_types"
fi

DOC_DRIFT=0
for doc in "$README" "$GETTING_STARTED" "$TESTING"; do
  if detect_stale_rhel_mail_refusal "$(cat "$doc")"; then
    bad "$doc still claims the mail server refuses on RHEL/RPM"
    DOC_DRIFT=1
  fi
done
[ "$DOC_DRIFT" -eq 0 ] && ok "README.md, docs/getting-started.md, and docs/testing.md no longer claim RHEL mail refusal"

echo
echo "── §3 Webmail reaches the mail server by its certificate name (#226) ──"
INSTALL_FN=$(fn_body_of "$AGENT_MAIL_CODE" webmail_install)
if has "$INSTALL_FN" 'ROUNDCUBEMAIL_DEFAULT_HOST=ssl://{mail_host}' \
   && has "$INSTALL_FN" 'ROUNDCUBEMAIL_SMTP_SERVER=tls://{mail_host}'; then
  ok "webmail_install points IMAP and SMTP at the chosen mail server name"
else
  bad "webmail_install does not use the chosen mail server name for IMAP and SMTP"
fi
if has "$INSTALL_FN" '"--add-host"' && has "$INSTALL_FN" '{mail_host}:host-gateway'; then
  ok "the name resolves to this host inside the container, not through public DNS"
else
  bad "webmail_install does not map the mail server name to host-gateway"
fi
if has "$INSTALL_FN" 'panel_tls_paths().and(panel_host.clone())'; then
  ok "the automatic name is the one on the certificate Dovecot and Postfix serve"
else
  bad "webmail_install does not default to the certificate's name"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
