#!/usr/bin/env bash
# Regression pins for security scanner false-positive fixes (Bugs #22, #23, #24, #25):
#   #22  scan_malware: delimiter-scoped POSIX ERE for preg_replace /e, POSIX ERE
#        eval($_(GET|POST|REQUEST|COOKIE)), narrow MALWARE_EXCLUDE_DIRS (NEVER
#        excluding writable runtime trees like storage/cache/var/dist/build),
#        applied to both find and grep with kill_on_drop(true) and is_dir() guard.
#   #23  scan_secrets: expanded SECRET_EXCLUDE_DIRS (reusing MALWARE_EXCLUDE_DIRS)
#        and SECRET_EXCLUDE_FILES, parse_grep_line backing parse_grep_match with
#        u32::MAX saturation redaction invariant, -m 10 + pure-Rust
#        is_likely_credential_assignment filter + per-file dedup, never leaking
#        matched secret content into Finding.
#   #24  scan_open_ports: dynamic expected_ports from SSH config + active postfix/
#        dovecot/DNS services (keeping 9090 excluded per s305), loopback and
#        docker-proxy checked BEFORE seen_ports.insert(port), firewall-aware
#        remediation via firewall::deny_port_hint, title contract preserved.
#   #25  scan_security_headers: keeps super::nginx::sites_dir(), skips non-site
#        configs (00-*, php-fpm.conf, default.conf, dockpanel.dev.conf), strips
#        comments, skips non-server/reject/disabled/redirect/ACME-only stubs,
#        and scopes Strict-Transport-Security strictly to active `listen ... ssl`.
#
# Pure source analysis + temp-file negative controls: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0
FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

SCANNER=panel/agent/src/services/security_scanner.rs
FIREWALL=panel/agent/src/services/firewall.rs

for f in "$SCANNER" "$FIREWALL"; do
  [ -f "$f" ] || { echo "missing source file: $f"; exit 1; }
done

# Strip #[cfg(...test...)] modules and line/block comment lines so prose or tests
# can never satisfy (or accidentally trip) a production-code pin.
code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit } { print }' "$1" \
    | grep -vE '^[[:space:]]*(///|//!|//|\*|/\*)'
}

# Extract a named top-level fn or const block from pre-stripped text.
block_of() {
  local src="$1" anchor="$2" end_re="$3"
  awk -v a="$anchor" -v e="$end_re" '
    !found && index($0, a) { found=1 }
    found { print; if ($0 ~ e) exit }
  ' <<< "$src"
}

hasF() { grep -qF -- "$2" <<< "$1"; }
hasE() { grep -qE -- "$2" <<< "$1"; }

# Detectors factored as functions so both real source and mutated negative-control
# fixtures run through the exact same predicate.
det_malware_excludes_safe() {
  local blk="$1"
  hasF "$blk" '".git"' \
    && hasF "$blk" '".svn"' \
    && ! hasE "$blk" '"(vendor|node_modules|storage|cache|\.cache|var|dist|build)"'
}

det_preg_replace_scoped() {
  local blk="$1"
  ! hasF "$blk" 'preg_replace\s*\(.*/e' \
    && hasF "$blk" 'preg_replace[[:space:]]*\([[:space:]]*['"'"'"]'
}

det_eval_posix_ere() {
  local blk="$1"
  ! hasF "$blk" '(?:GET|POST' \
    && hasF "$blk" '(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)' \
    && ! hasF "$blk" '\$_",'
}

det_secrets_filtered() {
  local blk="$1"
  hasF "$blk" 'is_likely_credential_assignment' \
    && hasF "$blk" 'seen_files.insert' \
    && hasF "$blk" '"10"'
}

det_parse_grep_saturates() {
  local blk="$1"
  hasF "$blk" 'unwrap_or(u32::MAX)'
}

det_ports_order_safe() {
  local blk="$1"
  local lb_line dp_line ins_line
  lb_line=$(grep -nF 'local_addr.starts_with("127.")' <<< "$blk" | head -1 | cut -d: -f1)
  dp_line=$(grep -nF 'docker-proxy' <<< "$blk" | head -1 | cut -d: -f1)
  ins_line=$(grep -nF 'seen_ports.insert(port)' <<< "$blk" | head -1 | cut -d: -f1)
  [ -n "$lb_line" ] && [ -n "$dp_line" ] && [ -n "$ins_line" ] \
    && [ "$lb_line" -lt "$ins_line" ] && [ "$dp_line" -lt "$ins_line" ]
}

det_expected_ports_no_9090() {
  local blk="$1"
  ! hasE "$blk" '(^|[^0-9])9090([^0-9]|$)' \
    && hasF "$blk" '25, 465, 587' \
    && hasF "$blk" '110, 143, 993, 995, 4190' \
    && hasF "$blk" 'expected.insert(53)'
}

det_ports_uses_fw_hint() {
  local blk="$1"
  hasF "$blk" 'deny_port_hint(port, fw)' \
    && ! hasF "$blk" 'ufw deny'
}

det_hsts_gated_on_ssl() {
  local blk="$1"
  hasF "$blk" '"Strict-Transport-Security" && !has_ssl'
}

det_headers_skips_non_sites() {
  local blk="$1"
  hasF "$blk" 'filename == "php-fpm.conf"' \
    && hasF "$blk" 'filename == "default.conf"' \
    && hasF "$blk" 'filename.starts_with("00-")'
}

SRC_SCANNER=$(code_of "$SCANNER")
SRC_FIREWALL=$(code_of "$FIREWALL")

echo "── §1 Bug #22: malware scanner patterns, exclusions, and webshell coverage ──"

BLK_MAL_PAT=$(block_of "$SRC_SCANNER" 'const MALWARE_PATTERNS' '^];')
BLK_MAL_EXC=$(block_of "$SRC_SCANNER" 'const MALWARE_EXCLUDE_DIRS' ';$')
BLK_MAL_FN=$(block_of "$SRC_SCANNER" 'async fn scan_malware_in' '^}')

if det_malware_excludes_safe "$BLK_MAL_EXC"; then
  ok "MALWARE_EXCLUDE_DIRS excludes only .git/.svn and NEVER vendor/node_modules/storage/cache/var/dist/build"
else
  bad "MALWARE_EXCLUDE_DIRS is missing .git/.svn or dangerously excludes dependency/writable dirs"
fi

if det_preg_replace_scoped "$BLK_MAL_PAT"; then
  ok "MALWARE_PATTERNS uses delimiter-scoped POSIX ERE for preg_replace /e"
else
  bad "MALWARE_PATTERNS regressed to greedy .*/e or lost delimiter-scoped preg_replace pattern"
fi

if det_eval_posix_ere "$BLK_MAL_PAT"; then
  ok "MALWARE_PATTERNS names the superglobals in POSIX ERE, never a bare \$_ and no (?:...)"
else
  bad "MALWARE_PATTERNS regressed to non-POSIX (?:...) group"
fi

if hasF "$BLK_MAL_FN" 'Path::new(root).is_dir()' \
  && hasF "$BLK_MAL_FN" '"-prune"' \
  && hasF "$BLK_MAL_FN" '--exclude-dir=' \
  && hasF "$BLK_MAL_FN" 'find_cmd.kill_on_drop(true)' \
  && hasF "$BLK_MAL_FN" 'grep_cmd.kill_on_drop(true)'; then
  ok "scan_malware_in guards roots with is_dir(), applies MALWARE_EXCLUDE_DIRS to find and grep, and sets kill_on_drop(true)"
else
  bad "scan_malware_in is missing is_dir() guard, find/grep exclusions, or kill_on_drop(true)"
fi

# Negative controls for #22
MUT_MAL_EXC='const MALWARE_EXCLUDE_DIRS: &[&str] = &[".git", ".svn", "storage"];'
if ! det_malware_excludes_safe "$MUT_MAL_EXC"; then
  ok "CONTROL (#22a): planting \"storage\" in MALWARE_EXCLUDE_DIRS fails detector"
else
  bad "CONTROL (#22a): detector failed to reject \"storage\" in MALWARE_EXCLUDE_DIRS"
fi

MUT_MAL_VENDOR='const MALWARE_EXCLUDE_DIRS: &[&str] = &["vendor", "node_modules", ".git", ".svn"];'
if ! det_malware_excludes_safe "$MUT_MAL_VENDOR"; then
  ok "CONTROL (#22d): planting \"vendor\"/\"node_modules\" in MALWARE_EXCLUDE_DIRS fails detector"
else
  bad "CONTROL (#22d): detector failed to reject \"vendor\"/\"node_modules\" in MALWARE_EXCLUDE_DIRS"
fi

MUT_PREG='(r"preg_replace\s*\(.*/e", "old"),'
if ! det_preg_replace_scoped "$MUT_PREG"; then
  ok "CONTROL (#22b): restoring old greedy preg_replace .*/e fails detector"
else
  bad "CONTROL (#22b): detector failed to reject old greedy preg_replace .*/e"
fi

MUT_EVAL='(r"eval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", "old"),'
if ! det_eval_posix_ere "$MUT_EVAL"; then
  ok "CONTROL (#22c): restoring non-POSIX (?:GET|POST...) fails detector"
else
  bad "CONTROL (#22c): detector failed to reject non-POSIX (?:...)"
fi

echo
echo "── §2 Bug #23: secret scanner noise reduction and redaction invariant ──"

BLK_SEC_EXC_D=$(block_of "$SRC_SCANNER" 'const SECRET_EXCLUDE_DIRS' '^];')
BLK_SEC_EXC_F=$(block_of "$SRC_SCANNER" 'const SECRET_EXCLUDE_FILES' '^];')
BLK_SEC_FN=$(block_of "$SRC_SCANNER" 'async fn scan_secrets_in' '^}')
BLK_PARSE_LINE=$(block_of "$SRC_SCANNER" 'fn parse_grep_line' '^}')
BLK_PARSE_MATCH=$(block_of "$SRC_SCANNER" 'fn parse_grep_match' '^}')
BLK_FILTER_FN=$(block_of "$SRC_SCANNER" 'fn is_likely_credential_assignment' '^}')
BLK_PLACEHOLDERS=$(block_of "$SRC_SCANNER" 'const PLACEHOLDER_TOKENS' '^];')

BLK_SEC_FN_FLAT=$(tr '\n' ' ' <<< "$BLK_SEC_FN")
if hasF "$BLK_SEC_EXC_D" '"vendor"' \
  && hasF "$BLK_SEC_EXC_D" '"node_modules"' \
  && hasF "$BLK_SEC_EXC_D" '"translations"' \
  && hasF "$BLK_SEC_EXC_D" '"tests"' \
  && hasF "$BLK_SEC_EXC_D" '"storage"' \
  && hasF "$BLK_SEC_EXC_D" '"fixtures"' \
  && hasF "$BLK_SEC_EXC_D" '"docs"' \
  && hasE "$BLK_SEC_FN_FLAT" 'MALWARE_EXCLUDE_DIRS[[:space:]]*\.iter\(\)[[:space:]]*\.chain\([[:space:]]*SECRET_EXCLUDE_DIRS\.iter\(\)'; then
  ok "SECRET_EXCLUDE_DIRS covers framework/test/translation/storage noise and chains MALWARE_EXCLUDE_DIRS without duplication"
else
  bad "SECRET_EXCLUDE_DIRS is incomplete or does not chain MALWARE_EXCLUDE_DIRS"
fi

if hasF "$BLK_SEC_EXC_F" '"*.test.*"' \
  && hasF "$BLK_SEC_EXC_F" '"*.spec.*"' \
  && hasF "$BLK_SEC_EXC_F" '"*.d.ts"' \
  && hasF "$BLK_SEC_EXC_F" '"*.map"' \
  && hasF "$BLK_SEC_EXC_F" '"messages.*.yml"' \
  && hasF "$BLK_SEC_EXC_F" '"validators.*.yaml"'; then
  ok "SECRET_EXCLUDE_FILES skips test/spec/type-def/sourcemap/translation files"
else
  bad "SECRET_EXCLUDE_FILES is missing required file-glob exclusions"
fi

if det_parse_grep_saturates "$BLK_PARSE_LINE" \
  && hasF "$BLK_PARSE_MATCH" 'parse_grep_line(line)' \
  && det_secrets_filtered "$BLK_SEC_FN"; then
  ok "parse_grep_line backs parse_grep_match with u32::MAX saturation, and scan_secrets_in uses -m 10 + filter + per-file dedup"
else
  bad "parse_grep_line/parse_grep_match or scan_secrets_in filtering/dedup regressed"
fi

if hasF "$BLK_FILTER_FN" 'is_php_enum_case' \
  && hasF "$BLK_FILTER_FN" 'starts_with("//")' \
  && hasF "$BLK_FILTER_FN" 'starts_with("<!--")' \
  && hasF "$BLK_PLACEHOLDERS" '"argon2id"' \
  && hasF "$BLK_PLACEHOLDERS" '"superneedstochange"' \
  && hasF "$BLK_PLACEHOLDERS" '"passwort"'; then
  ok "is_likely_credential_assignment rejects comments, PHP enums, and known placeholders/casts"
else
  bad "is_likely_credential_assignment lost comment, enum, or placeholder filtering"
fi

BLK_FINDING_PUSH=$(awk '/findings\.push\(Finding \{/,/\}\);/' <<< "$BLK_SEC_FN")
if [ -n "$BLK_FINDING_PUSH" ] && ! hasE "$BLK_FINDING_PUSH" '(^|[^A-Za-z0-9_])content([^A-Za-z0-9_]|$)'; then
  ok "REDACTION INVARIANT: scan_secrets_in never copies matched line content into Finding"
else
  bad "REDACTION INVARIANT: scan_secrets_in Finding construction references content or could not be parsed"
fi

# Negative controls for #23
MUT_SEC_NOFILTER=$(sed 's/is_likely_credential_assignment/noop_check/g' <<< "$BLK_SEC_FN")
if ! det_secrets_filtered "$MUT_SEC_NOFILTER"; then
  ok "CONTROL (#23a): removing is_likely_credential_assignment from scan_secrets_in fails detector"
else
  bad "CONTROL (#23a): detector failed to catch removal of is_likely_credential_assignment"
fi

MUT_PARSE_NOSAT=$(sed 's/unwrap_or(u32::MAX)/ok()?/' <<< "$BLK_PARSE_LINE")
if ! det_parse_grep_saturates "$MUT_PARSE_NOSAT"; then
  ok "CONTROL (#23b): dropping u32::MAX saturation from parse_grep_line fails detector"
else
  bad "CONTROL (#23b): detector failed to catch removal of u32::MAX saturation"
fi

echo
echo "── §3 Bug #24: open ports scanner and firewall-aware remediation ──"

BLK_DENY_HINT=$(block_of "$SRC_FIREWALL" 'pub fn deny_port_hint' '^}')
BLK_EXP_PORTS=$(block_of "$SRC_SCANNER" 'fn build_expected_ports' '^}')
BLK_PARSE_PORTS=$(block_of "$SRC_SCANNER" 'fn parse_ss_open_ports' '^}')
BLK_SCAN_PORTS=$(block_of "$SRC_SCANNER" 'async fn scan_open_ports' '^}')

if hasF "$BLK_DENY_HINT" 'Firewall::Firewalld' \
  && hasF "$BLK_DENY_HINT" 'firewall-cmd --permanent --remove-port={port}/tcp && firewall-cmd --reload' \
  && hasF "$BLK_DENY_HINT" 'Firewall::Ufw' \
  && hasF "$BLK_DENY_HINT" 'ufw deny {port}/tcp' \
  && hasF "$BLK_DENY_HINT" 'Firewall::None'; then
  ok "firewall::deny_port_hint handles Firewalld, Ufw, and None"
else
  bad "firewall::deny_port_hint is missing or incomplete"
fi

if hasF "$BLK_SCAN_PORTS" 'super::security::parse_ssh_config()' \
  && hasF "$BLK_SCAN_PORTS" '"postfix"' \
  && hasF "$BLK_SCAN_PORTS" '"dovecot"' \
  && hasF "$BLK_SCAN_PORTS" '"pdns"' \
  && hasF "$BLK_SCAN_PORTS" 'super::firewall::detect()' \
  && hasF "$BLK_SCAN_PORTS" 'ss_cmd.kill_on_drop(true)'; then
  ok "scan_open_ports queries SSH port, active mail/DNS services, and detected firewall"
else
  bad "scan_open_ports lost dynamic SSH/service/firewall integration"
fi

if det_expected_ports_no_9090 "$BLK_EXP_PORTS"; then
  ok "build_expected_ports maps postfix/dovecot/DNS ports and keeps 9090 excluded (s305)"
else
  bad "build_expected_ports either added 9090 or lost mail/DNS port mappings"
fi

if det_ports_order_safe "$BLK_PARSE_PORTS"; then
  ok "parse_ss_open_ports checks loopback and docker-proxy BEFORE seen_ports.insert(port)"
else
  bad "parse_ss_open_ports inserts into seen_ports before filtering loopback/docker-proxy"
fi

if det_ports_uses_fw_hint "$BLK_PARSE_PORTS" \
  && hasF "$BLK_PARSE_PORTS" 'format!("Unexpected open port: {port}")'; then
  ok "parse_ss_open_ports preserves UI title format and delegates remediation to deny_port_hint"
else
  bad "parse_ss_open_ports broke title contract or still hardcodes ufw deny"
fi

# Negative controls for #24
MUT_PORTS_ORDER='if !seen_ports.insert(port) { continue; }
if local_addr.starts_with("127.") { continue; }
if process.contains("docker-proxy") { continue; }'
if ! det_ports_order_safe "$MUT_PORTS_ORDER"; then
  ok "CONTROL (#24a): putting seen_ports.insert(port) before loopback check fails detector"
else
  bad "CONTROL (#24a): detector failed to catch reversed seen_ports ordering"
fi

MUT_PORTS_9090=$(sed 's/5450/5450, 9090/' <<< "$BLK_EXP_PORTS")
if ! det_expected_ports_no_9090 "$MUT_PORTS_9090"; then
  ok "CONTROL (#24b): adding 9090 to build_expected_ports fails detector"
else
  bad "CONTROL (#24b): detector failed to reject 9090 in build_expected_ports"
fi

MUT_PORTS_UFW='remediation: Some(format!("ufw deny {port}/tcp")),'
if ! det_ports_uses_fw_hint "$MUT_PORTS_UFW"; then
  ok "CONTROL (#24c): hardcoding ufw deny in parse_ss_open_ports fails detector"
else
  bad "CONTROL (#24c): detector failed to catch hardcoded ufw deny"
fi

echo
echo "── §4 Bug #25: security headers scanner ──"

BLK_HDR_SKIP=$(block_of "$SRC_SCANNER" 'fn is_skipped_nginx_config' '^}')
BLK_HDR_CHECK=$(block_of "$SRC_SCANNER" 'fn check_nginx_config_headers' '^}')
BLK_HDR_IN=$(block_of "$SRC_SCANNER" 'async fn scan_security_headers_in' '^}')
BLK_HDR_SCAN=$(block_of "$SRC_SCANNER" 'async fn scan_security_headers(' '^}')

if hasF "$BLK_HDR_SCAN" 'super::nginx::sites_dir()' \
  && ! hasF "$SRC_SCANNER" '"/etc/nginx/sites-enabled/'; then
  ok "scan_security_headers keeps calling super::nginx::sites_dir() with no hardcoded Debian path"
else
  bad "scan_security_headers lost sites_dir() or hardcoded /etc/nginx/sites-enabled/"
fi

if det_headers_skips_non_sites "$BLK_HDR_SKIP" \
  && hasF "$BLK_HDR_CHECK" 'is_skipped_nginx_config(filename)' \
  && hasF "$BLK_HDR_IN" 'is_skipped_nginx_config(filename)' \
  && hasF "$BLK_HDR_CHECK" 'strip_nginx_comment' \
  && hasF "$BLK_HDR_CHECK" 'if !has_server_block' \
  && hasF "$BLK_HDR_CHECK" 'ssl_reject_handshake' \
  && hasF "$BLK_HDR_CHECK" 'Some("444")' \
  && hasF "$BLK_HDR_CHECK" 'Some("503")' \
  && hasF "$BLK_HDR_CHECK" 'Some("301" | "302")' \
  && hasF "$BLK_HDR_CHECK" '/.well-known/acme-challenge'; then
  ok "check_nginx_config_headers strips comments and skips non-site (via shared is_skipped_nginx_config), non-server, reject, disabled, redirect, and ACME stubs"
else
  bad "check_nginx_config_headers is missing stub/comment/non-site filtering"
fi

if det_hsts_gated_on_ssl "$BLK_HDR_CHECK" \
  && hasF "$BLK_HDR_CHECK" 'tokens.any(|t| t == "ssl")' \
  && hasF "$BLK_HDR_CHECK" 'to_ascii_lowercase()'; then
  ok "check_nginx_config_headers scopes HSTS to active listen...ssl and matches headers case-insensitively"
else
  bad "check_nginx_config_headers lost SSL-scoped HSTS or case-insensitive header matching"
fi

# Negative controls for #25
MUT_HDR_NOSSL=$(sed 's/"Strict-Transport-Security" && !has_ssl/false/' <<< "$BLK_HDR_CHECK")
if ! det_hsts_gated_on_ssl "$MUT_HDR_NOSSL"; then
  ok "CONTROL (#25a): removing has_ssl gate on Strict-Transport-Security fails detector"
else
  bad "CONTROL (#25a): detector failed to catch missing HSTS SSL gate"
fi

MUT_HDR_NOSKIP=$(sed 's/filename.starts_with("00-")/false/' <<< "$BLK_HDR_SKIP")
if ! det_headers_skips_non_sites "$MUT_HDR_NOSKIP"; then
  ok "CONTROL (#25b): removing 00-* skip from is_skipped_nginx_config fails detector"
else
  bad "CONTROL (#25b): detector failed to catch missing 00-* skip"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
