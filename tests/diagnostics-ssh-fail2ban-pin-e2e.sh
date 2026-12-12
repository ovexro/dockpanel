#!/usr/bin/env bash
# Regression pins: time-windowed SSH brute-force diagnostics with active fail2ban sshd-jail awareness.
# Ensures diagnostics::check_log_patterns scores SSH auth failures over 15-minute and 1-hour
# windows (supporting both RFC 3339 and BSD syslog timestamps), queries the single `sshd` jail
# via security::fail2ban_jail_banned_count with kill_on_drop(true), reuses a single
# parse_fail2ban_jail_banned helper across security.rs, and fails safe to critical when
# fail2ban or its sshd jail is inactive or unreachable.
# Pure source analysis + negative controls; no box, no network, no build.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

code_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { exit }
      print heldline
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    { print }
  ' "$1" | awk '
    /^[[:space:]]*\/\*/ && /\*\/[[:space:]]*$/ { next }
    /^[[:space:]]*\/\*/                        { inblk = 1; next }
    inblk { if ($0 ~ /\*\/[[:space:]]*$/) inblk = 0; next }
    /^[[:space:]]*\/\//                        { next }
    { print }
  '
}

fnbody() {
  local src="$1" sig="$2"
  awk -v sig="$sig" '
    index($0, sig) { inside = 1 }
    inside { print }
    inside && /^}$/ { exit }
  ' <<<"$src"
}

hasF() { grep -qF -- "$2" <<<"$1"; }

SEC=panel/agent/src/services/security.rs
DIAG=panel/agent/src/services/diagnostics.rs

for f in "$SEC" "$DIAG"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done

C_SEC=$(code_of "$SEC")
C_DIAG=$(code_of "$DIAG")

check_sec_helper() {
  local src="$1"
  local f_status f_parse f_count
  f_status=$(fnbody "$src" 'pub async fn get_fail2ban_status()')
  f_parse=$(fnbody "$src" 'pub(crate) fn parse_fail2ban_jail_banned(')
  f_count=$(fnbody "$src" 'pub async fn fail2ban_jail_banned_count(')
  hasF "$f_status" 'parse_fail2ban_jail_banned(&jail_stdout)' \
    && ! hasF "$f_status" 'split("Currently banned:")' \
    && hasF "$f_parse" 'Status for the jail:' \
    && hasF "$f_parse" 'Currently banned:' \
    && hasF "$f_count" 'kill_on_drop(true)' \
    && hasF "$f_count" 'if !output.status.success()' \
    && hasF "$f_count" 'parse_fail2ban_jail_banned('
}

check_diag_wiring() {
  local src="$1"
  local f_log f_ts f_cls
  f_log=$(fnbody "$src" 'async fn check_log_patterns()')
  f_ts=$(fnbody "$src" 'fn parse_syslog_timestamp(')
  f_cls=$(fnbody "$src" 'fn classify_ssh_auth_findings(')
  hasF "$f_log" 'resolve_auth_log_path()' \
    && hasF "$f_log" 'auth_tail.kill_on_drop(true)' \
    && hasF "$f_log" 'count_recent_ssh_failures(' \
    && hasF "$f_log" 'fail2ban_jail_banned_count("sshd").await' \
    && hasF "$f_log" 'classify_ssh_auth_findings(counts, sshd_jail_banned)' \
    && hasF "$f_ts" 'parse_from_rfc3339' \
    && hasF "$f_ts" 'parse_from_str' \
    && hasF "$f_cls" 'Some("restart-service:fail2ban".into())' \
    && hasF "$f_cls" 'Some(banned) =>'
}

if check_sec_helper "$C_SEC"; then
  ok "1.1 security.rs shares parse_fail2ban_jail_banned across get_fail2ban_status and fail2ban_jail_banned_count with kill_on_drop(true)"
else
  bad "1.1 security.rs missing shared parse_fail2ban_jail_banned, fail2ban_jail_banned_count, or kill_on_drop(true)"
fi

if check_diag_wiring "$C_DIAG"; then
  ok "1.2 diagnostics::check_log_patterns scores SSH failures by 15m/1h window and probes fail2ban sshd jail"
else
  bad "1.2 diagnostics::check_log_patterns missing time-windowed scoring or fail2ban sshd jail probe"
fi

RAW_SEC=$(cat "$SEC")
RAW_DIAG=$(cat "$DIAG")
if hasF "$RAW_SEC" 'fn parse_fail2ban_jail_banned_handles_active_and_error_output()' \
  && hasF "$RAW_DIAG" 'fn count_recent_ssh_failures_buckets_rfc3339_bsd_rollover_and_unparseable()' \
  && hasF "$RAW_DIAG" 'fn classify_ssh_auth_findings_preserves_fail_safe_without_fail2ban()' \
  && hasF "$RAW_DIAG" 'fn classify_ssh_auth_findings_downgrades_noise_and_warns_on_burst_when_fail2ban_active()'; then
  ok "1.3 fail2ban parser, syslog timestamp bucketing, and SSH classifier have behavioral Rust unit tests"
else
  bad "1.3 missing behavioral unit tests in security.rs or diagnostics.rs"
fi

# Verify no unrelated fail2ban-client loop is called from diagnostics.rs
if ! hasF "$C_DIAG" 'get_fail2ban_status()'; then
  ok "1.4 diagnostics.rs queries only the sshd jail directly instead of enumerating every jail via get_fail2ban_status()"
else
  bad "1.4 diagnostics.rs calls get_fail2ban_status() (spawns one subprocess per jail on every diagnostics run)"
fi

# Negative controls
MUT_SEC_KOD="$TMP/sec_no_kod.rs"
sed 's/cmd\.kill_on_drop(true);//' "$SEC" > "$MUT_SEC_KOD"
if ! check_sec_helper "$(code_of "$MUT_SEC_KOD")"; then
  ok "1.5 negative control: removing kill_on_drop(true) from fail2ban_jail_banned_count fails detector"
else
  bad "1.5 negative control failed: detector accepted missing kill_on_drop(true)"
fi

MUT_SEC_HDR="$TMP/sec_no_hdr.rs"
sed 's/Status for the jail:/IGNORED_HEADER/' "$SEC" > "$MUT_SEC_HDR"
if ! check_sec_helper "$(code_of "$MUT_SEC_HDR")"; then
  ok "1.6 negative control: dropping Status for the jail validation fails detector"
else
  bad "1.6 negative control failed: detector accepted unvalidated fail2ban stdout"
fi

MUT_SEC_DUP="$TMP/sec_dup.rs"
sed 's/parse_fail2ban_jail_banned(&jail_stdout).unwrap_or(0)/jail_stdout.split("Currently banned:").count() as u32/' "$SEC" > "$MUT_SEC_DUP"
if ! check_sec_helper "$(code_of "$MUT_SEC_DUP")"; then
  ok "1.7 negative control: re-duplicating inline Currently banned parsing in get_fail2ban_status fails detector"
else
  bad "1.7 negative control failed: detector accepted duplicate parsing in get_fail2ban_status"
fi

MUT_DIAG_NOF2B="$TMP/diag_nof2b.rs"
sed 's/crate::services::security::fail2ban_jail_banned_count("sshd").await/None/' "$DIAG" > "$MUT_DIAG_NOF2B"
if ! check_diag_wiring "$(code_of "$MUT_DIAG_NOF2B")"; then
  ok "1.8 negative control: dropping fail2ban sshd jail probe in diagnostics fails detector"
else
  bad "1.8 negative control failed: detector accepted skipped fail2ban sshd probe"
fi

MUT_DIAG_NOTIME="$TMP/diag_notime.rs"
sed 's/count_recent_ssh_failures(&stdout, chrono::Local::now().fixed_offset())/SshFailureCounts { last_15m: 0, last_1h: 0 }/' "$DIAG" > "$MUT_DIAG_NOTIME"
if ! check_diag_wiring "$(code_of "$MUT_DIAG_NOTIME")"; then
  ok "1.9 negative control: bypassing count_recent_ssh_failures in diagnostics fails detector"
else
  bad "1.9 negative control failed: detector accepted unwindowed SSH counting"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
