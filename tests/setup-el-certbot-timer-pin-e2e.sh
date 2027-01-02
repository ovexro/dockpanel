#!/usr/bin/env bash
# Regression pin for EL9/EL10/Fedora Certbot renewal timer activation in setup.sh.
#
# DEFECT:
#   `scripts/setup.sh` enabled only `certbot.timer` and only when installing
#   certbot fresh. On RHEL-family distros (AlmaLinux, Rocky, Fedora) EPEL ships
#   `certbot-renew.timer` (and snap installs ship `snap.certbot.renew.timer`),
#   so auto-renewal was silently not enabled.
#
# Run: bash tests/setup-el-certbot-timer-pin-e2e.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SETUP="$ROOT/scripts/setup.sh"

PASS=0
FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

# Strip comments and blank lines from shell source so comments cannot satisfy pins.
sh_code_of() {
  sed 's/#.*$//' "$1" | sed '/^[[:space:]]*$/d'
}

has_enable_helper() {
  local src="$1"
  grep -Eq 'enable_certbot_timer\(\)' <<<"$src"
}

has_all_timer_candidates() {
  local src="$1"
  local line
  line=$(grep -E 'for[[:space:]]+candidate[[:space:]]+in' <<<"$src" || true)
  grep -Fq 'certbot.timer' <<<"$line" \
    && grep -Fq 'certbot-renew.timer' <<<"$line" \
    && grep -Fq 'snap.certbot.renew.timer' <<<"$line"
}

checks_unit_before_enable() {
  local src="$1"
  grep -Fq 'systemctl cat "$candidate"' <<<"$src" \
    && grep -Fq 'systemctl enable --now "$candidate"' <<<"$src"
}

has_hardcoded_certbot_timer() {
  local src="$1"
  grep -Eq 'systemctl[[:space:]]+enable[[:space:]]+--now[[:space:]]+certbot\.timer' <<<"$src"
}

both_branches_call_helper() {
  local src="$1"
  local count
  count=$(grep -Ec 'if[[:space:]]+enable_certbot_timer;' <<<"$src" || true)
  [ "${count:-0}" -ge 2 ]
}

echo "=== setup-el-certbot-timer pin ==="
SRC="$(sh_code_of "$SETUP")"

if has_enable_helper "$SRC"; then
  ok "setup.sh defines enable_certbot_timer()"
else
  bad "setup.sh missing enable_certbot_timer()"
fi

if has_all_timer_candidates "$SRC"; then
  ok "enable_certbot_timer probes certbot.timer, certbot-renew.timer, and snap.certbot.renew.timer"
else
  bad "enable_certbot_timer does not probe all three timer unit names"
fi

if checks_unit_before_enable "$SRC"; then
  ok "enable_certbot_timer checks systemctl cat before systemctl enable --now"
else
  bad "enable_certbot_timer does not check systemctl cat before enabling"
fi

if ! has_hardcoded_certbot_timer "$SRC"; then
  ok "setup.sh has no hardcoded systemctl enable --now certbot.timer"
else
  bad "setup.sh still hardcodes systemctl enable --now certbot.timer"
fi

if both_branches_call_helper "$SRC"; then
  ok "setup.sh calls enable_certbot_timer on both fresh and pre-installed Certbot branches"
else
  bad "setup.sh does not call enable_certbot_timer on both Certbot branches"
fi

echo "=== negative controls ==="
NEG_HARDCODED='
systemctl enable --now certbot.timer > /dev/null 2>&1
'
if has_hardcoded_certbot_timer "$NEG_HARDCODED"; then
  ok "negative control: hardcoded certbot.timer triggers detector"
else
  bad "negative control: hardcoded certbot.timer escaped detector"
fi

NEG_MISSING_EL='
enable_certbot_timer() {
  for candidate in certbot.timer snap.certbot.renew.timer; do
    systemctl cat "$candidate" && systemctl enable --now "$candidate"
  done
}
'
if ! has_all_timer_candidates "$NEG_MISSING_EL"; then
  ok "negative control: omitting certbot-renew.timer fails candidate detector"
else
  bad "negative control: omitting certbot-renew.timer escaped detector"
fi

NEG_ONE_BRANCH='
if ! command -v certbot &> /dev/null; then
  if enable_certbot_timer; then
    log ok
  fi
else
  log already
fi
'
if ! both_branches_call_helper "$NEG_ONE_BRANCH"; then
  ok "negative control: omitting helper from already-installed branch fails detector"
else
  bad "negative control: single-branch call escaped detector"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
