#!/usr/bin/env bash
# Regression pin for the DockPanel login Fail2Ban jail logpath.
#
# DEFECT:
#   `setup_panel_jail()` wrote `logpath = /var/log/nginx/*.access.log`. Because
#   `dockpanel-panel.conf` inherits nginx's default `/var/log/nginx/access.log`,
#   the `*.access.log` glob (requiring a literal dot) never matched the panel's
#   own access log, leaving `/api/auth/login` brute-force attempts unmonitored.
#
# Run: bash tests/fail2ban-panel-jail-logpath-pin-e2e.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SEC="$ROOT/panel/agent/src/services/security.rs"

PASS=0
FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

# Strip comments and #[cfg(test)] mod tests so prose/tests cannot satisfy production pins.
prod_code_of() {
  awk '/^[[:space:]]*#\[cfg\(test\)\]/ { exit } { print }' "$1" \
    | sed -E 's://.*$::'
}

watches_default_access_log() {
  local src="$1"
  grep -Eq 'logpath[[:space:]]*=[[:space:]]*/var/log/nginx/access\.log' <<<"$src"
}

retains_wildcard_access_log() {
  local src="$1"
  grep -Fq '/var/log/nginx/*.access.log' <<<"$src"
}

setup_uses_renderer() {
  local src="$1"
  grep -Fq 'render_panel_jail_config()' <<<"$src"
}

has_only_wildcard_logpath() {
  local src="$1"
  grep -Eq 'logpath[[:space:]]*=[[:space:]]*/var/log/nginx/\*\.access\.log' <<<"$src"
}

echo "=== fail2ban-panel-jail-logpath pin ==="
PROD="$(prod_code_of "$SEC")"
FULL="$(cat "$SEC")"

if watches_default_access_log "$PROD"; then
  ok "security.rs panel jail watches default /var/log/nginx/access.log"
else
  bad "security.rs panel jail does not watch /var/log/nginx/access.log"
fi

if retains_wildcard_access_log "$PROD"; then
  ok "security.rs panel jail retains /var/log/nginx/*.access.log coverage"
else
  bad "security.rs panel jail dropped /var/log/nginx/*.access.log coverage"
fi

if setup_uses_renderer "$PROD"; then
  ok "setup_panel_jail() renders jail config via render_panel_jail_config()"
else
  bad "setup_panel_jail() does not call render_panel_jail_config()"
fi

if ! has_only_wildcard_logpath "$PROD"; then
  ok "security.rs no longer sets logpath = /var/log/nginx/*.access.log directly"
else
  bad "security.rs still sets logpath = /var/log/nginx/*.access.log directly"
fi

if grep -Fq 'fn panel_fail2ban_jail_watches_default_nginx_access_log' <<<"$FULL"; then
  ok "unit test panel_fail2ban_jail_watches_default_nginx_access_log present"
else
  bad "unit test panel_fail2ban_jail_watches_default_nginx_access_log missing"
fi

echo "=== negative controls ==="
NEG_WILDCARD_ONLY='
[dockpanel]
logpath = /var/log/nginx/*.access.log
'
if ! watches_default_access_log "$NEG_WILDCARD_ONLY" && has_only_wildcard_logpath "$NEG_WILDCARD_ONLY"; then
  ok "negative control: wildcard-only logpath fails default-log detector"
else
  bad "negative control: wildcard-only logpath escaped detector"
fi

NEG_NO_WILDCARD='
[dockpanel]
logpath = /var/log/nginx/access.log
'
if ! retains_wildcard_access_log "$NEG_NO_WILDCARD"; then
  ok "negative control: omitting *.access.log fails wildcard detector"
else
  bad "negative control: missing wildcard escaped detector"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
