#!/usr/bin/env bash
# Regression pin for per-site nginx-http-auth Fail2Ban jail logpath.
#
# DEFECT:
#   `put_site` wrote `filter = nginx-http-auth` with
#   `logpath = /var/log/nginx/{domain}.access.log`. Fail2Ban's `nginx-http-auth`
#   filter matches nginx error-log lines (`password mismatch, client: <HOST>`),
#   never access logs, so per-site jails never banned any failed HTTP auth.
#
# Run: bash tests/fail2ban-site-jail-error-log-pin-e2e.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NGINX="$ROOT/panel/agent/src/routes/nginx.rs"
OWNER="$ROOT/panel/agent/src/services/ownership.rs"

PASS=0
FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

prod_code_of() {
  awk '/^[[:space:]]*#\[cfg\(test\)\]/ { exit } { print }' "$1" \
    | sed -E 's://.*$::'
}

site_jail_uses_error_log() {
  local src="$1"
  grep -Fq 'filter = nginx-http-auth' <<<"$src" \
    && grep -Fq 'logpath = /var/log/nginx/{domain}.error.log' <<<"$src"
}

site_jail_uses_access_log() {
  local src="$1"
  grep -Fq 'logpath = /var/log/nginx/{domain}.access.log' <<<"$src"
}

ownership_accepts_error_log() {
  local src="$1"
  grep -Fq 'format!("logpath = /var/log/nginx/{domain}.error.log")' <<<"$src"
}

ownership_accepts_legacy_access_log() {
  local src="$1"
  grep -Fq 'format!("logpath = /var/log/nginx/{domain}.access.log")' <<<"$src"
}

echo "=== fail2ban-site-jail-error-log pin ==="
NGINX_PROD="$(prod_code_of "$NGINX")"
OWNER_PROD="$(prod_code_of "$OWNER")"
OWNER_FULL="$(cat "$OWNER")"

if site_jail_uses_error_log "$NGINX_PROD"; then
  ok "routes/nginx.rs pairs nginx-http-auth with /var/log/nginx/{domain}.error.log"
else
  bad "routes/nginx.rs does not pair nginx-http-auth with .error.log"
fi

if ! site_jail_uses_access_log "$NGINX_PROD"; then
  ok "routes/nginx.rs no longer points site fail2ban jail at .access.log"
else
  bad "routes/nginx.rs still points site fail2ban jail at .access.log"
fi

if ownership_accepts_error_log "$OWNER_PROD"; then
  ok "ownership::fail2ban_jail recognizes .error.log logpath"
else
  bad "ownership::fail2ban_jail missing .error.log logpath"
fi

if ownership_accepts_legacy_access_log "$OWNER_PROD"; then
  ok "ownership::fail2ban_jail preserves backward compatibility for legacy .access.log jails"
else
  bad "ownership::fail2ban_jail dropped legacy .access.log compatibility"
fi

if grep -Fq 'a.b.com.error.log' <<<"$OWNER_FULL" && grep -Fq 'a.b.com.access.log' <<<"$OWNER_FULL"; then
  ok "ownership.rs unit test covers both .error.log and legacy .access.log collision checks"
else
  bad "ownership.rs unit test missing .error.log or legacy .access.log coverage"
fi

echo "=== negative controls ==="
NEG_ACCESS='
filter = nginx-http-auth
logpath = /var/log/nginx/{domain}.access.log
'
if ! site_jail_uses_error_log "$NEG_ACCESS" && site_jail_uses_access_log "$NEG_ACCESS"; then
  ok "negative control: .access.log in nginx-http-auth jail triggers defect detector"
else
  bad "negative control: .access.log site jail escaped detector"
fi

NEG_OWNER_NO_ERR='
pub fn fail2ban_jail(path: &str, domain: &str) -> Owner {
    owner_by_lines(path, &[format!("logpath = /var/log/nginx/{domain}.access.log")])
}
'
if ! ownership_accepts_error_log "$NEG_OWNER_NO_ERR"; then
  ok "negative control: ownership probe without .error.log fails detector"
else
  bad "negative control: ownership probe without .error.log escaped detector"
fi

NEG_OWNER_NO_LEGACY='
pub fn fail2ban_jail(path: &str, domain: &str) -> Owner {
    owner_by_lines(path, &[format!("logpath = /var/log/nginx/{domain}.error.log")])
}
'
if ! ownership_accepts_legacy_access_log "$NEG_OWNER_NO_LEGACY"; then
  ok "negative control: ownership probe without legacy .access.log fails compat detector"
else
  bad "negative control: ownership probe without legacy .access.log escaped detector"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
