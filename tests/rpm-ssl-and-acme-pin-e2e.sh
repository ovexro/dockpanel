#!/usr/bin/env bash
#
# Regression pin: a certificate must not take a PHP site down, and SELinux must
# let nginx answer the ACME challenge.
#
#   1. The panel sends `unix:/run/php/php{v}-fpm.sock` as a VERSION carrier. Only
#      `put_site` turned it into a real path; the certificate re-render wrote it
#      as is. Auto-heal renews a disabled site and skips the rebuild, so enabling
#      it again served that body: 502 on AlmaLinux 9.
#   2. Enabling restored the parked body without rebuilding it, so the site also
#      lost its WAF, rate limit and custom nginx on every distro.
#   3. `mkdir /var/www/acme` on a minimal EL image creates var_t, which nginx may
#      not read: every Let's Encrypt HTTP-01 check failed.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

# The patterns reach awk through -v, where gawk (CI) drops a backslash and mawk
# keeps it: write a literal parenthesis as [(].
# A function's body with // and # comments blanked, so prose cannot satisfy an arm.
body() { awk -v start="$2" '$0 ~ start { on = 1 } on { line = $0; sub(/^[ \t]*(\/\/|#).*$/, "", line); print line } on && /^}/ { exit }' "$1"; }
has()  { grep -qE -- "$2" <<<"$1"; }
arm()  { if has "$1" "$2"; then ok "$3"; else bad "$3"; fi; }

SSL=$(body panel/agent/src/services/ssl.rs '^pub[(]crate[)] async fn enable_ssl_for_site_locked')
arm "$SSL" 'nginx::live_php_socket\(' "the certificate re-render resolves the PHP socket on this box"
arm "$SSL" 'let fallback = nginx::render_site_config\(templates, domain, &ssl_config\)' \
  "the nginx-test rollback renders the resolved config, not the caller's"

TOGGLE=$(body panel/backend/src/routes/sites.rs '^pub async fn toggle_enabled')
arm "$TOGGLE" 'rebuild_vhost_for_site\(' "enabling a site from the panel rebuilds its vhost"
RECOVER=$(body panel/backend/src/services/traffic_accounting_scheduler.rs '^async fn recover_from_suspension')
arm "$RECOVER" 'rebuild_vhost_for_site\(' "lifting a bandwidth suspension rebuilds the vhost"

DIRS=$(body scripts/setup.sh '^create_directories[(][)]')
LABEL=$(body scripts/setup.sh '^label_web_root[(][)]')
if has "$DIRS" '^ *label_web_root$' && has "$LABEL" 'restorecon -R /var/www/acme'; then
  ok "setup.sh labels the ACME web root after creating it"
else
  bad "setup.sh creates /var/www/acme without applying its SELinux label"
fi
arm "$(grep -v '^ *#' scripts/update.sh)" 'restorecon -R /var/www/acme' "update.sh relabels the ACME web root of an existing install"
arm "$(grep -v '^ *#' scripts/install-agent.sh)" 'restorecon /var/www' "install-agent.sh labels the web root it creates"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
