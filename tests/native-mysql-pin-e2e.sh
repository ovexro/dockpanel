#!/usr/bin/env bash
# Regression pin: native bare-metal MySQL support (no Docker required) honors
# every DockPanel security, data-safety, cross-distro, and integration invariant:
#   1. Native mysql/mariadb client execution in external_db.rs verifies genuine
#      binaries + hardening switches, uses --no-defaults + host CA bundle + env
#      passwords only, and keeps the single Docker client fallback intact.
#   2. Native MySQL service installer refuses MariaDB conflicts, binds to
#      127.0.0.1 only (failing closed on config write failure), bootstraps a
#      loopback-only management account (refusing root/system accounts), and
#      preserves /var/lib/mysql on uninstall via remove_keep_data.
#   3. Cross-distro unit/package mapping (mysql/mysqld, mysql-client/mysql) and
#      optional '-' ReadWritePaths entries in dockpanel-agent.service.
#   4. Backend routes auto-register Local MySQL in external_db_servers using
#      external_db_password() + encrypted storage, and refuse uninstall while
#      databases still depend on Local MySQL.
#   5. Frontend Settings/ExternalDbServers and CLI parity.
#
# Pure source analysis: no box, no network, no build.
set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

A=panel/agent/src
B=panel/backend/src
F=panel/frontend/src
C=panel/cli/src
UNIT=panel/agent/dockpanel-agent.service

code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/^[[:space:]]*\/\/.*$/, ""); print }' "$1"
}
has()  { grep -qE -- "$2" <<<"$1"; }
hasf() { grep -qF -- "$2" <<<"$1"; }

EXT=$(code_of "$A/services/external_db.rs")
SI=$(code_of "$A/routes/service_installer.rs")
PKG=$(code_of "$A/services/pkg.rs")
SVCS=$(code_of "$A/routes/services.rs")
LOGS=$(code_of "$A/routes/logs.rs")
BSYS=$(code_of "$B/routes/system.rs")
BEDS=$(code_of "$B/routes/external_db_servers.rs")
BMOD=$(sed -E 's@//.*$@@' "$B/routes/mod.rs")
SET=$(cat "$F/pages/Settings.tsx")
EDS_UI=$(cat "$F/components/ExternalDbServers.tsx")
CLI_MAIN=$(code_of "$C/main.rs")
CLI_DB=$(code_of "$C/commands/db.rs")

echo "1. native DB client execution & hardening (external_db.rs)"
if hasf "$EXT" 'fn is_genuine_mysql_client(' \
   && hasf "$EXT" 'help_out.contains("system-command")' \
   && hasf "$EXT" 'fn is_genuine_mariadb_client(' \
   && hasf "$EXT" 'help_out.contains("sandbox")'; then
  ok "native client detection verifies genuine MySQL/MariaDB binaries and hardening switches"
else
  bad "native client detection missing genuine-binary or hardening-switch verification"
fi

if hasf "$EXT" 'vec!["--no-defaults".to_string()]' \
   && hasf "$EXT" 'fn host_ca_bundle(' \
   && hasf "$EXT" 'TLS verify-full requires a system CA certificate bundle'; then
  ok "native client passes --no-defaults first and fails closed on verify-full without host CA"
else
  bad "native client missing --no-defaults or verify-full host CA fail-closed guard"
fi

if hasf "$EXT" 'fn native_client_command(' \
   && hasf "$EXT" 'for (k, v) in env_vars(t, password)' \
   && ! has "$EXT" '"-p(assword)?=|--password'; then
  ok "native client passes credentials strictly via process env (never argv)"
else
  bad "native client leaks password flag or bypasses env_vars"
fi

if [ "$(grep -c 'ensure_client_ready(t).await?' <<<"$EXT")" -ge 7 ] \
   && [ "$(grep -c 'prepare_client(t,' <<<"$EXT")" -ge 5 ]; then
  ok "every external_db operation routes through ensure_client_ready + prepare_client"
else
  bad "some external_db operations still hard-require Docker instead of prepare_client"
fi

echo "2. native MySQL installer, loopback bootstrap & data preservation"
if hasf "$SI" '"/services/install/mysql"' \
   && hasf "$SI" '"/services/mysql/connect"' \
   && hasf "$SI" '"/services/uninstall/mysql"' \
   && hasf "$SI" '"mysql": {'; then
  ok "agent service_installer mounts install/connect/uninstall routes and reports mysql status"
else
  bad "agent service_installer missing native mysql routes or install-status block"
fi

if [ "$(grep -c 'mariadb_server_installed().await' <<<"$SI")" -ge 4 ]; then
  ok "status, install, connect, and uninstall all detect and guard against MariaDB conflicts"
else
  bad "agent service_installer missing MariaDB conflict guards"
fi

BOOT=$(sed -n '/fn local_mysql_bootstrap_sql(/,/^}/p' <<<"$SI")
if hasf "$SI" 'RESERVED_MYSQL_ACCOUNTS' \
   && hasf "$BOOT" "@'127.0.0.1'" \
   && ! hasf "$BOOT" "@'%'"; then
  ok "local MySQL bootstrap is loopback-only ('127.0.0.1') and refuses reserved system accounts"
else
  bad "local MySQL bootstrap missing loopback restriction or reserved-account guard"
fi

if hasf "$SI" 'bind-address = 127.0.0.1' \
   && hasf "$SI" 'MySQL installed but its loopback config could not be written' \
   && ! hasf "$SI" 'ensure_mysql_loopback_conf(is_rpm).await.unwrap_or'; then
  ok "loopback config binds 127.0.0.1 and install fails closed if config write fails"
else
  bad "loopback config missing or error discarded"
fi

if hasf "$SI" 'pkg::remove_keep_data(&["mysql-server"])' \
   && hasf "$PKG" 'pub async fn remove_keep_data(' \
   && hasf "$PKG" '(Action::RemoveKeepData, true) => {'; then
  ok "MySQL uninstall uses remove_keep_data (apt-get remove, preserving /var/lib/mysql)"
else
  bad "MySQL uninstall does not preserve /var/lib/mysql via remove_keep_data"
fi

echo "3. cross-distro unit/package mapping & agent sandbox"
if grep -qF -- '-/etc/mysql' "$UNIT" && grep -qF -- '-/etc/my.cnf.d' "$UNIT"; then
  ok "dockpanel-agent.service lists optional -/etc/mysql and -/etc/my.cnf.d in ReadWritePaths"
else
  bad "dockpanel-agent.service missing optional -/etc/mysql or -/etc/my.cnf.d"
fi

if hasf "$PKG" '"mysql" => "mysqld"' \
   && hasf "$PKG" '"mysql-client" => "mysql"' \
   && hasf "$SVCS" 'pkg::mysql_service_unit().await' \
   && hasf "$LOGS" 'pkg::mysql_service_unit().await'; then
  ok "RPM package/unit mappings and health/log service resolution cover mysql/mysqld"
else
  bad "cross-distro mysql/mysqld mapping missing from pkg, services, or logs"
fi

echo "4. backend registration, encryption & uninstall safety"
if hasf "$BMOD" '"/api/services/install/mysql"' \
   && hasf "$BMOD" '"/api/services/mysql/connect"' \
   && hasf "$BMOD" '"/api/services/uninstall/mysql"'; then
  ok "backend mounts /api/services/install/mysql, /api/services/mysql/connect, and /api/services/uninstall/mysql"
else
  bad "backend missing native MySQL service routes"
fi

if hasf "$BSYS" 'external_db_password()' \
   && hasf "$BSYS" 'upsert_local_mysql_server(' \
   && hasf "$BEDS" 'pub(crate) async fn upsert_local_mysql_server(' \
   && hasf "$BEDS" 'encrypt_credential('; then
  ok "backend generates validate_password-safe credentials and stores them encrypted via external_db_servers"
else
  bad "backend native MySQL registration missing external_db_password or encrypted upsert"
fi

if hasf "$BSYS" 'ensure_local_mysql_unused(&state.db, server_id).await?' \
   && hasf "$BSYS" 'delete_unused_local_mysql_servers(&db, server_id).await' \
   && hasf "$BEDS" 'These databases still use Local MySQL:'; then
  ok "backend refuses MySQL uninstall while databases depend on Local MySQL and cleans up after"
else
  bad "backend MySQL uninstall missing in-use guard or post-uninstall cleanup"
fi

echo "5. frontend & CLI parity"
if hasf "$SET" 'id: "mysql"' \
   && hasf "$SET" '"/services/mysql/connect"' \
   && hasf "$SET" 'svc.id === "waf" && status?.waf?.available === false' \
   && hasf "$EDS_UI" 'Connect Local MySQL'; then
  ok "Settings and ExternalDbServers expose native MySQL install/connect/uninstall while preserving WAF gating"
else
  bad "frontend missing native MySQL controls or broke WAF gating"
fi

if hasf "$CLI_MAIN" 'enum MysqlCmd' \
   && hasf "$CLI_DB" 'cmd_db_mysql_status' \
   && hasf "$CLI_DB" 'cmd_db_mysql_connect' \
   && hasf "$CLI_MAIN" 'root_password_stdin'; then
  ok "CLI exposes dockpanel db mysql status/install/connect/uninstall with stdin-only root password"
else
  bad "CLI missing dockpanel db mysql commands"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
