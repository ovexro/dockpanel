#!/usr/bin/env bash
# Regression pin: per-site managed background workers honor every DockPanel
# security, ownership, and site-lifecycle invariant:
#   1. No root .env reading (env_exec only, never PID1 EnvironmentFile=)
#   2. Strict systemd unit hardening & site-user execution (no hardcoded www-data:www-data)
#   3. Exact domain-header ownership before any unit write/restart/delete/rename
#   4. Command validation on both backend and agent
#   5. Full site lifecycle wiring: deploy, rollback, .env save, disable/enable,
#      delete, rename, and SFTP user handover (before pkill on teardown)
#   6. Backend lockdown guard & host-scoped agent resolution (never local fallback)
#
# Pure source analysis: no box, no network, no build.
set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

A=panel/agent/src
B=panel/backend/src
code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/^[[:space:]]*\/\/.*$/, ""); print }' "$1"
}
has() { grep -qE -- "$2" <<<"$1"; }

SW=$(code_of "$A/services/site_workers.rs")
BW=$(code_of "$B/routes/site_workers.rs")
DEP=$(code_of "$A/services/deploy.rs")
DEPR=$(code_of "$A/routes/deploy.rs")
NGXR=$(code_of "$A/routes/nginx.rs")
SFTP=$(code_of "$A/services/sftp_accounts.rs")
OWN=$(code_of "$A/services/ownership.rs")

echo "1. systemd sandbox & non-root .env loading"
if ! has "$SW" '^EnvironmentFile=' && has "$SW" '^ExecStart=\{AGENT_BIN\} \{env_flag\} /var/www/\{domain\}/\.env -- \{exec_start\}'; then
  ok "workers load .env via env_exec as the site user, never PID1 EnvironmentFile"
else
  bad "worker unit uses EnvironmentFile or drops env_exec"
fi

if has "$SW" 'NoNewPrivileges=true' && has "$SW" 'ProtectSystem=strict' && has "$SW" 'CapabilityBoundingSet=$' && has "$SW" 'ReadWritePaths=/var/www/\{domain\}'; then
  ok "worker units enforce strict systemd sandboxing with empty CapabilityBoundingSet"
else
  bad "worker unit is missing required systemd hardening directives"
fi

if ! grep -qF '"www-data:www-data"' "$A/services/site_workers.rs" && has "$SW" 'web_user_name\(\)' && has "$SW" 'site_user::of\('; then
  ok "workers resolve distro web user and SFTP site user without hardcoding www-data"
else
  bad "site_workers hardcodes www-data or skips site_user lookup"
fi

if has "$SW" 'command_filter::is_safe_worker_command'; then
  ok "agent validates worker commands through command_filter::is_safe_worker_command"
else
  bad "agent site_workers bypasses command_filter::is_safe_worker_command"
fi

echo "2. exact domain ownership"
if has "$OWN" 'pub fn worker_unit\(' && has "$OWN" '# DockPanel-Domain: \{domain\}'; then
  ok "ownership::worker_unit matches exact # DockPanel-Domain header line"
else
  bad "ownership::worker_unit missing or not header-anchored"
fi

if [ "$(grep -c 'ownership::worker_unit(' <<<"$SW")" -ge 2 ]; then
  ok "site_workers verifies ownership::worker_unit on both write collision check and discovery"
else
  bad "site_workers does not verify ownership::worker_unit on both write and discovery"
fi

echo "3. site lifecycle integration"
if [ "$(grep -c 'site_workers::restart_deploy_workers(' <<<"$DEP")" -ge 3 ] && has "$DEPR" 'site_workers::restart_deploy_workers\('; then
  ok "atomic git deploy, release upload, rollback, and non-atomic deploy restart deploy workers"
else
  bad "a deploy or rollback path does not restart site workers"
fi

if has "$NGXR" 'site_workers::remove_all_workers\(&domain\)'; then
  ok "site deletion removes all owned worker units"
else
  bad "delete_site leaves worker units behind"
fi

if has "$NGXR" 'site_workers::stop_all_workers\(&domain\)' && has "$NGXR" 'site_workers::start_enabled_workers\(&domain\)'; then
  ok "site disable stops workers and site enable restarts enabled workers"
else
  bad "disable_site/enable_site does not manage worker lifecycle"
fi

if has "$NGXR" 'site_workers::running_worker_units\(&old_domain\)' && has "$NGXR" 'site_workers::rename_all_workers\(&old_domain, new_domain, &running_workers\)'; then
  ok "domain rename snapshots running workers before account move and migrates them"
else
  bad "rename_site does not migrate background workers"
fi

if has "$NGXR" 'site_workers::restart_enabled_workers\(&domain\)'; then
  ok ".env update restarts enabled workers when site is not parked"
else
  bad "set_env does not restart site workers"
fi

SFTP_FLAT=$(tr -d ' \t\n' <<<"$SFTP")
if [[ "$SFTP_FLAT" == *'site_workers::set_run_user(domain,username,groupname)'* ]] \
   && [[ "$SFTP_FLAT" == *'site_workers::set_run_user(domain,u,g)'*'pkill'*'-9'*'-u'* ]]; then
  ok "SFTP enable/disable moves worker units to the new user and reverts before pkill"
else
  bad "SFTP enable/disable does not update worker run user before teardown pkill"
fi

echo "4. backend authorization, lockdown, and fleet routing"
if [ "$(grep -c 'is_locked_down(&state.db)' <<<"$BW")" -ge 5 ]; then
  ok "all five mutating backend worker handlers check lockdown mode"
else
  bad "a mutating backend worker handler skips lockdown check"
fi

if [ "$(grep -c 'agent_for_site_server(&state, site.server_id, &site.domain)' <<<"$BW")" -ge 7 ]; then
  ok "every backend worker handler routes via site.server_id (never local fallback)"
else
  bad "a backend worker handler does not route through agent_for_site_server"
fi

if has "$BW" 'SITE_CALLER_PREDICATE' && has "$BW" 'DELETE FROM site_workers WHERE id = \$1'; then
  ok "backend scopes access with SITE_CALLER_PREDICATE and rolls back DB insert on agent sync failure"
else
  bad "backend worker route missing caller predicate or create rollback"
fi

echo "5. negative control"
if has $'EnvironmentFile=-/var/www/a.test/.env\n' '^EnvironmentFile='; then
  ok "negative control detects raw EnvironmentFile="
else
  bad "negative control failed"
fi

echo
echo "site-workers: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
