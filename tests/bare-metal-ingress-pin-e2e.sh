#!/usr/bin/env bash
# Regression pin: Phase 4 bare-metal ingress & app runtime enhancements honor
# every DockPanel security, isolation, rollback, and parity invariant:
#   1. Structured same-origin sub-path reverse-proxy routes (site-local Unix
#      sockets or safe loopback TCP), privacy logging, atomic rollback, disabled-
#      site safety, domain leftover cleanup, and rename rewrite.
#   2. Managed worker Unix-socket lifecycle (non-root env_exec stale-socket
#      unlink without symlink following, numprocs=1, UMask=0077/0007).
#   3. Per-site X-Frame-Options deferral (# DockPanel-X-Frame-Options: off),
#      untrusted X-Forwarded-Host clearing, proxy_buffering allowlist.
#   4. Persistent sidecar includes (proxy-routes, redirects, auth) surviving
#      every vhost re-render, plus exact/prefix/whole-domain redirects.
#   5. Configurable MemoryMax / CPUQuota on managed app services.
#   6. SQL migration constraints, Frontend UI, and CLI parity.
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
T=panel/agent/src/templates/nginx
MIG=panel/backend/migrations/20261218000001_bare_metal_ingress.sql

code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/^[[:space:]]*\/\/.*$/, ""); print }' "$1"
}
hasf() { grep -qF -- "$2" <<<"$1"; }

NGX_SVC=$(code_of "$A/services/nginx.rs")
NGX_RT=$(code_of "$A/routes/nginx.rs")
ENV_EXEC=$(code_of "$A/services/env_exec.rs")
SW_SVC=$(code_of "$A/services/site_workers.rs")
APP_SVC=$(code_of "$A/services/app_process.rs")
SCAN=$(code_of "$A/services/security_scanner.rs")
BMOD=$(sed -E 's@//.*$@@' "$B/routes/mod.rs")
BSITES=$(code_of "$B/routes/sites.rs")
BSW=$(code_of "$B/routes/site_workers.rs")
BPR=$(code_of "$B/routes/site_proxy_routes.rs")
HTTP_T=$(cat "$T/http.conf")
HTTPS_T=$(cat "$T/https.conf")
PROXY_T=$(cat "$T/proxy.conf")
CLI_MAIN=$(code_of "$C/main.rs")
CLI_SITES=$(code_of "$C/commands/sites.rs")

echo "1. structured same-origin sub-path proxy routes"
if hasf "$NGX_SVC" 'pub fn render_proxy_routes_conf(' \
   && hasf "$NGX_SVC" 'fn is_safe_proxy_route_port(' \
   && hasf "$NGX_SVC" 'validate_socket_relpath(' \
   && hasf "$NGX_SVC" 'access_log off;' \
   && hasf "$NGX_SVC" 'error_log /dev/null;' \
   && hasf "$NGX_SVC" 'proxy_set_header Connection \"upgrade\";' \
   && hasf "$NGX_SVC" 'proxy_set_header X-Forwarded-Host \"\";' \
   && hasf "$NGX_SVC" 'Cache-Control \"no-store\" always;'; then
  ok "agent renders structured sub-path proxy routes with socket/port guards, privacy logs, WS upgrade, and X-Forwarded-Host clearing"
else
  bad "agent render_proxy_routes_conf missing required security or privacy directives"
fi

if hasf "$NGX_RT" '"/nginx/proxy-routes/{domain}"' \
   && hasf "$NGX_RT" 'async fn put_proxy_routes(' \
   && hasf "$NGX_RT" 'target.is_live()' \
   && hasf "$NGX_RT" 'restore_or_remove(&routes_file, prev_routes.as_deref())'; then
  ok "agent put_proxy_routes respects parked sites and rolls back routes + vhost on failed nginx -t"
else
  bad "agent put_proxy_routes missing parked-site guard or rollback"
fi

if hasf "$NGX_SVC" 'format!("/etc/nginx/proxy-routes/{domain}.conf")' \
   && hasf "$NGX_RT" '"/etc/nginx/proxy-routes"' \
   && hasf "$NGX_RT" 'http://unix:/var/www/{old_domain}/'; then
  ok "domain_leftovers cleans up proxy-routes and domain rename carries & rewrites Unix socket targets"
else
  bad "proxy-routes missing from domain_leftovers or domain rename rewrite"
fi

if hasf "$BMOD" '"/api/sites/{id}/proxy-routes"' \
   && hasf "$BMOD" '"/api/sites/{id}/proxy-routes/{route_id}"' \
   && hasf "$BPR" 'is_locked_down(&state.db)' \
   && hasf "$BPR" 'SITE_CALLER_PREDICATE' \
   && hasf "$BPR" 'validate_socket_relpath(' \
   && hasf "$BPR" 'is_safe_proxy_port(' \
   && hasf "$BPR" 'tx.commit()'; then
  ok "backend proxy-routes CRUD enforces lockdown, caller scope, socket/port validation, and transactional rollback"
else
  bad "backend site_proxy_routes missing route mount, authorization, validation, or tx rollback"
fi

echo "2. managed worker Unix-socket lifecycle"
if hasf "$ENV_EXEC" 'pub const UNLINK_SOCKET_ENV' \
   && hasf "$ENV_EXEC" 'fn unlink_stale_site_socket(' \
   && hasf "$ENV_EXEC" 'starts_with("/var/www/")' \
   && hasf "$ENV_EXEC" 'ends_with(".sock")' \
   && hasf "$ENV_EXEC" 'symlink_metadata(' \
   && hasf "$ENV_EXEC" 'is_socket()' \
   && hasf "$ENV_EXEC" '.env_remove(UNLINK_SOCKET_ENV)'; then
  ok "env_exec unlinks stale site-local sockets as non-root without following symlinks and strips env var"
else
  bad "env_exec missing non-root stale socket unlink guards"
fi

if hasf "$SW_SVC" 'pub fn validate_socket_relpath(' \
   && hasf "$SW_SVC" 'if spec.numprocs != 1' \
   && hasf "$SW_SVC" 'UMask=0077' \
   && hasf "$SW_SVC" 'UMask=0007' \
   && hasf "$SW_SVC" '0o2750' \
   && hasf "$SW_SVC" 'Environment=WORKER_SOCKET='; then
  ok "agent site_workers enforces numprocs=1, sets UMask=0077/0007 + 02750 dir, and exports WORKER_SOCKET"
else
  bad "agent site_workers missing socket_path validation, numprocs=1, or UMask/dir permissions"
fi

if hasf "$BSW" 'pub(crate) fn validate_socket_relpath(' \
   && hasf "$BSW" 'socket_path' \
   && hasf "$BSW" 'if body.numprocs != 1' \
   && hasf "$BSW" 'if socket_path.is_some() && numprocs != 1'; then
  ok "backend site_workers validates socket_path, enforces numprocs=1, and syncs to agent"
else
  bad "backend site_workers missing socket_path validation or numprocs=1 guard"
fi

echo "3. proxy & security header conflict fixes"
if hasf "$HTTP_T" '# DockPanel-X-Frame-Options: off' \
   && hasf "$HTTPS_T" '# DockPanel-X-Frame-Options: off' \
   && hasf "$PROXY_T" '# DockPanel-X-Frame-Options: off' \
   && hasf "$HTTPS_T" 'proxy_set_header X-Forwarded-Host "";' \
   && hasf "$PROXY_T" 'proxy_set_header X-Forwarded-Host "";'; then
  ok "nginx templates gate X-Frame-Options with deferral marker and clear untrusted X-Forwarded-Host"
else
  bad "nginx templates missing X-Frame-Options deferral marker or X-Forwarded-Host clearing"
fi

if hasf "$NGX_SVC" 'pub fn x_frame_options_in(' \
   && hasf "$NGX_SVC" '"proxy_buffering"' \
   && hasf "$NGX_SVC" '"proxy_request_buffering"' \
   && hasf "$SCAN" '# DockPanel-X-Frame-Options: off'; then
  ok "x_frame_options survives unattended re-renders, security scanner honors off deferral, and proxy_buffering is allowed"
else
  bad "missing x_frame_options_in preservation, scanner deferral, or proxy_buffering allowlist"
fi

if hasf "$BSITES" '"x_frame_options": site.x_frame_options' \
   && hasf "$BSITES" 'x_frame_options must be SAMEORIGIN, DENY, or off' \
   && hasf "$BSITES" 'None => site.csp_policy.clone()' \
   && hasf "$BSITES" 'None => site.permissions_policy.clone()'; then
  ok "backend update_security_headers validates x_frame_options and preserves omitted CSP/Permissions-Policy"
else
  bad "backend update_security_headers missing x_frame_options validation or omitted-field preservation"
fi

echo "4. persistent sidecar includes & whole-domain/prefix redirects"
if hasf "$NGX_SVC" 'pub struct SiteIncludes' \
   && hasf "$NGX_SVC" 'SiteIncludes::from_disk(domain)' \
   && hasf "$HTTP_T" 'has_proxy_routes' && hasf "$HTTP_T" 'has_redirects' && hasf "$HTTP_T" 'has_auth' \
   && hasf "$HTTPS_T" 'has_proxy_routes' && hasf "$HTTPS_T" 'has_redirects' && hasf "$HTTPS_T" 'has_auth' \
   && hasf "$PROXY_T" 'has_proxy_routes' && hasf "$PROXY_T" 'has_redirects' && hasf "$PROXY_T" 'has_auth'; then
  ok "all three nginx templates preserve proxy-routes, redirects, and auth includes across vhost re-renders"
else
  bad "nginx templates or SiteIncludes missing sidecar include preservation"
fi

if hasf "$NGX_RT" 'DOMAIN_REDIRECT_PREFIX' \
   && hasf "$NGX_RT" 'fn render_redirect_rule(' \
   && hasf "$NGX_RT" 'fn parse_redirect_rules(' \
   && hasf "$NGX_RT" '$request_uri' \
   && hasf "$BSITES" 'Invalid redirect match_type: must be exact, prefix, or domain'; then
  ok "agent and backend support exact, prefix, and ACME-safe whole-domain redirects with optional preserve_path"
else
  bad "agent or backend missing whole-domain/prefix redirect support"
fi

echo "5. configurable MemoryMax / CPUQuota on managed app services"
if hasf "$APP_SVC" 'memory_mb: u32' \
   && hasf "$APP_SVC" 'cpu_quota: u32' \
   && hasf "$APP_SVC" 'MemoryMax={memory_mb}M' \
   && hasf "$APP_SVC" 'CPUQuota={cpu_quota}%' \
   && hasf "$NGX_RT" 'config.app_memory_mb.unwrap_or(512)' \
   && hasf "$BSITES" 'App memory limit must be between 64 and 16384 MB' \
   && hasf "$BSITES" 'App CPU quota must be between 10 and 800%'; then
  ok "managed app services parameterize and validate MemoryMax (64-16384 MB) and CPUQuota (10-800%)"
else
  bad "managed app service resource limits missing validation or wiring"
fi

echo "6. migration, frontend UI & CLI parity"
if [ -f "$MIG" ] \
   && grep -qF "x_frame_options IN ('SAMEORIGIN', 'DENY', 'off')" "$MIG" \
   && grep -qF 'app_memory_mb >= 64 AND app_memory_mb <= 16384' "$MIG" \
   && grep -qF 'CREATE TABLE IF NOT EXISTS site_proxy_routes' "$MIG" \
   && grep -qF 'ADD COLUMN IF NOT EXISTS socket_path TEXT' "$MIG"; then
  ok "SQL migration defines checked columns for x_frame_options, app limits, worker socket_path, and site_proxy_routes"
else
  bad "SQL migration missing expected Phase 4 schema or CHECK constraints"
fi

if [ -f "$F/components/SiteProxyRoutesCard.tsx" ] \
   && grep -qF 'SiteProxyRoutesCard' "$F/pages/SiteDetail.tsx" \
   && grep -qF 'x_frame_options' "$F/pages/SiteDetail.tsx" \
   && grep -qF 'redirectPreservePath' "$F/pages/SiteDetail.tsx" \
   && grep -qF 'app_memory_mb' "$F/components/SiteAppCard.tsx" \
   && grep -qF 'socket_path' "$F/components/SiteWorkersCard.tsx"; then
  ok "frontend exposes sub-path proxy routes, X-Frame-Options, domain/prefix redirects, app limits, and worker socket_path"
else
  bad "frontend missing Phase 4 controls"
fi

if hasf "$CLI_MAIN" 'enum SiteProxyRoutesCmd' \
   && hasf "$CLI_MAIN" 'enum SiteRedirectsCmd' \
   && hasf "$CLI_MAIN" 'x_frame_options' \
   && hasf "$CLI_MAIN" 'socket_path' \
   && hasf "$CLI_SITES" 'cmd_sites_proxy_routes_set' \
   && hasf "$CLI_SITES" 'cmd_sites_redirects_add'; then
  ok "CLI exposes app limits, x-frame-options, worker socket-path, proxy-routes, and redirects subcommands"
else
  bad "CLI missing Phase 4 subcommands or flags"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
