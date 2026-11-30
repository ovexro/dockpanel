#!/usr/bin/env bash
# Regression pins for PR 4a — Compose, SSL, and WireGuard edge cases:
#
#   §1  Bug #11 — WireGuard one-click template needs NET_ADMIN,
#       net.ipv4.conf.all.src_valid_mark=1, and 0.0.0.0 UDP bind (Nginx cannot
#       proxy UDP), while NEVER granting SYS_MODULE and keeping TCP templates
#       on 127.0.0.1 with the minimal capability set.
#   §2  Bug #13 — `POST /ssl/{domain}/renew` with `runtime: None` upgrades a
#       plain-HTTP proxy vhost (no `ssl_certificate`) via `enable_ssl_for_site`,
#       and all three vhost-inspecting routes (`upload_cert`, `renew`,
#       `provision_dns01`) share one `extract_proxy_port` + `vhost_paths` helper
#       instead of fragile `.split(':').last()` inline parsers.
#   §3  Bug #14 — ACME provisioning serialises per-domain via the `acme:` lock
#       namespace (avoiding deadlock with `lock_site(domain)`), reuses an
#       existing valid >=30d cert on non-renewal/non-forced HTTP-01 calls,
#       cleans up ONLY its own tracked HTTP-01 challenge files via
#       `ChallengeFileGuard` (never wiping `.well-known/acme-challenge/` via
#       `read_dir`), and backend auto-SSL checks `SELECT ssl_enabled FROM sites
#       WHERE id = $1` after each backoff sleep to exit early if SSL is already
#       enabled or the site was deleted.
#   §4  Bug #15 — Compose `parse_compose` unescapes `$$` -> `$` in both map and
#       list env forms, records YAML null / bare `- KEY` entries in
#       `unvalued_env_vars` (never emitting `"Null"` or reading host env),
#       rejects non-scalar env values instead of `format!("{v:?}")`, and
#       `compose_validate` warns when `unvalued_env_vars` is non-empty.
#
# Pure source analysis + negative controls; no box, no network, no build.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Strip comments and #[cfg(test)] modules (never pipes into grep -q).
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

hasF()  { grep -qF -- "$2" <<<"$1"; }
hasE()  { grep -qE -- "$2" <<<"$1"; }
cntF()  { local n; n=$(grep -cF -- "$2" <<<"$1" || true); printf '%s' "${n:-0}"; }

DOCKER_APPS=panel/agent/src/services/docker_apps.rs
SSL_ROUTE=panel/agent/src/routes/ssl.rs
SSL_SVC=panel/agent/src/services/ssl.rs
SITES_BE=panel/backend/src/routes/sites.rs
COMPOSE_SVC=panel/agent/src/services/compose.rs
APPS_ROUTE=panel/agent/src/routes/docker_apps.rs

for f in "$DOCKER_APPS" "$SSL_ROUTE" "$SSL_SVC" "$SITES_BE" "$COMPOSE_SVC" "$APPS_ROUTE"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done

C_DA=$(code_of "$DOCKER_APPS")
C_SR=$(code_of "$SSL_ROUTE")
C_SS=$(code_of "$SSL_SVC")
C_SB=$(code_of "$SITES_BE")
C_CS=$(code_of "$COMPOSE_SVC")
C_AR=$(code_of "$APPS_ROUTE")

echo "── §1 Bug #11: WireGuard template caps, sysctls, and UDP bind ──"

check_bug11_caps() {
  local src="$1"
  hasF "$src" 'static TEMPLATE_EXTRA_CAPS' \
    && hasF "$src" '"wireguard", &["NET_ADMIN"]' \
    && ! hasF "$src" 'SYS_MODULE'
}

check_bug11_udp_bind() {
  local src="$1"
  local deploy_fn bind_fn
  deploy_fn=$(fnbody "$src" 'pub async fn deploy_app(')
  bind_fn=$(fnbody "$src" 'fn template_bind_host_ip(')
  hasF "$bind_fn" 'ends_with("/udp")' \
    && hasF "$bind_fn" '"0.0.0.0"' \
    && hasF "$bind_fn" '"127.0.0.1"' \
    && hasF "$deploy_fn" 'template_bind_host_ip(template.container_port)' \
    && hasF "$deploy_fn" 'template_cap_add(template.id)' \
    && hasF "$deploy_fn" 'template_sysctls(template.id)'
}

if check_bug11_caps "$C_DA"; then
  ok "1.1 TEMPLATE_EXTRA_CAPS grants NET_ADMIN to wireguard and never grants SYS_MODULE"
else
  bad "1.1 WireGuard extra caps missing NET_ADMIN or dangerously grants SYS_MODULE"
fi

if hasF "$C_DA" 'static TEMPLATE_SYSCTLS' && hasF "$C_DA" 'net.ipv4.conf.all.src_valid_mark'; then
  ok "1.2 TEMPLATE_SYSCTLS configures net.ipv4.conf.all.src_valid_mark=1 for wireguard"
else
  bad "1.2 TEMPLATE_SYSCTLS missing net.ipv4.conf.all.src_valid_mark"
fi

if check_bug11_udp_bind "$C_DA"; then
  ok "1.3 deploy_app wires template_bind_host_ip (/udp -> 0.0.0.0, TCP -> 127.0.0.1), template_cap_add, and template_sysctls"
else
  bad "1.3 deploy_app does not wire template UDP bind / caps / sysctls helpers"
fi

# Negative controls for §1
MUT_WG_SYSMOD="$TMP/docker_apps_sysmod.rs"
sed 's/"NET_ADMIN"/"NET_ADMIN", "SYS_MODULE"/' "$DOCKER_APPS" > "$MUT_WG_SYSMOD"
if ! check_bug11_caps "$(code_of "$MUT_WG_SYSMOD")"; then
  ok "1.4 negative control: granting SYS_MODULE fails §1 detector"
else
  bad "1.4 negative control failed: detector accepted SYS_MODULE"
fi

MUT_WG_LOOPBACK="$TMP/docker_apps_loopback.rs"
sed 's/template_bind_host_ip(template.container_port)/"127.0.0.1"/' "$DOCKER_APPS" > "$MUT_WG_LOOPBACK"
if ! check_bug11_udp_bind "$(code_of "$MUT_WG_LOOPBACK")"; then
  ok "1.5 negative control: hardcoding 127.0.0.1 in deploy_app fails §1 detector"
else
  bad "1.5 negative control failed: detector accepted hardcoded 127.0.0.1"
fi

echo
echo "── §2 Bug #13: renew-ssl plain-HTTP proxy upgrade & shared extract_proxy_port ──"

check_bug13() {
  local src="$1"
  local ep_fn renew_fn ep_calls cfg_calls
  ep_fn=$(fnbody "$src" 'fn extract_proxy_port(')
  renew_fn=$(fnbody "$src" 'async fn renew(')
  ep_calls=$(cntF "$src" 'extract_proxy_port')
  cfg_calls=$(cntF "$src" 'minimal_ssl_site_config')
  hasF "$ep_fn" '127.0.0.1:' \
    && hasF "$ep_fn" 'localhost:' \
    && [ "$ep_calls" -ge 3 ] \
    && [ "$cfg_calls" -ge 5 ] \
    && ! hasF "$src" "split(':').last()" \
    && hasF "$renew_fn" 'read_existing_vhost(&domain)' \
    && hasF "$renew_fn" 'vhost_has_ssl_certificate' \
    && hasF "$renew_fn" 'minimal_ssl_site_config("proxy", Some(port))'
}

if check_bug13 "$C_SR"; then
  ok "2.1 extract_proxy_port shared across upload_cert, renew, and provision_dns01 (fragile split(':').last() removed)"
else
  bad "2.1 extract_proxy_port / renew plain-HTTP proxy upgrade invariant failed"
fi

RENEW_BODY=$(fnbody "$C_SR" 'async fn renew(')
if [ "$(cntF "$RENEW_BODY" 'enable_ssl_for_site(')" -eq 2 ]; then
  ok "2.2 renew enables SSL both when runtime is Some and when upgrading a plain-HTTP proxy vhost under None"
else
  bad "2.2 expected 2 enable_ssl_for_site calls in renew, found $(cntF "$RENEW_BODY" 'enable_ssl_for_site(')"
fi

if hasF "$C_SR" 'nginx::vhost_paths(domain)' && [ "$(cntF "$C_SR" 'read_existing_vhost(')" -ge 4 ]; then
  ok "2.3 vhost lookups go through shared read_existing_vhost (nginx::vhost_paths) across upload_cert, renew, and provision_dns01"
else
  bad "2.3 vhost lookups do not consistently use shared read_existing_vhost / nginx::vhost_paths"
fi

# Negative control for §2
MUT_SR="$TMP/routes_ssl_mut.rs"
sed 's/extract_proxy_port(vhost)/vhost.lines().find(|l| l.contains("proxy_pass")).and_then(|l| l.split('\'':'\'').last()).and_then(|s| s.parse().ok())/' "$SSL_ROUTE" > "$MUT_SR"
if ! check_bug13 "$(code_of "$MUT_SR")"; then
  ok "2.4 negative control: restoring inline split(':').last() fails §2 detector"
else
  bad "2.4 negative control failed: detector accepted inline split(':').last()"
fi

echo
echo "── §3 Bug #14: ACME per-domain mutex, cert reuse, scoped challenge cleanup & backend early-exit ──"

check_bug14_agent() {
  local src="$1"
  local prov_fn dns_fn reuse_fn lock_cnt
  prov_fn=$(fnbody "$src" 'pub async fn provision_cert(')
  dns_fn=$(fnbody "$src" 'pub async fn provision_cert_dns01(')
  reuse_fn=$(fnbody "$src" 'fn may_reuse_existing_cert(')
  lock_cnt=$(cntF "$src" 'lock_site(&format!("acme:{}", normalise_dns_name(domain)))')
  [ "$lock_cnt" -eq 2 ] \
    && ! hasF "$prov_fn" 'lock_site(domain)' \
    && ! hasF "$dns_fn" 'lock_site(domain)' \
    && hasF "$reuse_fn" 'o.profile' \
    && hasF "$prov_fn" 'may_reuse_existing_cert(opts)' \
    && hasF "$prov_fn" 'reusable_existing_cert_in(' \
    && hasF "$prov_fn" 'ChallengeFileGuard::new()' \
    && hasF "$prov_fn" 'challenge_guard.track(' \
    && hasF "$prov_fn" 'challenge_guard.cleanup_now().await' \
    && ! hasF "$prov_fn" 'read_dir(&challenge_dir)'
}

check_bug14_backend() {
  local src="$1"
  hasF "$src" 'SELECT ssl_enabled FROM sites WHERE id = $1' \
    && hasF "$src" 'Ok(Some((true,)))' \
    && hasF "$src" 'Ok(None)'
}

if check_bug14_agent "$C_SS"; then
  ok "3.1 provision_cert and provision_cert_dns01 take acme: per-domain lock, reuse valid >=30d certs, and clean up only tracked challenge tokens"
else
  bad "3.1 agent ACME mutex / reuse / scoped challenge cleanup invariant failed"
fi

if hasF "$C_SS" 'impl Drop for ChallengeFileGuard'; then
  ok "3.2 ChallengeFileGuard implements Drop so early error paths clean up tracked tokens"
else
  bad "3.2 ChallengeFileGuard missing Drop impl"
fi

if check_bug14_backend "$C_SB"; then
  ok "3.3 backend auto-SSL retry loop checks SELECT ssl_enabled FROM sites WHERE id = \$1 and exits early when enabled or deleted"
else
  bad "3.3 backend auto-SSL retry loop missing early-exit check"
fi

# Negative controls for §3
MUT_SS_WIPE="$TMP/services_ssl_wipe.rs"
sed 's/challenge_guard.cleanup_now().await;/if let Ok(mut e) = tokio::fs::read_dir(\&challenge_dir).await { let _ = e; }/' "$SSL_SVC" > "$MUT_SS_WIPE"
if ! check_bug14_agent "$(code_of "$MUT_SS_WIPE")"; then
  ok "3.4 negative control: restoring global read_dir(&challenge_dir) wipe fails §3 detector"
else
  bad "3.4 negative control failed: detector accepted global challenge dir wipe"
fi

MUT_SS_LOCK="$TMP/services_ssl_lock.rs"
sed 's/lock_site(&format!("acme:{}", normalise_dns_name(domain)))/lock_site(domain)/' "$SSL_SVC" > "$MUT_SS_LOCK"
if ! check_bug14_agent "$(code_of "$MUT_SS_LOCK")"; then
  ok "3.5 negative control: using bare lock_site(domain) fails §3 detector"
else
  bad "3.5 negative control failed: detector accepted deadlocking bare lock_site(domain)"
fi

MUT_SB="$TMP/sites_no_early_exit.rs"
sed 's/SELECT ssl_enabled FROM sites WHERE id = \$1/SELECT 1/' "$SITES_BE" > "$MUT_SB"
if ! check_bug14_backend "$(code_of "$MUT_SB")"; then
  ok "3.6 negative control: removing backend ssl_enabled early-exit fails §3 detector"
else
  bad "3.6 negative control failed: detector accepted missing backend early-exit"
fi

echo
echo "── §4 Bug #15: Compose \$\$ unescaping & null/bare env handling ──"

check_bug15_compose() {
  local src="$1"
  local parse_fn unesc_cnt
  parse_fn=$(fnbody "$src" 'pub fn parse_compose(')
  unesc_cnt=$(cntF "$parse_fn" 'unescape_compose_dollar(')
  hasF "$src" 'pub fn unescape_compose_dollar(' \
    && [ "$unesc_cnt" -ge 2 ] \
    && hasF "$src" 'pub unvalued_env_vars: Vec<String>' \
    && hasF "$parse_fn" 'serde_yaml_ng::Value::Null' \
    && hasF "$parse_fn" 'unvalued_env_vars.push(' \
    && hasF "$parse_fn" 'serde_yaml_ng::Value::Mapping(_)' \
    && ! hasF "$parse_fn" 'format!("{v:?}")'
}

if check_bug15_compose "$C_CS"; then
  ok "4.1 parse_compose unescapes \$\$ in map and list env forms, tracks null/bare keys in unvalued_env_vars, and rejects non-scalars"
else
  bad "4.1 compose env unescaping / null / non-scalar invariant failed"
fi

CV_BODY=$(fnbody "$C_AR" 'async fn compose_validate(')
if hasF "$CV_BODY" 'svc.unvalued_env_vars.is_empty()'; then
  ok "4.2 compose_validate warns operators about bare/null environment variables"
else
  bad "4.2 compose_validate does not warn about svc.unvalued_env_vars"
fi

# Negative controls for §4
MUT_CS_DBG="$TMP/compose_debug.rs"
sed 's/unvalued_env_vars.push(k.clone());/environment.insert(k.clone(), format!("{v:?}"));/' "$COMPOSE_SVC" > "$MUT_CS_DBG"
if ! check_bug15_compose "$(code_of "$MUT_CS_DBG")"; then
  ok "4.3 negative control: restoring format!(\"{v:?}\") for null env fails §4 detector"
else
  bad "4.3 negative control failed: detector accepted Debug-formatted null env"
fi

MUT_CS_DOLLAR="$TMP/compose_nodollar.rs"
sed 's/unescape_compose_dollar(s)/s.clone()/' "$COMPOSE_SVC" > "$MUT_CS_DOLLAR"
if ! check_bug15_compose "$(code_of "$MUT_CS_DOLLAR")"; then
  ok "4.4 negative control: dropping unescape_compose_dollar in map env fails §4 detector"
else
  bad "4.4 negative control failed: detector accepted unescaped map env"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
