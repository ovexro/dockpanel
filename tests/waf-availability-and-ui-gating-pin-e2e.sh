#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

code_of() {
  awk '
    in_test == 1 {
      if ($0 ~ /^}$/) { in_test = 0 }
      next
    }
    held == 1 {
      if ($0 ~ /^mod /) { in_test = 1; held = 0; next }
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

PKG=panel/agent/src/services/pkg.rs
SI=panel/agent/src/routes/service_installer.rs
SITES=panel/backend/src/routes/sites.rs
MOD=panel/backend/src/routes/mod.rs
SETTINGS=panel/frontend/src/pages/Settings.tsx
DETAIL=panel/frontend/src/pages/SiteDetail.tsx

for f in "$PKG" "$SI" "$SITES" "$MOD" "$SETTINGS" "$DETAIL"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done

C_PKG=$(code_of "$PKG")
C_SI=$(code_of "$SI")
C_SITES=$(code_of "$SITES")
C_MOD=$(code_of "$MOD")
C_SETTINGS=$(code_of "$SETTINGS")
C_DETAIL=$(code_of "$DETAIL")

echo "── WAF tri-state availability probe & UI gating pins ──"

check_pkg_tristate() {
  local src="$1"
  local apt_fn dnf_fn chk_fn
  apt_fn=$(fnbody "$src" 'pub(crate) fn parse_apt_policy_availability(')
  dnf_fn=$(fnbody "$src" 'pub(crate) fn parse_dnf_repoquery_availability(')
  chk_fn=$(fnbody "$src" 'pub async fn check_availability(')
  hasF "$src" 'pub enum PackageAvailability' \
    && hasF "$apt_fn" 'if apt_lists_populated' \
    && hasF "$apt_fn" 'PackageAvailability::Unknown' \
    && hasF "$dnf_fn" 'failed to download metadata' \
    && hasF "$dnf_fn" 'PackageAvailability::Unknown' \
    && hasF "$chk_fn" 'dnf_query(' && hasF "$chk_fn" 'tokio::time::timeout('
}

check_agent_waf_avail() {
  local src="$1"
  local status_fn probe_fn cache_fn inst_fn reason_fn
  status_fn=$(fnbody "$src" 'async fn install_status(')
  probe_fn=$(fnbody "$src" 'async fn probe_waf_availability(')
  cache_fn=$(fnbody "$src" 'async fn waf_availability_cached(')
  inst_fn=$(fnbody "$src" 'async fn install_waf(')
  reason_fn=$(fnbody "$src" 'fn waf_unavailable_reason_for(')
  hasF "$status_fn" 'waf_availability_cached(waf_installed)' \
    && hasF "$status_fn" '"availability": waf_availability_label' \
    && hasF "$probe_fn" 'pkg::check_availability("libnginx-mod-http-modsecurity"' \
    && hasF "$probe_fn" 'pkg::epel_repo_present()' \
    && hasF "$cache_fn" 'WAF_STATUS_PROBE_TIMEOUT' \
    && hasF "$cache_fn" 'WAF_AVAIL_CACHE_TTL' \
    && hasF "$inst_fn" 'PackageAvailability::NotAvailable' \
    && hasF "$inst_fn" 'StatusCode::NOT_IMPLEMENTED' \
    && hasF "$reason_fn" 'EPEL'
}

check_backend_waf_status() {
  local sites_src="$1" mod_src="$2"
  local fn_src
  fn_src=$(fnbody "$sites_src" 'pub async fn waf_status(')
  hasF "$mod_src" '.route("/api/sites/{id}/waf", get(sites::waf_status).put(sites::toggle_waf))' \
    && hasF "$fn_src" 'SITE_FOR_CALLER_ALL' \
    && hasF "$fn_src" 'agent_for_site_server(' \
    && hasF "$fn_src" '/services/install-status' \
    && hasF "$fn_src" '"availability": availability'
}

check_settings_unavailable_badge() {
  local src="$1"
  hasF "$src" 'svc.id === "waf" && status?.waf?.available === false' \
    && hasF "$src" 'Unavailable'
}

check_site_detail_waf_gate() {
  local src="$1"
  hasF "$src" '`/sites/${id}/waf`' \
    && hasF "$src" 'disabled={wafToggling || (!site.waf_enabled && wafHostStatus !== null && !wafHostStatus.installed)}' \
    && hasF "$src" 'wafHostStatus.available === false' \
    && hasF "$src" 'wafStatusError'
}

if check_pkg_tristate "$C_PKG"; then
  ok "pkg.rs provides tri-state PackageAvailability distinguishing metadata errors and empty apt lists as Unknown"
else
  bad "pkg.rs missing tri-state PackageAvailability or error/empty-list handling"
fi

MUT=$(sed 's/if apt_lists_populated {/if true {/g' <<<"$C_PKG")
if ! check_pkg_tristate "$MUT"; then
  ok "negative control: dropping empty apt-lists guard triggers tri-state detector"
else
  bad "negative control failed: tri-state detector missed dropped apt-lists guard"
fi

if check_agent_waf_avail "$C_SI"; then
  ok "service_installer.rs caches short-timeout WAF probe, mentions EPEL on RPM, and refuses with 501 only on NotAvailable"
else
  bad "service_installer.rs missing cached tri-state probe, EPEL note, or NotAvailable 501 guard"
fi

MUT=$(sed 's/WAF_STATUS_PROBE_TIMEOUT/Duration::from_secs(999)/g' <<<"$C_SI")
if ! check_agent_waf_avail "$MUT"; then
  ok "negative control: dropping short probe timeout triggers agent WAF detector"
else
  bad "negative control failed: agent WAF detector missed dropped short timeout"
fi

if check_backend_waf_status "$C_SITES" "$C_MOD"; then
  ok "backend exposes owner-scoped tri-state GET /api/sites/{id}/waf resolving the site's host agent"
else
  bad "backend missing owner-scoped tri-state GET /api/sites/{id}/waf"
fi

MUT=$(sed 's/SITE_FOR_CALLER_ALL/UNSCOPED_QUERY/g' <<<"$C_SITES")
if ! check_backend_waf_status "$MUT" "$C_MOD"; then
  ok "negative control: dropping SITE_FOR_CALLER_ALL triggers backend WAF status detector"
else
  bad "negative control failed: backend detector missed dropped ownership scope"
fi

if check_settings_unavailable_badge "$C_SETTINGS"; then
  ok "Settings -> Services shows Unavailable badge only on confirmed waf.available === false"
else
  bad "Settings -> Services missing strict waf.available === false check"
fi

MUT=$(sed 's/status?\.waf?\.available === false/false/g' <<<"$C_SETTINGS")
if ! check_settings_unavailable_badge "$MUT"; then
  ok "negative control: dropping waf.available === false check triggers Settings detector"
else
  bad "negative control failed: Settings detector missed dropped waf.available check"
fi

if check_site_detail_waf_gate "$C_DETAIL"; then
  ok "SiteDetail disables Enable WAF only on confirmed uninstalled status and keeps button active on loading/error"
else
  bad "SiteDetail missing confirmed-status gate or error fallback"
fi

MUT=$(sed 's/wafHostStatus !== null && !wafHostStatus\.installed/!wafHostStatus/g' <<<"$C_DETAIL")
if ! check_site_detail_waf_gate "$MUT"; then
  ok "negative control: disabling while wafHostStatus is null triggers SiteDetail detector"
else
  bad "negative control failed: SiteDetail detector missed null-disable regression"
fi

NGX=panel/agent/src/routes/nginx.rs
RULES=panel/agent/src/services/waf_rules.rs
C_RULES=""; [ -f "$RULES" ] && C_RULES=$(code_of "$RULES")
IS_INSTALLED=$(fnbody "$(code_of "$PKG")" "pub async fn is_installed(package: &str)")
INSTALL_WAF=$(fnbody "$(code_of "$SI")" "async fn install_waf()")
WAF_CONFIGURE=$(fnbody "$(code_of "$NGX")" "async fn waf_configure(")

if hasF "$IS_INSTALLED" '${db:Status-Status}' && ! hasF "$IS_INSTALLED" 'contains("ii")'; then
  ok "a held package is still installed: is_installed reads the package state, not the dpkg -l flags (#206)"
else
  bad "is_installed does not read the dpkg package state, so a held package reads as missing (#206)"
fi

if hasF "$C_RULES" '"/etc/modsecurity/dockpanel-crs"' && hasF "$C_RULES" 'dir.join("rules")'; then
  ok "the rule set lives in DockPanel's own directory and needs its rules, not just crs-setup.conf (#204)"
else
  bad "the rule set shares the distro package's directory or accepts a setup file alone (#204)"
fi

if hasF "$INSTALL_WAF" 'waf_rules::ensure()' && hasF "$WAF_CONFIGURE" 'waf_rules::ensure()'; then
  ok "install and per-site configure both get the rules from waf_rules::ensure (#204)"
else
  bad "install or per-site configure does not go through waf_rules::ensure (#204)"
fi

if hasF "$WAF_CONFIGURE" 'waf_rules::BODY_PARSERS' && hasF "$C_RULES" 'ctl:requestBodyProcessor=JSON' && hasF "$C_RULES" 'ctl:requestBodyProcessor=XML'; then
  ok "per-site configs make ModSecurity parse JSON and XML request bodies"
else
  bad "per-site configs leave JSON and XML request bodies uninspected"
fi

printf '\nResults: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
