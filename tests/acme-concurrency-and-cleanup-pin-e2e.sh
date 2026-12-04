#!/usr/bin/env bash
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

# Regression pins: ACME per-domain mutex, ACME-only cert reuse (never self-signed),
# scoped HTTP-01 challenge cleanup, and backend auto-SSL early-exit.
# Pure source analysis + negative controls; no box, no network, no build.

SSL_SVC=panel/agent/src/services/ssl.rs
SITES_BE=panel/backend/src/routes/sites.rs
for f in "$SSL_SVC" "$SITES_BE"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done
C_SS=$(code_of "$SSL_SVC")
C_SB=$(code_of "$SITES_BE")

echo "── ACME per-domain mutex, cert reuse, scoped challenge cleanup & backend early-exit ──"

check_acme_agent() {
  local src="$1"
  local prov_fn dns_fn reuse_fn reusable_fn lock_cnt
  prov_fn=$(fnbody "$src" 'pub async fn provision_cert(')
  dns_fn=$(fnbody "$src" 'pub async fn provision_cert_dns01(')
  reuse_fn=$(fnbody "$src" 'fn may_reuse_existing_cert(')
  reusable_fn=$(fnbody "$src" 'async fn reusable_existing_cert_in(')
  lock_cnt=$(cntF "$src" 'lock_site(&format!("acme:{}", normalise_dns_name(domain)))')
  [ "$lock_cnt" -eq 2 ] \
    && ! hasF "$prov_fn" 'lock_site(domain)' \
    && ! hasF "$dns_fn" 'lock_site(domain)' \
    && hasF "$reuse_fn" 'o.profile' \
    && hasF "$reusable_fn" 'is_self_signed_leaf(&pem)' \
    && hasF "$reusable_fn" 'is_reusable_acme_issuer(domain, &meta.issuer)' \
    && hasF "$reusable_fn" 'key_matches_cert(&pem, &key_pem)' \
    && hasF "$prov_fn" 'may_reuse_existing_cert(opts)' \
    && hasF "$prov_fn" 'reusable_existing_cert_in(' \
    && hasF "$prov_fn" 'ChallengeFileGuard::new()' \
    && hasF "$prov_fn" 'challenge_guard.track(' \
    && hasF "$prov_fn" 'challenge_guard.cleanup_now().await' \
    && ! hasF "$prov_fn" 'read_dir(&challenge_dir)'
}

check_acme_backend() {
  local src="$1"
  hasF "$src" 'SELECT ssl_enabled FROM sites WHERE id = $1' \
    && hasF "$src" 'Ok(Some((true,)))' \
    && hasF "$src" 'Ok(None)'
}

if check_acme_agent "$C_SS"; then
  ok "1.1 provision_cert and provision_cert_dns01 take acme: per-domain lock, reuse only non-self-signed ACME certs, and clean up only tracked challenge tokens"
else
  bad "1.1 agent ACME mutex / reuse / scoped challenge cleanup invariant failed"
fi

if hasF "$C_SS" 'impl Drop for ChallengeFileGuard'; then
  ok "1.2 ChallengeFileGuard implements Drop so early error paths clean up tracked tokens"
else
  bad "1.2 ChallengeFileGuard missing Drop impl"
fi

if hasF "$C_SS" 'cert.issuer() == cert.subject()' && hasF "$(fnbody "$C_SS" 'fn is_reusable_acme_issuer(')" 'foreign_issuer_of('; then
  ok "1.3 is_self_signed_leaf checks issuer == subject and is_reusable_acme_issuer delegates to foreign_issuer_of"
else
  bad "1.3 self-signed check or is_reusable_acme_issuer helper missing"
fi

if check_acme_backend "$C_SB"; then
  ok "1.4 backend auto-SSL retry loop checks SELECT ssl_enabled FROM sites WHERE id = \$1 and exits early when enabled or deleted"
else
  bad "1.4 backend auto-SSL retry loop missing early-exit check"
fi

# Negative controls
MUT_SS_WIPE="$TMP/services_ssl_wipe.rs"
sed 's/challenge_guard.cleanup_now().await;/if let Ok(mut e) = tokio::fs::read_dir(\&challenge_dir).await { let _ = e; }/' "$SSL_SVC" > "$MUT_SS_WIPE"
if ! check_acme_agent "$(code_of "$MUT_SS_WIPE")"; then
  ok "1.5 negative control: restoring global read_dir(&challenge_dir) wipe fails detector"
else
  bad "1.5 negative control failed: detector accepted global challenge dir wipe"
fi

MUT_SS_LOCK="$TMP/services_ssl_lock.rs"
sed 's/lock_site(&format!("acme:{}", normalise_dns_name(domain)))/lock_site(domain)/' "$SSL_SVC" > "$MUT_SS_LOCK"
if ! check_acme_agent "$(code_of "$MUT_SS_LOCK")"; then
  ok "1.6 negative control: using bare lock_site(domain) fails detector"
else
  bad "1.6 negative control failed: detector accepted deadlocking bare lock_site(domain)"
fi

MUT_SS_SELF="$TMP/services_ssl_self.rs"
sed 's/if is_self_signed_leaf(&pem) || !is_reusable_acme_issuer(domain, &meta.issuer)/if false/' "$SSL_SVC" > "$MUT_SS_SELF"
if ! check_acme_agent "$(code_of "$MUT_SS_SELF")"; then
  ok "1.7 negative control: removing self-signed / ACME issuer check from reusable_existing_cert_in fails detector"
else
  bad "1.7 negative control failed: detector accepted unguarded cert reuse"
fi

MUT_SS_KEY="$TMP/services_ssl_nokeymatch.rs"
sed 's/if key_matches_cert(&pem, &key_pem).is_err()/if false/' "$SSL_SVC" > "$MUT_SS_KEY"
if ! check_acme_agent "$(code_of "$MUT_SS_KEY")"; then
  ok "1.8 negative control: removing key_matches_cert check from reusable_existing_cert_in fails detector"
else
  bad "1.8 negative control failed: detector accepted reuse without key_matches_cert"
fi

MUT_SB="$TMP/sites_no_early_exit.rs"
sed 's/SELECT ssl_enabled FROM sites WHERE id = \$1/SELECT 1/' "$SITES_BE" > "$MUT_SB"
if ! check_acme_backend "$(code_of "$MUT_SB")"; then
  ok "1.9 negative control: removing backend ssl_enabled early-exit fails detector"
else
  bad "1.9 negative control failed: detector accepted missing backend early-exit"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
