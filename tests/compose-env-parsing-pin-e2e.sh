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

# Regression pins: Compose $$ unescaping, null/bare env var tracking, and non-scalar rejection
# Pure source analysis + negative controls; no box, no network, no build.

COMPOSE_SVC=panel/agent/src/services/compose.rs
APPS_ROUTE=panel/agent/src/routes/docker_apps.rs
for f in "$COMPOSE_SVC" "$APPS_ROUTE"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done
C_CS=$(code_of "$COMPOSE_SVC")
C_AR=$(code_of "$APPS_ROUTE")

echo "── Compose \$\$ unescaping & null/bare env handling ──"

check_compose_env() {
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

if check_compose_env "$C_CS"; then
  ok "1.1 parse_compose unescapes \$\$ in map and list env forms, tracks null/bare keys in unvalued_env_vars, and rejects non-scalars"
else
  bad "1.1 compose env unescaping / null / non-scalar invariant failed"
fi

CV_BODY=$(fnbody "$C_AR" 'async fn compose_validate(')
if hasF "$CV_BODY" 'svc.unvalued_env_vars.is_empty()'; then
  ok "1.2 compose_validate warns operators about bare/null environment variables"
else
  bad "1.2 compose_validate does not warn about svc.unvalued_env_vars"
fi

MUT_CS_DBG="$TMP/compose_debug.rs"
sed 's/unvalued_env_vars.push(k.clone());/environment.insert(k.clone(), format!("{v:?}"));/' "$COMPOSE_SVC" > "$MUT_CS_DBG"
if ! check_compose_env "$(code_of "$MUT_CS_DBG")"; then
  ok "1.3 negative control: restoring format!(\"{v:?}\") for null env fails detector"
else
  bad "1.3 negative control failed: detector accepted Debug-formatted null env"
fi

MUT_CS_DOLLAR="$TMP/compose_nodollar.rs"
sed 's/unescape_compose_dollar(s)/s.clone()/' "$COMPOSE_SVC" > "$MUT_CS_DOLLAR"
if ! check_compose_env "$(code_of "$MUT_CS_DOLLAR")"; then
  ok "1.4 negative control: dropping unescape_compose_dollar in map env fails detector"
else
  bad "1.4 negative control failed: detector accepted unescaped map env"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
