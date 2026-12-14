#!/usr/bin/env bash
#
# Regression pin: the WebP / AVIF buttons install a missing encoder through the package helper,
# not through a bare `apt-get` inside the agent's sandbox.
#
# WHAT WAS WRONG. optimize_images ran `sh -c "apt-get install -y webp"` with safe_command, i.e.
# inside ProtectSystem=strict. Reproduced with the same properties on a real box: exit 100,
# "Could not open file /var/cache/apt/archives/partial/...: Read-only file system", nothing
# installed. So on a server without cwebp/avifenc the buttons could never work, and on the RHEL
# family there is no apt-get at all. services::pkg::install leaves the sandbox, takes the package
# lock and translates names; the two RPM names (libwebp-tools, libavif-tools) are added there.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

NGX=panel/agent/src/routes/nginx.rs
PKG=panel/agent/src/services/pkg.rs
for f in "$NGX" "$PKG"; do
  [ -f "$f" ] || { bad "MISSING SUBJECT FILE: $f"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }
done

# Body of optimize_images only (to its closing brace at column 0), comments stripped.
OF=$(awk '/^async fn optimize_images\(/{f=1} f{print} f&&/^}/{exit}' "$NGX" | sed 's://.*$::' | tr -d ' \t\n')
[ -n "$OF" ] || { bad "optimize_images not found"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }

chk() { # <haystack> <needle> <want: has|hasnt> <label>
  case "$1" in
    *"$2"*) [ "$3" = has ] && ok "$4" || bad "$4" ;;
    *)      [ "$3" = has ] && bad "$4" || ok "$4" ;;
  esac
}

echo "optimize_images"
chk "$OF" 'crate::services::pkg::install(&[pkg])' has  "the encoder is installed through the package helper"
chk "$OF" 'apt-get'                               hasnt "no bare apt-get inside the sandboxed agent"
chk "$OF" 'DEBIAN_FRONTEND'                       hasnt "no hand-rolled package-manager environment"
chk "$OF" 'installing'                            has   "a failed install says why instead of a bare 'not available'"

echo "pkg.rs names"
RF=$(sed 's://.*$::' "$PKG" | tr -d ' \t\n')
chk "$RF" '"webp"=>"libwebp-tools"'       has "webp maps to libwebp-tools on the RHEL family"
chk "$RF" '"libavif-bin"=>"libavif-tools"' has "libavif-bin maps to libavif-tools on the RHEL family"
chk "$RF" 'assert_eq!(rpm_name("webp"),"libwebp-tools")' has "the mapping has a unit test"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
