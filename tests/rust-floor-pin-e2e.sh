#!/usr/bin/env bash
# Regression pin: the agent's sysinfo 0.40 needs rustc 1.95+. A source install/update
# on an older Rust must refuse BEFORE building, with the reason, instead of dying
# mid-build. The places that state the floor must agree: the sysinfo pin in
# panel/agent/Cargo.toml, the two scripts, CONTRIBUTING.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()   { printf '\033[32m✓\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '\033[31m✗\033[0m %s — %s\n' "$1" "$2"; FAIL=$((FAIL+1)); }
G=/usr/bin/grep

$G -q '^sysinfo = "0.40"' panel/agent/Cargo.toml \
  && ok "agent pins sysinfo 0.40 (the crate that sets the floor)" || bad "Cargo.toml" "sysinfo pin changed: re-derive the Rust floor"
$G -q 'Rust 1.95+' CONTRIBUTING.md \
  && ok "CONTRIBUTING states the floor" || bad "CONTRIBUTING" "does not say 1.95+"
for f in scripts/setup.sh scripts/update.sh; do
  $G -qF "'1.95.0\\n%s\\n'" "$f" && ok "$f carries the version test" || bad "$f" "version test missing"
done

# setup.sh: the refusal sits in build_binaries before services are stopped.
s=$(sed -n '/^build_binaries()/,/Stop running services/p' scripts/setup.sh)
case "$s" in *"too old to build DockPanel"*"exit 1"*) ok "setup.sh refuses an old Rust";; *) bad "setup.sh" "no refusal before the build";; esac
# update.sh: the refusal comes before the first cargo build.
u=$(sed -n '/# Build from source/,/Building agent/p' scripts/update.sh)
case "$u" in *"needs Rust 1.95+"*"exit 1"*) ok "update.sh refuses before Rust builds";; *) bad "update.sh" "refusal not before the builds";; esac

# The comparison itself, on boundary versions (same expression as the scripts).
for row in 1.89.0:0 1.94.1:0 1.95.0:1 1.95.0-beta.1:1 1.100.0:1 2.0.0:1; do
  v=${row%%:*}; want=${row##*:}
  [ "$(printf '1.95.0\n%s\n' "${v%%-*}" | sort -V | head -n1)" = "1.95.0" ] && got=1 || got=0
  [ "$got" = "$want" ] && ok "rustc $v -> $want" || bad "rustc $v" "expected $want got $got"
done
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" = 0 ]
