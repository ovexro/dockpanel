#!/usr/bin/env bash
# Regression pin: the frontend build (Vite 8) needs Node ^20.19 or >=22.12, and a
# source install/update on an older Node must refuse BEFORE building, with the
# reason, instead of dying mid-build on a syntax error. The three places that
# state the floor must agree: package.json "engines", the two scripts, CONTRIBUTING.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()   { printf '\033[32m✓\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '\033[31m✗\033[0m %s — %s\n' "$1" "$2"; FAIL=$((FAIL+1)); }
G=/usr/bin/grep
EXPR='(a===20&&b>=19)||(a===22&&b>=12)||a>22'

$G -q '"node": "^20.19.0 || >=22.12.0"' panel/frontend/package.json \
  && ok "package.json engines states the floor" || bad "engines" "missing or changed"
$G -q 'Node.js 20.19+' CONTRIBUTING.md \
  && ok "CONTRIBUTING states the floor" || bad "CONTRIBUTING" "still says 20+"
for f in scripts/setup.sh scripts/update.sh; do
  $G -qF "$EXPR" "$f" && ok "$f carries the version test" || bad "$f" "version test missing"
done

# setup.sh: the test sits in the already-installed branch and exits before any build.
s=$(sed -n '/^install_node()/,/^}/p' scripts/setup.sh)
case "$s" in *"too old to build the frontend"*"exit 1"*) ok "setup.sh refuses an old Node";; *) bad "setup.sh" "no refusal in install_node";; esac
# update.sh: the refusal comes before the first cargo build.
u=$(sed -n '/# Build from source/,/Building agent/p' scripts/update.sh)
case "$u" in *"needs Node.js 20.19+"*"exit 1"*) ok "update.sh refuses before Rust builds";; *) bad "update.sh" "refusal not before the builds";; esac

# The expression itself, on the boundary versions (skipped when node is absent).
if command -v node >/dev/null 2>&1; then
  for row in 18.20.4:0 20.18.9:0 20.19.0:1 21.7.0:0 22.11.0:0 22.12.0:1 24.1.0:1; do
    v=${row%%:*}; want=${row##*:}
    got=$(node -e "const [a,b]=process.argv[1].split('.').map(Number);console.log(($EXPR)?1:0)" "$v")
    [ "$got" = "$want" ] && ok "Node $v -> $want" || bad "Node $v" "expected $want got $got"
  done
fi
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" = 0 ]
