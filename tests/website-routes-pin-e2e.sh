#!/usr/bin/env bash
# Pin: the website answers 404 for what does not exist, and still serves its routes.
#
# `/* /index.html 200` in _redirects answered a missing /assets/ file with the home
# page, status 200, under the year-long immutable header of /assets/*. Without the
# catch-all, every client-side route needs its own line or it 404s on a direct load.
# The target is "/", not "/index.html": Pages answers that one with a 308 to "/".
set -u
cd "$(dirname "$0")/.." || exit 1

MAIN=website/client/src/main.tsx
RED=website/client/public/_redirects
PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  ✓ $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  ✗ $1"; }

routes=$(grep -oE '<Route path="[^"]+"' "$MAIN" | cut -d'"' -f2 | grep -vx '/' | sort)
listed=$(grep -vE '^[[:space:]]*(#|$)' "$RED" | awk '$2 == "/" && $3 == "200" {print $1}' | sort)

[ "$(grep -c . <<< "$routes")" -ge 3 ] && ok "routes read from main.tsx" || bad "fewer than 3 routes read from main.tsx"
[ "$routes" = "$listed" ] && ok "_redirects lists exactly the client-side routes" \
  || bad "_redirects and main.tsx differ: routes=[$(tr "\n" " " <<< "$routes")] listed=[$(tr "\n" " " <<< "$listed")]"
grep -qE '^[[:space:]]*/\*' "$RED" && bad "_redirects has a catch-all" || ok "no catch-all in _redirects"
[ -f website/client/public/404.html ] && ok "404.html present (without it Pages serves index.html for any path)" \
  || bad "website/client/public/404.html is missing"

echo "passed=$PASS failed=$FAIL"
[ "$FAIL" -eq 0 ]
