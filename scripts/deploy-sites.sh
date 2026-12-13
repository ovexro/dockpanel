#!/usr/bin/env bash
# Build and publish the two static sites: the landing page (project `dockpanel`)
# and the docs book (project `dockpanel-docs`) on Cloudflare Pages.
#
# WHY THIS EXISTS: both were deployed by hand and went stale after every release
# (docs sat at v2.242.2 while v2.242.6 shipped). Live Surfaces goes red when the
# site lags the code, so the deploy has to happen BEFORE the release push.
#
# It never deletes anything: it builds into the tools' own output directories
# (website/client/dist, docs/book) and uploads them.
#
# Usage:   scripts/deploy-sites.sh            build both, then deploy both
#          scripts/deploy-sites.sh --build    build only, do not deploy
#
# Deploying needs `cf-pages-api` (a Cloudflare Pages direct-upload helper that
# reads its own scoped token) on PATH. Without it the script stops after the
# build and says so; it does not look for credentials anywhere else.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO:?}"

BUILD_ONLY=0
[ "${1:-}" = "--build" ] && BUILD_ONLY=1

echo "== docs: mdbook build =="
mdbook build docs

echo "== website: typecheck + vite build =="
(
  cd website/client
  [ -d node_modules ] || { echo "website/client/node_modules is missing: run the install step first" >&2; exit 1; }
  node_modules/.bin/tsc
  node_modules/.bin/vite build
)

[ -f docs/book/index.html ] || { echo "docs/book/index.html missing after the build" >&2; exit 1; }
[ -f website/client/dist/index.html ] || { echo "website/client/dist/index.html missing after the build" >&2; exit 1; }

if [ "$BUILD_ONLY" -eq 1 ]; then
  echo "Built; --build given, not deploying."
  exit 0
fi

if ! command -v cf-pages-api >/dev/null 2>&1; then
  echo "cf-pages-api not found: built, but NOT deployed." >&2
  exit 2
fi

echo "== deploy: docs =="
cf-pages-api deploy dockpanel-docs docs/book
echo "== deploy: website =="
cf-pages-api deploy dockpanel website/client/dist

# Ask ONLY for the page until it names this build's files: a missing asset answers
# 404 (no-store), so asking early only fails. Check new assets once the page has
# switched, or on the deployment's own *.pages.dev URL.
echo "== wait: dockpanel.dev serves this build =="
want="$(grep -o 'assets/index-[^"]*' website/client/dist/index.html | sort)"
[ -n "$want" ] || { echo "no asset names in the built index.html" >&2; exit 1; }
got=""
for _ in $(seq 1 60); do
  got="$(curl -fsS -m 10 https://dockpanel.dev/ | grep -o 'assets/index-[^"]*' | sort || true)"
  [ "$got" = "$want" ] && break
  sleep 5
done
[ "$got" = "$want" ] || { echo "TIMEOUT: deployed, but dockpanel.dev still does not name this build's files" >&2; exit 3; }

# The docs are a separate Pages project and propagate on their own clock: the
# website being live says nothing about them (v2.262.0: dp-push read the old
# stamp seconds after this script reported success).
echo "== wait: docs.dockpanel.dev serves this build =="
stamp() { grep -om1 'Reflects v[0-9]*\.[0-9]*\.[0-9]*' || true; }
want_doc="$(stamp < docs/testing.md)"
[ -n "$want_doc" ] || { echo "no 'Reflects vX.Y.Z' stamp in docs/testing.md" >&2; exit 1; }
got_doc=""
for _ in $(seq 1 60); do
  page="$(curl -fsSL -m 10 https://docs.dockpanel.dev/testing.html || true)"
  got_doc="$(stamp <<<"$page")"
  [ "$got_doc" = "$want_doc" ] && break
  sleep 5
done
[ "$got_doc" = "$want_doc" ] || { echo "TIMEOUT: deployed, but docs.dockpanel.dev still says '${got_doc:-unreadable}', not '$want_doc'" >&2; exit 3; }

echo "Both sites deployed. Check Live Surfaces before pushing the release."
