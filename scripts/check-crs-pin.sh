#!/usr/bin/env bash
#
# Fails when OWASP CRS has published a newer PATCH release of the line the agent pins.
#
# The pin lives in panel/agent/src/services/waf_rules.rs (CRS_VERSION + CRS_SHA256) and
# stays on one minor line on purpose: a patch release of the same line is a fix, while a
# move to another line changes which requests the rules block and which libmodsecurity
# can parse them, so that is a decision made by hand, not by this script. Nothing else
# looks at upstream, so without this the pin stays where it was last touched.
#
# usage: scripts/check-crs-pin.sh          (set GITHUB_TOKEN to avoid the API rate limit)
# exit 0 = the pin is the newest patch of its line, 1 = a newer patch exists, 2 = could not tell
set -euo pipefail
cd "$(dirname "$0")/.."

SRC=${CRS_PIN_SRC:-panel/agent/src/services/waf_rules.rs}
PIN=$(sed -n 's/^pub const CRS_VERSION: &str = "\([0-9][0-9.]*\)";.*/\1/p' "$SRC")
[ -n "$PIN" ] || { echo "cannot read CRS_VERSION from $SRC" >&2; exit 2; }
LINE=${PIN%.*}

auth=()
[ -z "${GITHUB_TOKEN:-}" ] || auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
releases=$(curl -fsSL --max-time 30 "${auth[@]}" -H 'Accept: application/vnd.github+json' \
  'https://api.github.com/repos/coreruleset/coreruleset/releases?per_page=100') \
  || { echo "could not read the CRS releases from GitHub" >&2; exit 2; }

LATEST=$(jq -r --arg line "$LINE" \
  '[.[] | select(.draft|not) | select(.prerelease|not) | .tag_name | ltrimstr("v")
    | select(startswith($line + "."))] | .[]' <<<"$releases" | sort -V | tail -1)
[ -n "$LATEST" ] || { echo "no release of the $LINE line found upstream" >&2; exit 2; }

if [ "$(printf '%s\n%s\n' "$PIN" "$LATEST" | sort -V | tail -1)" != "$PIN" ]; then
  echo "OWASP CRS $LATEST is out and the agent pins $PIN (same $LINE line)."
  echo "Bump CRS_VERSION and CRS_SHA256 in $SRC (sha256sum of the v$LATEST tarball from"
  echo "https://github.com/coreruleset/coreruleset/archive/refs/tags/v$LATEST.tar.gz)."
  exit 1
fi
echo "OWASP CRS pin $PIN is the newest of the $LINE line."
