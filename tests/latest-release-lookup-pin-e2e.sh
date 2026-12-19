#!/usr/bin/env bash
# latest-release-lookup-pin-e2e.sh — #232
#
# `setup.sh` stopped at "Step 9/15: Downloading Pre-built Binaries" with exit 1
# and no message on a server whose IP had spent GitHub's 60-an-hour anonymous
# API quota. Root cause (reproduced below as the control, not assumed):
#
#     RELEASE_TAG=$(curl -sf .../releases/latest | grep '"tag_name"' | ...)
#
# `curl -f` exits 22 on the 403, `set -euo pipefail` makes the failing pipeline
# end the assignment, and `set -e` ends the script THERE — before the
# `if [ -z "$RELEASE_TAG" ]` check that holds the only error message. update.sh
# had the same line.
#
# Fix: both scripts call one function, `latest_release_tag`, that never aborts
# its caller, and that asks github.com/<repo>/releases/latest (a redirect not
# counted against the API quota) when the API refuses.
#
# This pin RUNS the function against a stub `curl`, under the callers' own
# `set -euo pipefail`. No network, no build, no box.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

echo
echo "=================================================="
echo "  latest-release lookup — API quota must not end the installer (#232)"
echo "=================================================="
echo

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

SETUP=scripts/setup.sh
UPDATE=scripts/update.sh
WORK=$(mktemp -d "${TMPDIR:-/tmp}/dockpanel-test-release-lookup.XXXXXX")
trap 'rm -rf -- "${WORK:?}"' EXIT

# The function text, from a script's own source: from its declaration to the
# first closing brace in column 0. Empty when it is missing.
extract() { awk '/^latest_release_tag\(\) \{/{p=1} p{print} p&&/^\}/{exit}' "$1"; }

# ── §A both scripts carry the function, byte for byte ──────────────────────

FN_SETUP=$(extract "$SETUP")
FN_UPDATE=$(extract "$UPDATE")
if [ -z "$FN_SETUP" ] || [ -z "$FN_UPDATE" ]; then
  bad "A: latest_release_tag is declared in both setup.sh and update.sh"
else
  ok "A: latest_release_tag is declared in both setup.sh and update.sh"
  if [ "$FN_SETUP" = "$FN_UPDATE" ]; then
    ok "A: and the two copies are the same text (they run alone, so they cannot share one)"
  else
    bad "A: setup.sh and update.sh carry DIFFERENT copies of latest_release_tag — fix one, fix both"
  fi
fi

# ── stub curl: STUB_API = ok | big | 403 | junk ; STUB_WEB = ok | fail ───────────
# Mimics what the real one does with the flags the function uses: -f turns an
# HTTP error into exit 22 with no body; -w '%{url_effective}' prints the final URL.

mkdir -p "$WORK/bin"
cat > "$WORK/bin/curl" <<'STUB'
#!/usr/bin/env bash
url=""; for a in "$@"; do case "$a" in http*) url="$a" ;; esac; done
case "$url" in
  https://api.github.com/*)
    case "${STUB_API:-ok}" in
      ok)   printf '{\n  "tag_name": "v9.8.7",\n  "name": "v9.8.7"\n}\n' ;;
      big)  # tag_name first, then a body far past the pipe buffer, as the real
            # API's is: grep -m1 leaves early and the writer dies on a closed pipe
            printf '{\n  "tag_name": "v9.8.7",\n'; head -c 400000 /dev/zero | tr '\0' 'x'; printf '\n}\n' ;;
      403)  exit 22 ;;
      junk) printf '<html>Bad gateway</html>\n' ;;
    esac ;;
  https://github.com/*/releases/latest)
    case "${STUB_WEB:-ok}" in
      ok)   printf 'https://github.com/o/r/releases/tag/v9.8.6' ;;
      fail) exit 22 ;;
    esac ;;
  *) exit 6 ;;
esac
STUB
chmod +x "$WORK/bin/curl"

# Run the function the way the callers do: under set -euo pipefail, in a
# command substitution. Prints "tag=<tag>" then "reached" only if the shell
# survived to the line after the lookup — the thing #232 never did.
# Leaves the exit status in RC (this file runs under set -e itself).
run_fn() {  # run_fn <function-text> <api> <web>
  local body="$WORK/body.sh"
  {
    echo 'set -euo pipefail'
    echo 'warn() { echo "WARN: $1"; }'
    printf '%s\n' "$1"
    echo 'RELEASE_TAG=$(latest_release_tag o/r) || RELEASE_TAG=""'
    echo 'echo "tag=$RELEASE_TAG"'
    echo 'echo reached'
  } > "$body"
  RC=0
  OUT=$(PATH="$WORK/bin:$PATH" STUB_API="$2" STUB_WEB="$3" bash "$body" 2>"$WORK/err") || RC=$?
}

# ── §B control: the pre-fix line really did end the script silently ────────

OLD='set -euo pipefail
RELEASE_TAG=$(curl --retry 3 --retry-delay 2 -sf "https://api.github.com/repos/o/r/releases/latest" | grep "\"tag_name\"" | head -1 | cut -d"\"" -f4)
echo reached'
RC=0
OUT=$(PATH="$WORK/bin:$PATH" STUB_API=403 bash -c "$OLD" 2>&1) || RC=$?
if [ "$RC" -ne 0 ] && [ -z "$OUT" ]; then
  ok "B: control — the old one-liner on a 403 exits $RC with NO output (the reported symptom)"
else
  bad "B: control — expected the old one-liner to die silently on a 403 (rc=$RC, out='$OUT')"
fi

# ── §C behaviour of the real function text, both scripts ───────────────────

for SCRIPT in setup update; do
  if [ "$SCRIPT" = setup ]; then FN="$FN_SETUP"; else FN="$FN_UPDATE"; fi
  [ -n "$FN" ] || { bad "C:$SCRIPT no function to run"; continue; }

  run_fn "$FN" ok ok
  if [ "$RC" -eq 0 ] && grep -qx 'tag=v9.8.7' <<<"$OUT" && ! [ -s "$WORK/err" ]; then
    ok "C:$SCRIPT API answers → its tag, no warning"
  else bad "C:$SCRIPT API answers → expected tag=v9.8.7 and silence (rc=$RC out='$OUT' err='$(cat "$WORK/err")')"; fi

  run_fn "$FN" big ok
  if [ "$RC" -eq 0 ] && grep -qx 'tag=v9.8.7' <<<"$OUT" && ! [ -s "$WORK/err" ]; then
    ok "C:$SCRIPT a body larger than the pipe buffer → still the API's tag (grep -m1 closing early is not a failed lookup)"
  else bad "C:$SCRIPT large API body → expected tag=v9.8.7 and silence (rc=$RC out='$OUT' err='$(cat "$WORK/err")')"; fi

  run_fn "$FN" 403 ok
  if [ "$RC" -eq 0 ] && grep -qx 'tag=v9.8.6' <<<"$OUT" && grep -qx reached <<<"$OUT"; then
    ok "C:$SCRIPT API 403 → survives and takes the tag from the github.com redirect"
  else bad "C:$SCRIPT API 403 → expected tag=v9.8.6 and 'reached' (rc=$RC out='$OUT')"; fi
  if grep -q 'rate limit' "$WORK/err"; then
    ok "C:$SCRIPT …and says why it fell back (stderr, so it cannot pollute the captured tag)"
  else bad "C:$SCRIPT …but printed no fallback notice on stderr"; fi

  run_fn "$FN" junk ok
  if [ "$RC" -eq 0 ] && grep -qx 'tag=v9.8.6' <<<"$OUT"; then
    ok "C:$SCRIPT API answers a non-JSON page → treated as a failure, redirect used"
  else bad "C:$SCRIPT API answers HTML → expected the redirect tag (rc=$RC out='$OUT')"; fi

  run_fn "$FN" 403 fail
  if [ "$RC" -eq 0 ] && grep -qx 'tag=' <<<"$OUT" && grep -qx reached <<<"$OUT"; then
    ok "C:$SCRIPT both routes down → empty tag and the script keeps going to its own error message"
  else bad "C:$SCRIPT both routes down → expected 'tag=' then 'reached' (rc=$RC out='$OUT')"; fi
done

# ── §D the callers use it, and the message is reachable and useful ─────────

if grep -q 'latest_release_tag "\$GITHUB_REPO"' "$SETUP" && grep -q 'latest_release_tag "\$GITHUB_REPO"' "$UPDATE"; then
  ok "D: setup.sh and update.sh both resolve the latest release through the function"
else bad "D: a caller does not use latest_release_tag"; fi

# Only the function may name the API URL; a second raw lookup is the bug again.
RAW=$(grep -n 'api.github.com/repos/.*releases/latest' "$SETUP" "$UPDATE" | grep -v '\${repo}' || true)
if [ -z "$RAW" ]; then
  ok "D: no raw api.github.com .../releases/latest lookup is left outside the function"
else bad "D: a raw API lookup is left: $RAW"; fi

for F in "$SETUP" "$UPDATE"; do
  MSG=$(grep -A1 'error "Could not determine latest release' "$F" || true)
  if grep -q 'DOCKPANEL_VERSION=vX.Y.Z' <<<"$MSG"; then
    ok "D: $F's failure message tells the operator how to pin a version"
  else bad "D: $F's 'Could not determine latest release' message has no DOCKPANEL_VERSION hint"; fi
done

echo
echo "=================================================="
echo "  PASS=$PASS FAIL=$FAIL"
echo "=================================================="

[ "$FAIL" -eq 0 ]
