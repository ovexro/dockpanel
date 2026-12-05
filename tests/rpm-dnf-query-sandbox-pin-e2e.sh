#!/usr/bin/env bash
#
# Regression pin: a dnf/yum QUERY must run outside the agent unit.
#
# Inside the unit it fails one of two ways, both seen on real boxes:
#
#   1. ProtectSystem=strict makes /var/cache/dnf read-only and dnf locks it even
#      to read: Errno 30, read by every caller as "not available" (AlmaLinux 9.9
#      installed EOL PHP 8.0 and reported 8.3).
#   2. With a private writable cache (v2.244.0) the metadata download and solve
#      count against the unit's MemoryMax=512M: with EPEL and a cold cache dnf
#      needs ~1 GiB, was OOM-killed, and took the agent with it.
#
# pkg::dnf_query runs the query in a transient unit, like transactions.
#
# HOW THE SUBJECTS ARE FOUND. Not from a list of functions: every line in the
# agent that names a dnf query verb is a subject, and the five lines ending at
# it must call dnf_query. A query added tomorrow is covered the day it is
# written.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

PKG=panel/agent/src/services/pkg.rs
AGENT_SRC=panel/agent/src
[ -f "$PKG" ] || { echo "missing $PKG"; exit 1; }

# Code only: the test module is cut at its cfg line and // comments are blanked,
# so prose that quotes a query verb cannot become a subject or satisfy an arm.
# Portable ERE boundaries, not \< \> (gawk-only; mawk reads them literally).
code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/\/\/.*$/, ""); print }' "$1"
}

# Prints "HIT file:line" for every dnf query site and "MISS file:line" for each
# one whose window does not call dnf_query. A function, so §3 can point
# it at a fixture holding the real defect.
scan() {
  local f
  while IFS= read -r f; do
    code_of "$f" | awk -v F="$f" '
      { l[NR] = $0 }
      END {
        for (i = 1; i <= NR; i++) {
          if (l[i] !~ /"(repoquery|--available|--installed)"|"module", *"list"/) continue
          w = ""
          for (j = (i > 4 ? i - 4 : 1); j <= i; j++) w = w l[j]
          print "HIT " F ":" i
          if (w !~ /dnf_query(_ok)?\(/) print "MISS " F ":" i
        }
      }'
  done < <(find "$1" -name '*.rs' | sort)
}

echo "§1 the query runner leaves the agent unit"

RUNNER=$(code_of "$PKG" | awk '/^pub async fn dnf_query\(/,/^}/')
if grep -q 'safe_command_unsandboxed(' <<<"$RUNNER" && grep -q 'output_with_timeout(' <<<"$RUNNER"; then
  ok "dnf_query runs in a transient unit that its timeout also stops"
else
  bad "dnf_query no longer runs through safe_command_unsandboxed + output_with_timeout"
fi
if grep -q 'dnf_query(' <<<"$(code_of "$PKG" | awk '/^async fn dnf_query_ok\(/,/^}/')"; then
  ok "dnf_query_ok goes through dnf_query"
else
  bad "dnf_query_ok runs dnf some other way"
fi
if grep -rq 'dnf-cache\|setopt=cachedir' "$AGENT_SRC"; then
  bad "a private dnf query cache is back — a second metadata copy that never gets warmed by the system"
else
  ok "queries use the system cache"
fi

echo
echo "§2 every dnf query in the agent leaves the unit"

OUT=$(scan "$AGENT_SRC")
HITS=$(grep -c '^HIT ' <<<"$OUT" || true)
MISSES=$(grep '^MISS ' <<<"$OUT" | sed 's/^MISS //' | tr '\n' ' ')
if [ "$HITS" -ge 5 ]; then
  ok "$HITS dnf query sites found"
else
  bad "only $HITS dnf query sites found — the scan is broken, not the code (a green here would mean nothing)"
fi
if [ -z "$MISSES" ]; then
  ok "all $HITS query sites call dnf_query"
else
  bad "these dnf queries run inside the agent unit: $MISSES"
fi

for fn in php_streams available; do
  body=$(code_of "$PKG" | awk "/^pub async fn $fn\\(/,/^}/")
  if grep -qE 'dnf_query(_ok)?\(' <<<"$body"; then
    ok "pkg::$fn queries through dnf_query"
  else
    bad "pkg::$fn no longer queries through dnf_query"
  fi
done

echo
echo "§3 controls: the scan fires on the real defect and stays quiet on the fix"

FIX=$(mktemp -d)
trap 'rm -rf "$FIX"' EXIT
cat > "$FIX/defect.rs" <<'RS'
async fn list_extensions() {
    let out = safe_command("dnf")
        .args(["-q", "list", "--available", "php-*"])
        .output()
        .await;
}
RS
if grep -q '^MISS ' <<<"$(scan "$FIX")"; then
  ok "a sandboxed query is reported (negative control fired)"
else
  bad "the scan did not report a planted sandboxed query — it cannot fail"
fi

cat > "$FIX/defect.rs" <<'RS'
async fn list_extensions() {
    let out = crate::services::pkg::dnf_query("dnf", &["-q", "list", "--available", "php-*"])
        .await;
}
RS
FIXED=$(scan "$FIX")
if grep -q '^HIT ' <<<"$FIXED" && ! grep -q '^MISS ' <<<"$FIXED"; then
  ok "the same query through dnf_query passes (positive control)"
else
  bad "the scan rejects a correct query — it would fail the fix itself"
fi

cat > "$FIX/defect.rs" <<'RS'
// dnf answers `"repoquery"` and `"--available"` here without any runner.
async fn noop() {}
RS
if grep -q '^HIT ' <<<"$(scan "$FIX")"; then
  bad "a comment quoting a query verb became a subject — prose can satisfy or fail an arm"
else
  ok "comments are not subjects (the comment stripper works)"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
