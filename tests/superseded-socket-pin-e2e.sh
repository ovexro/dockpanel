#!/usr/bin/env bash
# Regression pins for #224 — a socket the page has moved on from stays silent.
#
# The web terminal closed the old site's socket, then cleared its "closing on
# purpose" flag on the next line. close() is asynchronous, so the old onclose
# arrived afterwards, read as a dropped line and reconnected to the PREVIOUS
# shell two seconds later — the server root shell included — under the newly
# selected site's name, and then alternated between the two for ever. The log
# stream had the same fault in a narrower window: a token request in flight
# opened its socket after the operator had switched sites or left the page.
#
# Both pages now number their connections: every callback and every await asks
# whether its number is still the current one. These arms are static analysis
# over source text, offline and deterministic.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { printf '\033[32m✓\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf '\033[31m✗\033[0m %s — %s\n' "$1" "$2"; FAIL=$((FAIL+1)); }
eq()  { [ "$2" = "$3" ] && ok "$1" || bad "$1" "expected '$3', got '$2'"; }

G=/usr/bin/grep
TERM_PAGE=panel/frontend/src/pages/Terminal.tsx
LOGS_PAGE=panel/frontend/src/pages/Logs.tsx

for f in "$TERM_PAGE" "$LOGS_PAGE"; do
  [ -f "$f" ] || { bad "SETUP" "$f missing"; exit 1; }
done

# Socket callbacks whose first statement is NOT the staleness check.
unguarded() {
  awk '/^ *ws\.on[a-z]+ = /   { handler = NR; next }
       handler && NR == handler + 1 && !/if \(superseded\(\)\) return;/ { n++ }
       END { print n + 0 }' "$1"
}

# Token requests not followed by the staleness check once they resolve.
unchecked_mint() {
  awk '/await api\.get<\{ token:/   { mint = 1 }
       mint && /\);$/               { end = NR; mint = 0; next }
       end && NR == end + 1         { if (!/if \(superseded\(\)\) return;/) n++; end = 0 }
       END { print n + 0 }' "$1"
}

for f in "$TERM_PAGE" "$LOGS_PAGE"; do
  eq "$f: four socket callbacks to measure" "$($G -cE '^ *ws\.on[a-z]+ = ' "$f")" 4
  eq "$f: every socket callback ignores a superseded socket" "$(unguarded "$f")" 0
  eq "$f: one token request to measure" "$($G -cE 'await api\.get<\{ token:' "$f")" 1
  eq "$f: a token that arrives late opens nothing" "$(unchecked_mint "$f")" 0
done

eq "terminal: connect() takes a new number" \
   "$($G -cF 'const gen = ++generation.current;' "$TERM_PAGE")" 1
eq "terminal: idle timeout and unmount retire the socket" \
   "$($G -cF 'generation.current++;' "$TERM_PAGE")" 2
eq "logs: Stop and unmount retire the stream" \
   "$($G -cF 'streamGeneration.current++;' "$LOGS_PAGE")" 2

echo ""
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
