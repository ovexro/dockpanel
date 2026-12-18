#!/usr/bin/env bash
#
# Regression pin: Server-Sent-Events responses are marked `X-Accel-Buffering: no`, so the
# panel's nginx hands each event to the browser when it is sent.
#
# Measured on a real box (2026-12-18): a service install's log reached the browser ~31 s
# after the job ended through nginx (+31 s, when the log's 30 s tail closed the stream)
# and at +1 s straight from the API. The Services card sat on "Provisioning..." meanwhile.
#
#   1. the helper sets the header only for text/event-stream
#   2. main.rs puts it on the whole router (one layer, so a new stream cannot forget it)
#   3. every Sse::new handler lives under that router (none is built outside it)
#   4. negative control: the detector fails on a main.rs without the layer
#
# Pure source analysis; the behaviour itself is a Rust unit test (helpers.rs
# event_stream_tests) and was measured live.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

HELP=${SSE_HELPERS_SRC:-panel/backend/src/helpers.rs}
MAIN=${SSE_MAIN_SRC:-panel/backend/src/main.rs}
for f in "$HELP" "$MAIN"; do [ -f "$f" ] || { echo "missing $f"; exit 1; }; done

# main.rs layers the whole app with the helper.
layered() { grep -qE 'map_response\(helpers::unbuffered_event_streams\)' <<<"$1"; }

echo "1. the helper marks event streams and nothing else"
fn=$(awk '/pub async fn unbuffered_event_streams/ {on=1} on {print} on && /^}/ {exit}' "$HELP")
grep -q 'text/event-stream' <<<"$fn" && grep -q 'x-accel-buffering' <<<"$fn" && grep -q '"no"' <<<"$fn" \
  && ok "unbuffered_event_streams sets x-accel-buffering: no for text/event-stream" \
  || bad "unbuffered_event_streams does not set x-accel-buffering: no for text/event-stream"

echo "2. the router carries it"
layered "$(cat "$MAIN")" && ok "main.rs layers the router with unbuffered_event_streams" || bad "main.rs does not layer the router with unbuffered_event_streams"

echo "3. no stream is built outside that router"
outside=$(grep -rln 'Sse::new' panel/backend/src --include=*.rs | grep -v '^panel/backend/src/routes/' | grep -v '^panel/backend/src/helpers.rs' | wc -l)
[ "$outside" = 0 ] && ok "every Sse::new is in routes/, served by the layered router" || bad "$outside file(s) outside routes/ build an Sse response"

echo "4. negative control"
layered 'Router::new().merge(routes::router()).layer(cors)' && bad "the detector missed a router without the layer" || ok "the detector flags a router without the layer"

echo
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
