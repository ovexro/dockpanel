#!/usr/bin/env bash
# Regression pins: an Ollama model pull must not be one HTTP request.
#
# BUG: POST /api/apps/{id}/ollama/pull proxied to the agent, which ran
# `ollama pull` to its end inside the request (up to 10 min). The backend waits
# 60 s for the agent, and a browser/proxy gives up sooner than a 10 min wait,
# so any real model (GBs) failed with a timeout while the download went on.
# FIX: the agent starts the pull in the background and answers at once; the
# panel polls GET .../ollama/pull for progress and the end state.
#
# SOURCE pins, no running panel needed.   run: bash tests/ollama-pull-async-pin-e2e.sh
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
A="$REPO/panel/agent/src/routes/docker_apps.rs"
B="$REPO/panel/backend/src/routes/docker_apps.rs"
M="$REPO/panel/backend/src/routes/mod.rs"
T="$REPO/panel/frontend/src/pages/Apps.tsx"

PASS=0
FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

for f in "$A" "$B" "$M" "$T"; do [ -f "$f" ] || { bad "missing $f"; exit 1; }; done

# the body of the agent's start handler, up to the next doc comment
start="$(awk '/^async fn ollama_pull_model/{p=1} p{print} /^async fn ollama_pull_status/{exit}' "$A")"

echo "── 1. the agent starts the pull in the background ──"
grep -q 'tokio::spawn(ollama_pull_task' <<<"$start" && ok "start handler spawns the pull task" || bad "start handler does not spawn the pull"
grep -q '"ollama", "pull"' <<<"$start" && bad "start handler still runs ollama pull inline" || ok "no inline ollama pull in the handler"
grep -q 'kill_on_drop(true)' "$A" && ok "a stopped pull kills its docker client" || bad "pull child is not kill_on_drop"
grep -q 'OLLAMA_PULL_MAX' "$A" && ok "a stalled pull is bounded" || bad "no upper bound on a pull"

grep -q 'strip_ansi(&String::from_utf8_lossy' "$A" && ok "progress text is stripped of terminal sequences" || bad "progress shows raw ESC sequences"

echo "── 2. one pull per container ──"
grep -q 'StatusCode::CONFLICT' <<<"$start" && ok "a second model while one runs is refused" || bad "no conflict guard"

echo "── 3. status endpoint, agent and backend ──"
grep -q 'post(ollama_pull_model).get(ollama_pull_status)' "$A" && ok "agent routes GET status next to POST" || bad "agent has no status route"
grep -q 'pub async fn ollama_pull_status' "$B" && ok "backend proxies the status" || bad "backend has no status handler"
grep -q 'get(docker_apps::ollama_pull_status)' "$M" && ok "backend registers the status route" || bad "status route not registered"
awk '/pub async fn ollama_pull_status/{p=1} p&&/require_admin/{f=1} /^}/{if(p)exit} END{exit !f}' "$B" \
  && ok "status is admin-only like the pull" || bad "status is not admin-gated"

echo "── 4. the browser polls instead of waiting ──"
grep -q 'api.get<PullState>(`/apps/${containerId}/ollama/pull`)' "$T" && ok "UI polls the status" || bad "UI does not poll"
grep -q 'alive.current' "$T" && ok "polling stops when the dialog closes" || bad "polling has no stop on close"

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
