#!/usr/bin/env bash
# Regression pins: a Git Deploy builds with the repository's own Dockerfile.
#
# Both backend deploy paths ran Nixpacks first and only fell back to auto-detect
# when it failed, so a repository's Dockerfile was ignored whenever Nixpacks
# recognised the project, against what the guide said. The agent now refuses the
# Nixpacks build when git tracks the configured Dockerfile. The rule itself is
# covered by `cargo test dockerfile_precedence` in panel/agent; these pins hold
# the wiring between the panel and the agent, which no unit test crosses.
#
# These are SOURCE pins and need no running panel.
#   run: bash tests/git-deploy-dockerfile-precedence-pin-e2e.sh
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT_ROUTES="$REPO/panel/agent/src/routes/git_build.rs"
BACKEND="$REPO/panel/backend/src/routes/git_deploys.rs"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
has()  { grep -qF -- "$2" "$1" 2>/dev/null && ok "$3" || bad "$3"; }
count() { grep -cF -- "$2" "$1" 2>/dev/null; }

has "$AGENT_ROUTES" 'git_build::repository_has_dockerfile(name, build_context, dockerfile)' "the agent refuses Nixpacks for a repository with its own Dockerfile"
has "$AGENT_ROUTES" 'git_build::keeps_existing_dockerfile(' "auto_detect reports auto_generated from the same rule the generator uses"
has "$BACKEND" '"dockerfile": config.dockerfile,' "the Nixpacks request names the configured Dockerfile"
if [ "$(count "$BACKEND" '"/git/nixpacks-build"')" = 2 ] &&
   [ "$(count "$BACKEND" '"/git/nixpacks-build", Some(nixpacks_request(&config, &commit_hash))')" = 2 ]; then
  ok "both deploy paths send that request"
else
  bad "a deploy path calls /git/nixpacks-build without nixpacks_request"
fi

echo
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
