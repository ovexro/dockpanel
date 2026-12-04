#!/usr/bin/env bash
# docker-bollard-reads-pin-e2e.sh
#
# Regression pins for migrating periodic Docker read/inspect/image-list calls
# in the agent from CLI subprocesses (`safe_command("docker")`) onto the shared
# Bollard `AppState.docker` client:
#
#   §A  routes/mail.rs::webmail_status — uses `State(state): State<AppState>`
#       and one `state.docker.inspect_container("dockpanel-roundcube", None)`
#       call instead of two `docker inspect` CLI spawns.
#   §B  routes/docker_apps.rs::list_images — uses `State(state): State<AppState>`
#       and `state.docker.list_images(...)` with pure formatting helpers.
#   §C  routes/docker_apps.rs::gpu_info + resolve_pid_to_container — threads
#       `&state.docker` into `resolve_pid_to_container` and calls
#       `docker.inspect_container(...)` instead of spawning `docker inspect`.
#   §D  services/git_build.rs::prune_images + routes/git_build.rs::prune —
#       threads `&state.docker`, lists with Bollard `list_images` reference
#       filter, sorts by integer `created`, excludes `:latest`, and removes
#       older tags via `docker.remove_image(...)`.
#   §N  Negative controls proving each detector rejects the CLI defect shape
#       and `code_of` strips comments + `#[cfg(test)]` modules.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

# Strip comments and everything from the first `#[cfg(test)]` onward so prose
# and unit tests can never satisfy or trip a production-code pin.
code_of() {
  perl -0777 -pe '
    s/#\[cfg\(test\)\].*\z//s;
    s{/\*.*?\*/}{}gs;
    s{^\s*///.*$}{}gm;
    s{^\s*//!.*$}{}gm;
    s{^\s*//.*$}{}gm;
  ' "$1"
}

has()  { grep -cE -- "$2" <<< "$1" >/dev/null; }
flat() { tr '\n' ' ' <<< "$1" | tr -s ' '; }

# Extract one Rust function body bounded on its own braces.
fnbody() {
  awk -v fn="$2" '
    $0 ~ "(^|[[:space:]])(pub(\\(crate\\))?[[:space:]]+)?(async[[:space:]]+)?fn[[:space:]]+" fn "[[:space:]]*\\(" && !started { started=1 }
    started {
      n=gsub(/\{/,"{"); m=gsub(/\}/,"}"); depth += n - m; print
      if (opened || n>0) opened=1
      if (opened && depth<=0) exit
    }
  ' <<< "$1"
}

# Reusable detectors so both live source arms and §N negative controls call the
# exact same predicate.
uses_docker_cli() { has "$1" 'safe_command\([[:space:]]*"docker"'; }
opens_fresh_docker() { has "$1" 'Docker::connect_with_local_defaults'; }
webmail_ok() {
  has "$1" 'State\(state\)[[:space:]]*:[[:space:]]*State<AppState>' \
    && has "$1" 'state[[:space:]]*\.[[:space:]]*docker[[:space:]]*\.[[:space:]]*inspect_container\([[:space:]]*"dockpanel-roundcube"' \
    && ! uses_docker_cli "$1" \
    && ! opens_fresh_docker "$1"
}
list_images_ok() {
  has "$1" 'State\(state\)[[:space:]]*:[[:space:]]*State<AppState>' \
    && has "$1" 'state[[:space:]]*\.[[:space:]]*docker[[:space:]]*\.[[:space:]]*list_images\(' \
    && ! uses_docker_cli "$1" \
    && ! opens_fresh_docker "$1"
}
resolve_pid_ok() {
  has "$1" 'docker[[:space:]]*:[[:space:]]*&[[:space:]]*(bollard::)?Docker' \
    && has "$1" 'docker[[:space:]]*\.[[:space:]]*inspect_container\(' \
    && ! uses_docker_cli "$1" \
    && ! opens_fresh_docker "$1"
}
prune_images_ok() {
  has "$1" 'docker[[:space:]]*:[[:space:]]*&[[:space:]]*(bollard::)?Docker' \
    && has "$1" 'docker[[:space:]]*\.[[:space:]]*list_images\(' \
    && has "$1" 'docker[[:space:]]*\.[[:space:]]*remove_image\(' \
    && ! uses_docker_cli "$1" \
    && ! opens_fresh_docker "$1"
}

MAIL=panel/agent/src/routes/mail.rs
APPS=panel/agent/src/routes/docker_apps.rs
GIT_SVC=panel/agent/src/services/git_build.rs
GIT_RT=panel/agent/src/routes/git_build.rs

for f in "$MAIL" "$APPS" "$GIT_SVC" "$GIT_RT"; do
  [ -f "$f" ] || { bad "SETUP subject missing: $f"; exit 1; }
done

MAIL_SRC=$(code_of "$MAIL")
APPS_SRC=$(code_of "$APPS")
GIT_SVC_SRC=$(code_of "$GIT_SVC")
GIT_RT_SRC=$(code_of "$GIT_RT")

echo
echo "── §A mail.rs::webmail_status uses shared Bollard inspect_container ──"

WEBMAIL=$(flat "$(fnbody "$MAIL_SRC" "webmail_status")")
if [ -n "$WEBMAIL" ]; then
  ok "A0 mail::webmail_status extracted"
else
  bad "A0 could not extract mail::webmail_status"
fi

if has "$WEBMAIL" 'State\(state\)[[:space:]]*:[[:space:]]*State<AppState>'; then
  ok "A1 webmail_status extracts State(state): State<AppState>"
else
  bad "A1 webmail_status does not reuse AppState"
fi

if has "$WEBMAIL" 'state[[:space:]]*\.[[:space:]]*docker[[:space:]]*\.[[:space:]]*inspect_container\([[:space:]]*"dockpanel-roundcube",[[:space:]]*None[[:space:]]*\)'; then
  ok "A2 webmail_status inspects dockpanel-roundcube via state.docker.inspect_container"
else
  bad "A2 webmail_status does not call state.docker.inspect_container(\"dockpanel-roundcube\", None)"
fi

if ! uses_docker_cli "$WEBMAIL" && ! opens_fresh_docker "$WEBMAIL"; then
  ok "A3 webmail_status does not shell out to docker CLI or open a fresh Docker client"
else
  bad "A3 webmail_status still shells out to docker CLI or opens a redundant Docker connection"
fi

if has "$WEBMAIL" '"installed"' && has "$WEBMAIL" '"running"' && has "$WEBMAIL" '"port"'; then
  ok "A4 webmail_status preserves installed/running/port JSON response fields"
else
  bad "A4 webmail_status lost one or more JSON response fields (installed/running/port)"
fi

echo
echo "── §B docker_apps.rs::list_images uses shared Bollard list_images ──"

LIST_IMG=$(flat "$(fnbody "$APPS_SRC" "list_images")")
if [ -n "$LIST_IMG" ]; then
  ok "B0 docker_apps::list_images extracted"
else
  bad "B0 could not extract docker_apps::list_images"
fi

if has "$LIST_IMG" 'State\(state\)[[:space:]]*:[[:space:]]*State<AppState>'; then
  ok "B1 list_images extracts State(state): State<AppState>"
else
  bad "B1 list_images does not reuse AppState"
fi

if has "$LIST_IMG" 'state[[:space:]]*\.[[:space:]]*docker[[:space:]]*\.[[:space:]]*list_images\('; then
  ok "B2 list_images queries images via state.docker.list_images"
else
  bad "B2 list_images does not call state.docker.list_images"
fi

if ! uses_docker_cli "$LIST_IMG" && ! opens_fresh_docker "$LIST_IMG"; then
  ok "B3 list_images does not shell out to docker CLI or open a fresh Docker client"
else
  bad "B3 list_images still shells out to docker CLI or opens a redundant Docker connection"
fi

FMT_IMG=$(flat "$(fnbody "$APPS_SRC" "format_image_summaries")")
if has "$LIST_IMG" 'format_image_summaries\(' \
  && has "$FMT_IMG" '"repository"' \
  && has "$FMT_IMG" '"tag"' \
  && has "$FMT_IMG" '"id"' \
  && has "$FMT_IMG" '"size"' \
  && has "$FMT_IMG" '"created"'; then
  ok "B4 list_images formats summaries with repository/tag/id/size/created fields"
else
  bad "B4 list_images missing format_image_summaries or one of repository/tag/id/size/created"
fi

echo
echo "── §C docker_apps.rs::resolve_pid_to_container threads &state.docker ──"

GPU_INFO=$(flat "$(fnbody "$APPS_SRC" "gpu_info")")
RESOLVE_PID=$(flat "$(fnbody "$APPS_SRC" "resolve_pid_to_container")")
if [ -n "$GPU_INFO" ] && [ -n "$RESOLVE_PID" ]; then
  ok "C0 docker_apps::gpu_info and resolve_pid_to_container extracted"
else
  bad "C0 could not extract gpu_info or resolve_pid_to_container"
fi

if has "$GPU_INFO" 'State\(state\)[[:space:]]*:[[:space:]]*State<AppState>' \
  && has "$GPU_INFO" 'resolve_pid_to_container\(&state\.docker,[[:space:]]*pid\)'; then
  ok "C1 gpu_info extracts AppState and threads &state.docker into resolve_pid_to_container"
else
  bad "C1 gpu_info does not thread &state.docker into resolve_pid_to_container"
fi

if has "$RESOLVE_PID" 'docker[[:space:]]*:[[:space:]]*&[[:space:]]*(bollard::)?Docker' \
  && has "$RESOLVE_PID" 'docker[[:space:]]*\.[[:space:]]*inspect_container\('; then
  ok "C2 resolve_pid_to_container inspects container via Bollard docker.inspect_container"
else
  bad "C2 resolve_pid_to_container does not use Bollard docker.inspect_container"
fi

if ! uses_docker_cli "$RESOLVE_PID" && ! opens_fresh_docker "$RESOLVE_PID"; then
  ok "C3 resolve_pid_to_container does not shell out to docker CLI or open a fresh Docker client"
else
  bad "C3 resolve_pid_to_container still shells out to docker CLI or opens a redundant Docker connection"
fi

echo
echo "── §D git_build::prune_images uses shared Bollard list_images + remove_image ──"

PRUNE_RT=$(flat "$(fnbody "$GIT_RT_SRC" "prune")")
PRUNE_SVC=$(flat "$(fnbody "$GIT_SVC_SRC" "prune_images")")
SELECT_PRUNE=$(flat "$(fnbody "$GIT_SVC_SRC" "select_images_to_prune")")
if [ -n "$PRUNE_RT" ] && [ -n "$PRUNE_SVC" ] && [ -n "$SELECT_PRUNE" ]; then
  ok "D0 routes/git_build::prune and services/git_build::prune_images extracted"
else
  bad "D0 could not extract prune route, prune_images service, or select_images_to_prune helper"
fi

if has "$PRUNE_RT" 'State\(state\)[[:space:]]*:[[:space:]]*State<AppState>' \
  && has "$PRUNE_RT" 'git_build::prune_images\([[:space:]]*&state\.docker,'; then
  ok "D1 routes/git_build::prune passes &state.docker into git_build::prune_images"
else
  bad "D1 routes/git_build::prune does not pass &state.docker into git_build::prune_images"
fi

if has "$PRUNE_SVC" 'docker[[:space:]]*:[[:space:]]*&[[:space:]]*Docker' \
  && has "$PRUNE_SVC" 'docker[[:space:]]*\.[[:space:]]*list_images\(' \
  && has "$PRUNE_SVC" '"reference"'; then
  ok "D2 git_build::prune_images lists images via Bollard reference filter"
else
  bad "D2 git_build::prune_images does not list images via Bollard reference filter"
fi

if has "$PRUNE_SVC" 'docker[[:space:]]*\.[[:space:]]*remove_image\('; then
  ok "D3 git_build::prune_images removes expired tags via Bollard remove_image"
else
  bad "D3 git_build::prune_images does not call docker.remove_image"
fi

if ! uses_docker_cli "$PRUNE_SVC" && ! opens_fresh_docker "$PRUNE_SVC"; then
  ok "D4 git_build::prune_images does not shell out to docker CLI or open a fresh Docker client"
else
  bad "D4 git_build::prune_images still shells out to docker CLI or opens a redundant Docker connection"
fi

if has "$SELECT_PRUNE" 'ends_with\(":latest"\)' \
  && has "$SELECT_PRUNE" 'img\.created' \
  && has "$SELECT_PRUNE" 'format!\("\{image_prefix\}:"\)'; then
  ok "D5 select_images_to_prune excludes :latest, enforces exact repo boundary, and sorts by integer img.created"
else
  bad "D5 select_images_to_prune missing :latest exclusion, exact repo boundary, or integer created sort"
fi

echo
echo "── §N Negative controls (detectors fail on CLI defect shapes & strip comments/tests) ──"

BAD_WEBMAIL='async fn webmail_status() -> Json<Value> { let _ = safe_command("docker").args(["inspect", "dockpanel-roundcube"]).output().await; }'
if ! webmail_ok "$BAD_WEBMAIL"; then
  ok "N1 webmail_status detector rejects CLI docker inspect"
else
  bad "N1 webmail_status detector falsely accepted CLI docker inspect"
fi

BAD_LIST='async fn list_images() -> Result<Json<Value>, ApiErr> { let _ = safe_command("docker").args(["images"]).output().await; }'
if ! list_images_ok "$BAD_LIST"; then
  ok "N2 list_images detector rejects CLI docker images"
else
  bad "N2 list_images detector falsely accepted CLI docker images"
fi

BAD_PID='async fn resolve_pid_to_container(pid: u64) -> Option<String> { let _ = safe_command("docker").args(["inspect", "--format", "{{.Name}}"]).output().await; None }'
if ! resolve_pid_ok "$BAD_PID"; then
  ok "N3 resolve_pid_to_container detector rejects CLI docker inspect"
else
  bad "N3 resolve_pid_to_container detector falsely accepted CLI docker inspect"
fi

BAD_PRUNE='pub async fn prune_images(name: &str, keep: usize) -> Result<Vec<String>, String> { let _ = safe_command("docker").args(["rmi", name]).output().await; Ok(vec![]) }'
if ! prune_images_ok "$BAD_PRUNE"; then
  ok "N4 prune_images detector rejects CLI docker rmi"
else
  bad "N4 prune_images detector falsely accepted CLI docker rmi"
fi

TMP_CTRL=$(mktemp)
trap 'rm -f "$TMP_CTRL"' EXIT
cat >"$TMP_CTRL" <<'EOF'
// state.docker.inspect_container("dockpanel-roundcube", None)
async fn webmail_status() -> Json<Value> {
    let _ = safe_command("docker").args(["inspect", "dockpanel-roundcube"]).output().await;
}
#[cfg(test)]
mod tests {
    fn fake() { let _ = state.docker.inspect_container("dockpanel-roundcube", None); }
}
EOF
STRIPPED=$(flat "$(code_of "$TMP_CTRL")")
if ! webmail_ok "$STRIPPED" && ! has "$STRIPPED" 'inspect_container'; then
  ok "N5 code_of strips comments and #[cfg(test)] so prose/tests cannot satisfy detectors"
else
  bad "N5 code_of leaked comment or test code into production scan"
fi

echo
printf 'docker-bollard-reads pins: \033[32m%d passed\033[0m, ' "$PASS"
if [ "$FAIL" -gt 0 ]; then
  printf '\033[31m%d failed\033[0m\n' "$FAIL"
  exit 1
fi
printf '0 failed\n'
exit 0
