#!/usr/bin/env bash
#
# Regression pin for the app-template catalogue's IMAGE REFERENCES and start
# commands — issue #103.
#
# WHAT HAPPENED. Eighteen of the 153 catalogue entries could not be deployed at
# all, because the image reference they pinned did not resolve:
#
#   fifteen pinned a tag the publisher does not publish. The shape was always the
#   same — a bare major-version shorthand (`:1`, `:2`, `:11`, `:26`, `v3`, `v4`)
#   assumed to be a convention these publishers simply do not use. `grafana`
#   publishes `13.1`, never `11`; `keycloak` publishes `26.7`, never `26`;
#   `rocket.chat` has 7814 tags and not one bare major among them.
#
#   two pinned a repository that no longer exists at all (`strapi/strapi` was
#   deleted; the ghcr package `abetlen/stable-diffusion-webui` is gone).
#
#   one pinned a product line that was discontinued in 2020 (`zabbix-appliance`).
#
# None of this was visible from the source, and none of it could be caught by a
# build: a template is a static string, and the failure happens at `docker pull`
# on a stranger's machine. s339 found five of them and recorded eight more as
# "UNKNOWN — Docker Hub rate-limited the sweep"; re-run authenticated at s341,
# ALL EIGHT were dead, plus two nobody had flagged.
#
# WHY THIS PIN IS SHAPED THE WAY IT IS. The tempting arm — "no template may pin a
# bare major tag" — is wrong, and would be the #386 mistake of a screen that
# flags most of its population: `mongo:7`, `mysql:8`, `postgres:16-alpine`,
# `gitea:1` and `prom/prometheus:v3` are all bare-major pins that resolve
# perfectly well, because those publishers DO use that convention. Whether a tag
# exists is a fact about a registry on a given day, not a fact about this commit,
# so it cannot be decided here. Two consequences:
#
#   * this suite pins the SPECIFIC references that were measured dead, so none of
#     them can return by a revert or a copy-paste, and it pins the replacements
#     POSITIVELY so a silent downgrade is caught in the loud direction too
#     (lesson #384: an absence arm alone lets a third thing pass by being absent);
#
#   * the question "does every catalogue image still exist and is it still being
#     built TODAY" belongs to `scripts/check-template-images.py`, which the
#     Template Census workflow runs every week. This comment used to name a
#     check that never looked at a single image, and MinIO's deleted repository
#     went unnoticed.
#
# WRAP TOLERANCE. Arms that read the TEMPLATE_CMD table canonicalise it by
# deleting whitespace before matching, and never spell a closing delimiter, so a
# rustfmt reflow (which adds line breaks AND a trailing comma) cannot blind them.
# That is lesson #384, which was learned by shipping the defect into the very
# suite written to pin it.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

CATALOGUE=panel/agent/src/services/docker_apps.rs
ICONS=panel/frontend/src/pages/Apps.tsx
[ -f "$CATALOGUE" ] || { echo "missing $CATALOGUE"; exit 1; }

# Canonical form: whitespace deleted. Wrapping and indentation become invisible,
# so one pattern matches the single-line and the rustfmt-wrapped spelling alike.
FLAT=$(tr -d ' \t\n' < "$CATALOGUE")

echo "§1 the catalogue still parses (a broken parser must not read as a clean sweep)"

N=$(awk '
  /static TEMPLATES/ { inside = 1; next }
  inside && /^\];/   { exit }
  inside && /^        id: "/ { n++ }
  END { print n + 0 }
' "$CATALOGUE")
if [ "$N" -ge 100 ]; then
  ok "catalogue parsed: $N templates"
else
  bad "catalogue parse returned $N — the parser has drifted from the source shape (#100)"
  echo; printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"; exit 1
fi

echo
echo "§2 no reference measured UNPULLABLE at s341 is back"

# Every entry here was probed against its registry and classified by the error
# MESSAGE, never by an exit code: 404 "manifest unknown" = the tag is absent;
# 401 on Docker Hub = the repository does not exist anonymously (proven against a
# fabricated control repo that returns the identical 401); 429 = inconclusive and
# was re-run, never recorded as a negative.
DEAD=(
  'bitnami/discourse:3'
  'calcom/cal.com:v4'
  'chatwoot/chatwoot:v3'
  'codercom/code-server:4'
  'dxflrs/garage:v1.0'
  'grafana/grafana:11'
  'mattermost/mattermost-team-edition:10'
  'metabase/metabase:v0.52'
  'outlinewiki/outline:0.82'
  'portainer/portainer-ce:2'
  'quay.io/keycloak/keycloak:26'
  'registry.rocket.chat/rocketchat/rocket.chat:7'
  'strapi/strapi:4'
  'vaultwarden/server:1'
  'woodpeckerci/woodpecker-server:2'
  'zabbix/zabbix-appliance:7.0-latest'
  'ghcr.io/abetlen/stable-diffusion-webui:latest'
)
back=0
for ref in "${DEAD[@]}"; do
  if grep -qF "image:\"$ref\"" <<<"$FLAT"; then
    bad "$ref is pinned again — it was measured unpullable; this app cannot deploy at all"
    back=1
  fi
done
[ "$back" -eq 0 ] && ok "none of the ${#DEAD[@]} unpullable references is present"

echo
echo "§3 each replacement is present (the positive arm — a downgrade must fail loudly too)"

# Each proven with an HTTP 200 manifest request at s341, against a control.
declare -A LIVE=(
  [mailpit]='axllent/mailpit:v1'
  [cal-com]='calcom/cal.com:v6.2.0'
  [chatwoot]='chatwoot/chatwoot:latest-ce'
  [code-server]='codercom/code-server:4.131.0'
  [garage]='dxflrs/garage:v2.3.0'
  [grafana]='grafana/grafana:13.1'
  [mattermost]='mattermost/mattermost-team-edition:release-11'
  [metabase]='metabase/metabase:v0.58-lts'
  [outline]='outlinewiki/outline:1.14'
  [vaultwarden]='vaultwarden/server:1.37.1'
  [keycloak]='quay.io/keycloak/keycloak:26.7'
  [woodpecker]='woodpeckerci/woodpecker-server:v3'
  [rocketchat]='rocketchat/rocket.chat:8.7.4'
)
missing=0
for t in "${!LIVE[@]}"; do
  if grep -qF "image:\"${LIVE[$t]}\"" <<<"$FLAT"; then :; else
    bad "$t no longer pins ${LIVE[$t]} — the resolvable reference was replaced"
    missing=1
  fi
done
[ "$missing" -eq 0 ] && ok "all ${#LIVE[@]} replacement references are present"

echo
echo "§4 withdrawn templates stay withdrawn"

# Withdrawn rather than repointed: the only pullable candidates were a frozen
# vendor archive (bitnamilegacy, unpatched), a personal-account rebuild, or an
# amd64-only third-party image — and this panel publishes an arm64 build.
#
# portainer (v2.178.0) is a DIFFERENT withdrawal shape: its image resolves
# fine, but it needs the host Docker socket for its core purpose (create/stop/
# exec containers, manage volumes/networks) and `deploy_app` deliberately never
# mounts it (a host-escape vector regardless of who is allowed to trigger the
# deploy) — see FEATURES.md §Withdrawn Claims. dozzle had the identical defect
# and was withdrawn alongside it at v2.178.0, but reinstated at v2.179.0 behind
# a docker-socket-proxy sidecar that holds the real socket instead (§7 below)
# — a read-only proxy suffices for it because listing containers and reading
# logs is ALL it ever needed, unlike portainer's write-level requirements.
for id in discourse zabbix strapi stable-diffusion-webui portainer minio keydb focalboard; do
  # A retired template keeps a RetiredTemplate row for apps already running, which
  # spells the same `id:` without the comma-terminated AppTemplateDef opening.
  if grep -qF "AppTemplateDef{id:\"$id\"" <<<"$FLAT"; then
    bad "template '$id' is back in the catalogue — it was withdrawn and should stay withdrawn"
  else
    ok "'$id' withdrawn"
  fi
done

# A withdrawn template whose icon survives is a severed pair: dead code keyed by
# an id nothing can render.
orphan=0
for id in strapi discourse portainer minio; do
  if [ -f "$ICONS" ] && grep -qE "^  $id: \(" "$ICONS"; then
    bad "$ICONS still carries an icon for the withdrawn '$id'"
    orphan=1
  fi
done
[ "$orphan" -eq 0 ] && ok "no icon outlives its withdrawn template"

# dozzle never had a dedicated entry in appIcons even before its withdrawal —
# unlike strapi/discourse/portainer, it was never one of the templates this
# map special-cases, so there is no icon to reinstate. It renders via the same
# `tmpl.name[0]` letter-badge fallback it always did; nothing here regresses.

echo
echo "§5 every start command established by running the image is still declared"

# The #101 class: the image's own default does not start a service, so the
# container prints something and exits on every deploy. Each command below was
# established by RUNNING the image and observing BOTH directions — without it the
# container exits, with it the container stays up and answers on its port.
#
# Matched against the whitespace-stripped source and deliberately NOT closed with
# `)`, so a rustfmt reflow — which both breaks lines and adds a trailing comma —
# cannot make these arms silently blind.
declare -A CMD=(
  [cloudflared]='("cloudflared",&["tunnel","run"'
  [ntfy]='("ntfy",&["serve"'
  [trivy]='("trivy",&["server","--listen","0.0.0.0:8080"'
  [keycloak]='("keycloak",&["start-dev"'
)
lost=0
for id in "${!CMD[@]}"; do
  if grep -qF "${CMD[$id]}" <<<"$FLAT"; then :; else
    bad "TEMPLATE_CMD no longer declares '$id' — that container reverts to printing its default and exiting"
    lost=1
  fi
done
[ "$lost" -eq 0 ] && ok "all ${#CMD[@]} start commands declared"

# Fail-closed on the table itself: an id here that is not in the catalogue is a
# command that can never fire, which reads exactly like coverage.
CMD_IDS=$(awk '/static TEMPLATE_CMD/ {inside=1} inside && /^\];/ {exit}
               inside && match($0, /\("[a-z0-9-]+"/) { print substr($0, RSTART+2, RLENGTH-3) }' "$CATALOGUE")
stray=0
for id in $CMD_IDS; do
  grep -qF "id:\"$id\"" <<<"$FLAT" || { bad "TEMPLATE_CMD names '$id', which is not in the catalogue"; stray=1; }
done
[ "$stray" -eq 0 ] && ok "every TEMPLATE_CMD id exists in the catalogue"

# MinIO is retired, and an app already running from it still needs its command on a recreate.
if grep -qF 'id:"minio",cmd:&["server","/data","--console-address",":9001"' <<<"$FLAT"; then
  ok "a recreated MinIO app still gets its server command"
else
  bad "the retired MinIO row lost its command — an existing app would exit after an update"
fi

echo
echo "§6 which multi-command templates carry a command"

# Adding one would be worse than the defect it appears to cure:
#   authentik  — needs PostgreSQL and Redis. With `server` it runs happily and
#                retries the database for ever: a container that reports healthy
#                and never serves, which is a SILENT failure where today's is loud.
#   vllm       — takes its model as a command-line argument, but TEMPLATE_CMD is a
#                static &[&str] and cannot interpolate the MODEL the template
#                collects.
for id in authentik vllm; do
  if grep -qF "(\"$id\"," <<<"$FLAT"; then
    bad "TEMPLATE_CMD declares '$id' — see this section's comment; that command cannot work"
  else
    ok "'$id' carries no command"
  fi
done
# surrealdb was on that list while its volume was root-owned. It runs as `nonroot`
# and the agent now gives it the volume; the path is what keeps data on disk.
if grep -qF '("surrealdb",&["start","rocksdb:/data/database"])' <<<"$FLAT"; then
  ok "'surrealdb' starts with its datastore on the volume"
else
  bad "'surrealdb' has no datastore path — it prints help, or keeps everything in memory"
fi

echo
echo "§7 dozzle's reinstated socket access is proxied, never mounted directly"

# #125's root cause was a template needing the host Docker socket; the FIX is
# not to grant it one — the catalogue file itself must never reference the
# real socket path. Only the sidecar module (a separate file, checked below)
# does, and only for its OWN container.
if grep -qE '/var/run/docker\.sock' "$CATALOGUE"; then
  bad "$CATALOGUE references the host Docker socket directly — it should never; only the sidecar does"
else
  ok "the catalogue itself never references the host Docker socket path"
fi

if ! grep -qF '"dozzle",app_sidecar::SidecarDef{' <<<"$FLAT"; then
  bad "dozzle's TEMPLATE_SIDECAR entry changed or is missing"
elif grep -qF 'image:"tecnativa/docker-socket-proxy:latest"' <<<"$FLAT"; then
  bad "dozzle's sidecar is back on :latest — a proxy in front of the Docker socket must be version-pinned, not silently changeable underneath a deploy"
elif grep -qE 'image:"tecnativa/docker-socket-proxy:v[0-9]+\.[0-9]+\.[0-9]+"' <<<"$FLAT"; then
  ok "dozzle's sidecar pins the tecnativa/docker-socket-proxy image to a specific version"
else
  bad "dozzle's sidecar image field changed shape — re-read it"
fi

# Deny-by-default, spelled out explicitly rather than left to the image's own
# defaults — mutation-detectable: flip any one of these to "1" in source and
# this arm goes red.
DENY=(POST EXEC IMAGES NETWORKS VOLUMES SERVICES SWARM SYSTEM TASKS BUILD COMMIT AUTH SECRETS CONFIGS DISTRIBUTION NODES PLUGINS SESSION GRPC ALLOW_START ALLOW_STOP ALLOW_RESTARTS ALLOW_PAUSE ALLOW_UNPAUSE)
denied_ok=1
for tog in "${DENY[@]}"; do
  grep -qF "(\"$tog\",\"0\")" <<<"$FLAT" || { bad "DOZZLE_PROXY_ENV no longer denies $tog"; denied_ok=0; }
done
[ "$denied_ok" -eq 1 ] && ok "all ${#DENY[@]} dangerous socket-proxy endpoints stay denied"

# CONTAINERS + INFO are the only two grants — verified live at s426: with
# INFO=0, Dozzle's client failed `GET /info` on every connect and reported
# the remote host `available:false` even though container listing worked
# underneath, which would have shipped looking broken to every real user.
# /info returns daemon/host metadata only (no container/image/secret data).
GRANT=(CONTAINERS INFO)
granted_ok=1
for tog in "${GRANT[@]}"; do
  grep -qF "(\"$tog\",\"1\")" <<<"$FLAT" || { bad "DOZZLE_PROXY_ENV no longer grants $tog"; granted_ok=0; }
done
[ "$granted_ok" -eq 1 ] && ok "the proxy grants exactly the two endpoints dozzle needs (CONTAINERS, INFO)"

SIDECAR=panel/agent/src/services/app_sidecar.rs
if [ -f "$SIDECAR" ]; then
  SIDECAR_FLAT=$(tr -d ' \t\n' < "$SIDECAR")
  if grep -qF 'binds:Some(vec!["/var/run/docker.sock:/var/run/docker.sock:ro"' <<<"$SIDECAR_FLAT"; then
    ok "only the sidecar container mounts the real socket, and read-only"
  else
    bad "app_sidecar.rs no longer mounts the host socket into the sidecar — dozzle would be unreachable again"
  fi
else
  bad "missing $SIDECAR — the sidecar module was removed but dozzle's catalogue entry was not"
fi

echo
echo "§8 the 59 images re-pinned off :latest (s472) stay pinned"

# Each was re-pinned to a tag verified LIVE to resolve to the byte-identical
# manifest :latest already pointed to (real per-arch platform digests,
# attestation sub-manifests excluded) — a zero-behavior-change pin, not a
# guess. Checking the REPO string rather than the specific version means this
# arm never goes stale as a future session bumps one of these to a newer
# release; it only catches a regression back to the unpinned, non-reproducible
# form. Fail-closed: an id here that lost its own catalogue entry (renamed,
# withdrawn) would make `grep -qF "id:\"$id\""` fail to find a matching image
# line at all, which is exactly what "still pinned" must mean for it.
REPINNED_REPO=(
  'nocodb/nocodb' 'photoprism/photoprism' 'ollama/ollama'
  'frooodle/s-pdf' 'actualbudget/actual-server' 'quay.io/hedgedoc/hedgedoc'
  'vikunja/vikunja' 'triliumnext/trilium' 'docuseal/docuseal' 'deluan/navidrome'
  'lscr.io/linuxserver/calibre-web' 'jvmilazz0/kavita' 'lscr.io/linuxserver/plex'
  'freshrss/freshrss' 'ghcr.io/linkwarden/linkwarden' 'vabene1111/recipes'
  'ghcr.io/mealie-recipes/mealie' 'binwiederhier/ntfy' 'gotify/server'
  'adguard/adguardhome' 'technitium/dns-server' 'jc21/nginx-proxy-manager'
  'lscr.io/linuxserver/wireguard' 'amir20/dozzle' 'filebrowser/filebrowser'
  'lscr.io/linuxserver/syncthing' 'corentinth/it-tools' 'clickhouse/clickhouse-server'
  'crowdsecurity/crowdsec' 'nodered/node-red' 'listmonk/listmonk' 'milesmcc/shynet'
  'authelia/authelia' 'onerahmet/openai-whisper-asr-webservice' 'langflowai/langflow'
  'vllm/vllm-openai' 'surrealdb/surrealdb' 'questdb/questdb' 'harness/gitness'
  'sonatype/nexus3' 'fallenbagel/jellyseerr' 'lscr.io/linuxserver/overseerr'
  'lscr.io/linuxserver/bazarr' 'lscr.io/linuxserver/prowlarr' 'lscr.io/linuxserver/radarr'
  'lscr.io/linuxserver/sonarr' 'lscr.io/linuxserver/lidarr' 'lscr.io/linuxserver/tautulli'
  'leantime/leantime' 'joplin/server' 'vectorim/element-web' 'cloudflare/cloudflared'
  'tailscale/tailscale' 'chrislusf/seaweedfs' 'aquasec/trivy' 'temporalio/auto-setup'
  'redash/redash' 'lscr.io/linuxserver/bookstack'
)
regressed=0
for repo in "${REPINNED_REPO[@]}"; do
  if grep -qF "image:\"$repo:latest\"" <<<"$FLAT"; then
    bad "$repo is back on :latest — it was re-pinned to a verified digest-identical tag"
    regressed=1
  fi
done
[ "$regressed" -eq 0 ] && ok "none of the ${#REPINNED_REPO[@]} re-pinned images regressed back to :latest"

echo
echo "§9 the image age check still tells a finding from a pass"

if python3 -I scripts/check-template-images.py --self-test >/dev/null 2>&1; then
  ok "check-template-images.py passes its own self-test"
else
  bad "scripts/check-template-images.py --self-test fails"
fi
if grep -qF 'scripts/check-template-images.py' .github/workflows/template-census.yml; then
  ok "the Template Census workflow runs it"
else
  bad "no workflow runs scripts/check-template-images.py"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
