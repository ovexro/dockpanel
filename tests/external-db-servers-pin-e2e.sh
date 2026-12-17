#!/usr/bin/env bash
# Regression pins (GH #225): databases on external servers.
#
# An external database has no container. Every path that used to reach a
# database by `docker exec dockpanel-db-{name}` must route an external row to the
# agent's `/external-db/*` routes instead, and those routes must be NEW routes:
# a pre-upgrade agent then answers 404 rather than `docker exec`-ing into
# whatever local container happens to share the name.
#
# SOURCE pins, no running panel needed.   run: bash tests/external-db-servers-pin-e2e.sh
# The live half (provision, query, dump, restore, reset, drop against real
# PostgreSQL 17, MySQL 8.4 and MariaDB 11) is the agent's ignored test suite:
#   cargo test --manifest-path panel/agent/Cargo.toml external_db::tests::live -- --ignored --test-threads=1
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$REPO/panel/backend/src"
A="$REPO/panel/agent/src"
MIG=$(ls "$REPO"/panel/backend/migrations/*_external_database_servers.sql 2>/dev/null | head -1)

PASS=0
FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
# Strip // comments so a pin never matches the prose narrating it.
code() { sed -E 's@//.*$@@' "$@"; }
# Match against a captured string, never a pipeline into `grep -q` (a pipefail
# hazard: grep -q exits early and the writer dies of SIGPIPE).
has()  { grep -qE -- "$2" <<< "$1"; }
hasf() { grep -qF -- "$2" <<< "$1"; }

echo "── 1. schema ──"
if [ -n "$MIG" ] && [ -f "$MIG" ]; then ok "migration present ($(basename "$MIG"))"; else bad "external database migration missing"; MIG=/dev/null; fi
grep -q "chk_databases_external_no_container" "$MIG" \
  && ok "an external row can hold no container and no port" \
  || bad "chk_databases_external_no_container missing"
grep -q "idx_databases_external_provisioned_name" "$MIG" \
  && ok "two provisioned databases cannot share a name on one server" \
  || bad "provisioned-name unique index missing"
grep -q "chk_eds_admin_pair" "$MIG" \
  && ok "the admin login is all-or-nothing" \
  || bad "chk_eds_admin_pair missing"

echo "── 2. the agent's external routes are new routes, outside /db-backups ──"
R="$A/routes/external_db.rs"
RC=$(code "$R")
for route in test provision drop query reset-password dump 'restore/{db_name}/{filename}'; do
  if hasf "$RC" "\"/external-db/$route\""; then ok "agent route /external-db/$route"; else bad "agent route /external-db/$route missing"; fi
done
if has "$(code "$A/routes/database_backup.rs" "$A/routes/database.rs")" '"/(db-backups|databases)/external'; then
  bad "an external route sits under a container prefix (name collision with {db_name})"
else
  ok "no external route under /databases or /db-backups"
fi
grep -q "routes::external_db::router()" "$A/main.rs" && ok "the external router is mounted" || bad "external router not mounted"

echo "── 3. one client builder; no password on argv ──"
S="$A/services/external_db.rs"
SC=$(code "$S")
# Two docker calls: the `docker run` builder, and the `docker rm -f` that
# removes a client container whose caller gave up (ClientContainer::drop).
n=$(grep -c 'safe_command("docker")' <<< "$SC")
r=$(grep -c '\.arg("run")' <<< "$SC")
[ "$n" -eq 2 ] && [ "$r" -eq 1 ] && hasf "$SC" '.args(["rm", "-f", &name])' \
  && ok "exactly one docker client builder in external_db.rs" || bad "docker client built in $r places, $n docker calls (want 1 run + 1 rm)"
hasf "$SC" '"--env-file"' && ok "credentials travel in an env-file" || bad "client_command does not use --env-file"
if has "$SC" '"-p(assword)?=|--password'; then bad "a password flag appears on a client argv"; else ok "no password flag on any client argv"; fi
PROV=$(sed -n '/fn provision_sql/,/^}/p' <<< "$SC")
if [ -z "$PROV" ]; then bad "provision_sql not found"
elif hasf "$PROV" 'IF NOT EXISTS'; then bad "provisioning uses IF NOT EXISTS (would adopt an existing database)"
else ok "provisioning never adopts (no IF NOT EXISTS in provision_sql)"; fi

echo "── 4. site archives fail closed on an old agent ──"
has "$(grep -A1 'serde(default)' <<< "$(code "$A/services/backups.rs")")" 'pub remote: Option<' \
  && ok "DbSpec.remote is serde(default)" || bad "DbSpec.remote missing or not serde(default)"
hasf "$(code "$B/services/db_target.rs")" 'dockpanel-extdb-' \
  && ok "external specs name a container nothing creates" || bad "external site-archive spec lost its sentinel container name"
OUT=$(grep -rn 'dockpanel-extdb-' "$A" "$B" --include=*.rs | grep -v 'services/db_target.rs' | grep -v 'services/backups.rs' | grep -v '//' || true)
if [ -n "$OUT" ]; then
  bad "dockpanel-extdb- appears outside the resolver (something may create it)"
else
  ok "dockpanel-extdb- is only ever a sentinel"
fi

echo "── 5. every backend path routes external rows away from containers ──"
for f in routes/databases.rs routes/backup_orchestrator.rs services/backup_policy_executor.rs routes/backups.rs; do
  if has "$(code "$B/$f")" 'is_external\(\)|external_query_body|external_reset_body|site_archive_spec|external_server_id'; then
    ok "$f consults the external target"
  else
    bad "$f never checks whether a database is external"
  fi
done
hasf "$(code "$B/routes/databases.rs")" 'if let DbTarget::Container { container_id } = &info.target' \
  && ok "the empty-container guard (H1) still applies to container rows" \
  || bad "get_db_info lost its empty-container guard"
grep -q '"/external-db/query"' "$B/routes/databases.rs" && ok "SQL browser reaches /external-db/query" || bad "query path for external rows missing"
grep -q '"/external-db/reset-password"' "$B/routes/databases.rs" && ok "password reset reaches /external-db/reset-password" || bad "reset path for external rows missing"
grep -q '"/external-db/provision"' "$B/routes/databases.rs" && ok "create provisions through /external-db/provision" || bad "provision path missing"
grep -q '"/external-db/drop"' "$B/routes/databases.rs" && ok "remove can drop through /external-db/drop" || bad "drop path missing"

echo "── 6. dropping remote data is explicit, admin-only, provisioned-only ──"
REM=$(code "$B/routes/databases.rs" | sed -n '/^pub async fn remove(/,/^}/p')
hasf "$REM" 'opts.drop_remote' && ok "drop needs ?drop_remote" || bad "remove drops without being asked"
hasf "$REM" 'require_admin' && ok "drop is admin-only" || bad "drop is not admin-gated"
hasf "$REM" 'mode != "provisioned"' && ok "a linked database is never dropped" || bad "linked databases can be dropped"

echo "── 7. secrets ──"
E="$B/routes/external_db_servers.rs"
EC=$(code "$E")
STRUCT=$(sed -n '/pub struct ExternalDbServer {/,/^}/p' <<< "$EC")
if [ -z "$STRUCT" ]; then
  bad "ExternalDbServer struct not found"
elif hasf "$STRUCT" 'admin_password'; then
  bad "the API response struct carries the admin password"
else
  ok "the response struct has no password field"
fi
hasf "$EC" 'None | Some(MASK) => stored.1.clone()' \
  && ok "a masked update carries the stored ciphertext verbatim" || bad "masked update no longer carries the ciphertext"
grep -q '("external_db_servers", "id", "admin_password_enc")' "$B/services/credential_reencrypt.rs" \
  && ok "the re-key sweep covers external_db_servers.admin_password_enc" || bad "credential census misses the admin password"
has "$EC" 'state\.agents\.for_server|online_fleet' \
  && ok "the connection test runs from the host(s) that will use the server" || bad "the test dispatches without a host"

echo "── 8. review fixes ──"
XS=$(code "$A/services/external_db.rs")
hasf "$XS" '"--system-command=OFF"' && hasf "$XS" '"--sandbox"' \
  && ok "mysql / mariadb clients run with their shell commands off" || bad "client shell commands are on"
hasf "$XS" '"--cap-drop=ALL"' && ok "the host-network client has no capabilities" || bad "client keeps capabilities"
hasf "$XS" 'sql.trim_start().starts_with' && ok "the SQL browser refuses psql meta-commands" || bad "psql meta-commands reach psql -c"
hasf "$XS" 'pump_pg_restricted(src, dst,' && hasf "$XS" 'restrict {key}' \
  && ok "a PostgreSQL restore runs psql in restricted mode" || bad "restore feeds the dump to an unrestricted psql"
hasf "$XS" 'tokio::join!(client.wait_with_output(), feed)' \
  && ok "restore drains the client while gunzip runs" || bad "restore waits on gunzip first (pipe deadlock)"
hasf "$XS" '"postgres" => format!("postgres:{PG_CLIENT_MAJOR}-alpine")' \
  && ok "the PostgreSQL client is the newest, never a stored (stale) version" || bad "client image follows the stored server version"
PE=$(code "$B/services/backup_policy_executor.rs")
if hasf "$PE" 'let (dump_path, body) = if external_server_id.is_some() {' && ! hasf "$PE" '.filter(|i| i.is_external())'; then
  ok "a failed external lookup in a policy run is a failure, not docker exec"
else
  bad "policy executor falls back to a container dump on a lookup error"
fi
DB=$(code "$B/routes/databases.rs")
has "$DB" 'post_long\(agent_path, .*EXTERNAL_DB_ADMIN_TIMEOUT_SECS' \
  && ok "provision / link wait the agent's full worst case" || bad "provision uses the 60s agent call"
hasf "$DB" 'IS NOT DISTINCT FROM $2 LIMIT 1' \
  && ok "a database name is unique per host (shared dump folder)" || bad "same-named databases can share a host's dump folder"
hasf "$DB" 'body.external_server_id.is_some() && body.external_mode.as_deref() == Some("linked")' \
  && ok "only a real linked request skips the reserved-name rule" || bad "external_mode alone skips the reserved-name rule"
grep -q 'user_id UUID REFERENCES users(id) ON DELETE SET NULL' "$MIG" \
  && ok "deleting the registering admin keeps the server" || bad "external_db_servers.user_id cascades (user delete fails)"
SB=$(code "$B/routes/backups.rs")
hasf "$SB" "the site's external databases could not be read" \
  && ok "a failed external read makes a site backup partial, not complete" || bad "a failed external read is silently 'no databases'"

echo "── 9. second review fixes ──"
N=$(grep -c 'run_to_completion(async move' <<<"$DB")
hasf "$DB" 'tokio::spawn(fut).await' && [ "$N" -ge 3 ] \
  && ok "provision, drop and reset finish their bookkeeping past the router's 300s cut ($N)" \
  || bad "an external admin call is cut with its handler ($N detached)"
ES=$(code "$B/routes/external_db_servers.rs")
hasf "$ES" 'user_host != current.user_host' \
  && ok "the login host part is locked while databases use the server" || bad "user_host can change under provisioned logins"
hasf "$DB" 'is also linked by' && hasf "$DB" 'WHERE me.id = $1) AND d.name = $2 AND d.id <> $3' \
  && ok "drop on server is refused while another row links the same database" || bad "drop on server ignores other links"
hasf "$XS" '--ssl-ca={MYSQL_IMAGE_CA_BUNDLE}' \
  && ok "MySQL verify-full names a CA bundle" || bad "MySQL VERIFY_IDENTITY runs with no CA (ERROR 2026)"
hasf "$PE" 'EXTERNAL_DB_DUMP_TIMEOUT_SECS' && hasf "$(code "$B/services/agent.rs")" 'pub const EXTERNAL_DB_DUMP_TIMEOUT_SECS: u64 = 960;' \
  && ok "a scheduled external dump waits past the agent's pull + dump" || bad "external dump retried inside the agent's own budget"
hasf "$XS" '"dockpanel-dbclient-{}"' && hasf "$XS" '.args(["rm", "-f", &name])' \
  && ok "client containers are named and force-removed when their caller gives up" || bad "a timed-out client container keeps running"
RS=$(sed -n '/^pub async fn restore(/,/^}/p' "$A/services/external_db.rs" | code)
if ! grep -q 'single-transaction' <<<"$RS" && hasf "$XS" 'if source_ok.await {'; then
  ok "a cut-off PostgreSQL restore ends without COMMIT (rolled back)"
else
  bad "psql commits whatever arrived before the restore was cut"
fi
for f in backup_verify.rs backup_drill.rs; do
  hasf "$(code "$A/services/$f")" 'external_db::mysql_scratch(backup_path)' \
    && ok "$f restores a mysqldump file into MySQL, not MariaDB" || bad "$f restores mysqldump files into mariadb:11"
done

echo "── 10. merge review fixes ──"
hasf "$XS" 'my_grant_target(name, literal_grants)' && hasf "$XS" "SHOW GLOBAL VARIABLES LIKE 'partial_revokes';" \
  && ok "a MySQL grant cannot match a neighbouring database" || bad "the grant treats _ in a database name as a wildcard"
hasf "$XS" 'a.push("--binary-mode".to_string());' \
  && ok "mysql / mariadb clients cannot be re-pointed with connect" || bad "SQL can move the host-network client with connect"
hasf "$XS" 'if in_preamble && bare == PG17_TIMEOUT_LINE' || hasf "$XS" 'in_preamble && bare == PG17_TIMEOUT_LINE' \
  && ok "a dump restores into a PostgreSQL older than pg_dump 17" || bad "SET transaction_timeout fails every restore before PostgreSQL 17"
hasf "$ES" 'let repointed = host != current.host || port != current.port;' \
  && ok "a stored admin password does not follow a new host" || bad "a host change keeps the stored admin password"

echo "── 10. password policy ──"
DBP=$(code "$B/routes/databases.rs")
if hasf "$DBP" 'let password = external_db_password();' && hasf "$DBP" 'if info.is_external() {
        external_db_password()'; then
  ok "provisioned and reset external passwords meet MySQL validate_password (ERROR 1819)"
else
  bad "an external login gets a bare hex password (fails validate_password MEDIUM)"
fi

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
