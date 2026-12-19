use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use uuid::Uuid;

use crate::auth::{AuthUser, ServerScope};
use crate::error::{internal_error, err, agent_error, paginate, require_admin, ApiError};
use crate::services::agent::AgentError;
use crate::services::db_target::{DbInfo, DbRow, DbTarget, DB_TARGET_COLUMNS, DB_TARGET_JOINS};
use crate::AppState;

/// Hard per-account cap on total databases, independent of any reseller quota.
/// Bounds how much of the shared, host-wide DB port pool + host RAM a single
/// tenant can consume so one account cannot deny database creation to everyone.
const MAX_DATABASES_PER_USER: i64 = 25;

/// Database names that collide with a system/admin identity. Since v2.20.0 the tenant
/// `{name}` becomes a real postgres role that OWNS database `{name}` (M1: the tenant is
/// no longer the cluster superuser), so a name matching the cluster's own superuser /
/// template DBs (postgres) or system schemas (mariadb) must be rejected. Case-insensitive.
fn is_reserved_db_name(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        "postgres",
        "template0",
        "template1",
        "mysql",
        "sys",
        "information_schema",
        "performance_schema",
    ];
    let lower = name.to_ascii_lowercase();
    RESERVED.contains(&lower.as_str())
}

/// Convert an agent error to a user-facing error for SQL operations.
/// Unlike `agent_error()`, this passes through the actual SQL error message.
fn sql_error(e: AgentError) -> ApiError {
    match e {
        AgentError::Status(_code, body) => {
            // Try to extract "error" field from agent JSON response
            let msg = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str().map(String::from)))
                .unwrap_or(body);
            // Strip the Docker-daemon infra prefix so only the DB engine's SQL
            // diagnostic is surfaced (don't leak container/daemon internals).
            let msg = msg
                .strip_prefix("Error response from daemon: ")
                .unwrap_or(&msg)
                .to_string();
            err(StatusCode::BAD_REQUEST, &msg)
        }
        other => agent_error("SQL query", other),
    }
}

#[derive(serde::Deserialize)]
pub struct ListQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(serde::Deserialize)]
pub struct CreateDbRequest {
    /// Exactly one of `site_id` / `stack_id` must be set — see `resolve_owner`.
    pub site_id: Option<Uuid>,
    pub stack_id: Option<Uuid>,
    pub name: String,
    pub engine: Option<String>,
    /// GH #225: put the database on a registered external server instead of in a
    /// container. Admin only.
    #[serde(default)]
    pub external_server_id: Option<Uuid>,
    /// `"provisioned"` (create database + login on the server with its admin
    /// login) or `"linked"` (an existing database, by its own login).
    #[serde(default)]
    pub external_mode: Option<String>,
    /// Linked mode only: the existing database's login.
    #[serde(default)]
    pub db_user: Option<String>,
    /// Linked mode only: that login's password.
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct Database {
    pub id: Uuid,
    pub site_id: Option<Uuid>,
    pub stack_id: Option<Uuid>,
    pub name: String,
    pub engine: String,
    pub db_user: String,
    pub container_id: Option<String>,
    pub port: Option<i32>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// GH #225: set when the database lives on an external server.
    pub external_server_id: Option<Uuid>,
    pub external_mode: Option<String>,
    pub external_server_name: Option<String>,
    pub external_host: Option<String>,
}

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct LocalDbServer {
    pub id: Uuid,
    pub server_id: Uuid,
    pub name: String,
    pub engine: String,
    pub server_version: Option<String>,
}

/// Whether a non-admin site owner may provision a database on an external server.
///
/// Non-admins can only provision new databases (`provisioned`) on the host's
/// tracked native Local MySQL server (`servers.local_mysql_server_id`), never
/// link existing databases or touch manually registered external DB servers.
fn can_non_admin_use_external_server(
    is_tracked_local_mysql: bool,
    mode: &str,
    requested_engine: Option<&str>,
) -> bool {
    is_tracked_local_mysql
        && mode == "provisioned"
        && requested_engine.map_or(true, |e| e == "mysql")
}

/// Shared predicate defining a valid, provisionable native host Local MySQL
/// registration. Requires `servers s` and `external_db_servers eds` in scope:
/// tracked by `s.local_mysql_server_id`, pinned to the same host, MySQL engine,
/// loopback address only, admin credentials stored, and not marked non-provisionable.
const TRACKED_LOCAL_MYSQL_PREDICATE: &str = "eds.id = s.local_mysql_server_id \
    AND eds.server_id = s.id \
    AND eds.engine = 'mysql' \
    AND lower(eds.host) IN ('127.0.0.1', 'localhost', '::1') \
    AND eds.admin_password_enc IS NOT NULL \
    AND COALESCE(eds.can_provision, true)";

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct DatabaseSiteOption {
    pub id: Uuid,
    pub domain: String,
    pub server_id: Option<Uuid>,
}

/// GET /api/databases/local-servers — List native host MySQL servers available
/// for self-service database provisioning on servers where the caller owns a site
/// (or servers managed by an admin). Returns minimal non-sensitive metadata only.
pub async fn list_local_servers(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<Vec<LocalDbServer>>, ApiError> {
    let rows: Vec<LocalDbServer> = sqlx::query_as(&format!(
        "SELECT eds.id, s.id AS server_id, eds.name, eds.engine, eds.server_version \
         FROM servers s \
         JOIN external_db_servers eds ON eds.id = s.local_mysql_server_id \
         WHERE {TRACKED_LOCAL_MYSQL_PREDICATE} \
           AND ( \
             EXISTS (SELECT 1 FROM users u WHERE u.id = $1 AND u.role = 'admin' AND (s.is_local OR s.user_id = u.id)) \
             OR EXISTS (SELECT 1 FROM sites st WHERE st.server_id = s.id AND st.user_id = $1) \
           ) \
         ORDER BY eds.name",
    ))
    .bind(claims.sub)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list local db servers", e))?;

    Ok(Json(rows))
}

/// GET /api/databases/sites — Sites the caller may target on the Databases page.
///
/// Admins follow the active server selector (`ServerScope`), matching `/api/sites`.
/// Non-admins have no server switcher and cannot set `X-Server-Id` for remote
/// servers they do not own, so they receive all sites they own across hosts.
pub async fn list_sites(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, _agent): ServerScope,
) -> Result<Json<Vec<DatabaseSiteOption>>, ApiError> {
    let all_owned_hosts = claims.role != "admin";
    let rows: Vec<DatabaseSiteOption> = sqlx::query_as(
        "SELECT id, domain, server_id FROM sites \
         WHERE user_id = $1 AND ($3 OR server_id = $2) \
         ORDER BY created_at DESC LIMIT 200",
    )
    .bind(claims.sub)
    .bind(server_id)
    .bind(all_owned_hosts)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list database sites", e))?;

    Ok(Json(rows))
}

/// GET /api/databases — List all databases for the current user.
pub async fn list(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, _agent): ServerScope,
    Query(params): Query<ListQuery>,
) -> Result<Json<Vec<Database>>, ApiError> {
    let (limit, offset) = paginate(params.limit, params.offset);
    let all_owned_hosts = claims.role != "admin";

    // Same admin-widening create() already grants (helpers::SITE_CALLER_PREDICATE) —
    // without it, a database an admin creates on a tenant's site via the local-box
    // arm becomes invisible to its own creator (v2.216.0 audit finding).
    //
    // Non-admins have no server switcher (ServerContext defaults to local and
    // ServerScope rejects foreign remote headers), so their own rows are returned
    // across all hosts where they own a site.
    let dbs: Vec<Database> = sqlx::query_as(
        "SELECT d.id, d.site_id, d.stack_id, d.name, d.engine, d.db_user, d.container_id, d.port, d.created_at, \
         d.external_server_id, d.external_mode, eds.name AS external_server_name, eds.host AS external_host \
         FROM databases d \
         LEFT JOIN sites s ON d.site_id = s.id \
         LEFT JOIN docker_stacks st ON d.stack_id = st.id \
         LEFT JOIN external_db_servers eds ON d.external_server_id = eds.id \
         WHERE ( \
           (COALESCE(s.user_id, st.user_id) = $1 AND ($5 OR COALESCE(s.server_id, st.server_id) = $2)) \
           OR (EXISTS (SELECT 1 FROM users u, servers sv \
               WHERE u.id = $1 AND u.role = 'admin' AND sv.id = COALESCE(s.server_id, st.server_id) \
               AND (sv.is_local OR sv.user_id = u.id)) \
               AND COALESCE(s.server_id, st.server_id) = $2) \
         ) \
         ORDER BY d.created_at DESC LIMIT $3 OFFSET $4",
    )
    .bind(claims.sub)
    .bind(server_id)
    .bind(limit)
    .bind(offset)
    .bind(all_owned_hosts)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list databases", e))?;

    Ok(Json(dbs))
}

/// Resolve the host + a caller-facing label for a database's owner — a site or a
/// stack (GH #64: standalone DB provisioning), exactly one of which the caller must
/// supply. The label only names `agent_for_site_server`'s refusal log line; no domain
/// is loaded on these paths, so callers still identify the target by database name.
async fn resolve_owner(
    state: &AppState,
    site_id: Option<Uuid>,
    stack_id: Option<Uuid>,
    user_id: Uuid,
) -> Result<(Option<Uuid>, String, Uuid), ApiError> {
    match (site_id, stack_id) {
        (Some(sid), None) => {
            let row: Option<(Option<Uuid>, String, Uuid)> = sqlx::query_as(&format!(
                "SELECT s.server_id, s.domain, s.user_id FROM sites s WHERE {}",
                crate::helpers::SITE_CALLER_PREDICATE
            ))
            .bind(sid)
            .bind(user_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("resolve database owner", e))?;
            row.ok_or_else(|| err(StatusCode::NOT_FOUND, "Site not found"))
        }
        (None, Some(kid)) => {
            let row: Option<(Option<Uuid>, String, Uuid)> = sqlx::query_as(&format!(
                "SELECT st.server_id, st.name, st.user_id FROM docker_stacks st WHERE {}",
                crate::helpers::STACK_CALLER_PREDICATE
            ))
            .bind(kid)
            .bind(user_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("resolve database owner", e))?;
            row.ok_or_else(|| err(StatusCode::NOT_FOUND, "Stack not found"))
        }
        _ => Err(err(
            StatusCode::BAD_REQUEST,
            "Specify exactly one of site_id or stack_id",
        )),
    }
}

/// POST /api/databases — Create a new database.
pub async fn create(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(body): Json<CreateDbRequest>,
) -> Result<(StatusCode, Json<Database>), ApiError> {
    // Verify ownership — and take the host from the same row while we are here. The
    // container is created on whichever host the handle points at and then recorded
    // against this owner, so a misdispatch leaves a `databases` row naming a
    // container that does not exist on the owner's own machine, while the wrong
    // machine keeps the container and the port. The row that decides WHICH OWNER has
    // to decide WHICH HOST too.
    let (owner_server_id, owner_label, owner_user_id) =
        resolve_owner(&state, body.site_id, body.stack_id, claims.sub).await?;

    let agent =
        crate::helpers::agent_for_site_server(&state, owner_server_id, &owner_label).await?;

    // Hard per-account cap on total databases (independent of reseller quota) so a
    // single tenant cannot exhaust the shared, host-wide DB port pool / host RAM.
    // Counts both site-owned and stack-owned rows (COALESCE — chk_databases_owner
    // guarantees exactly one of the two joins matches per row).
    let (db_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM databases d \
         LEFT JOIN sites s ON d.site_id = s.id \
         LEFT JOIN docker_stacks st ON d.stack_id = st.id \
         WHERE COALESCE(s.user_id, st.user_id) = $1",
    )
    .bind(owner_user_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("create databases", e))?;
    if db_count >= MAX_DATABASES_PER_USER {
        return Err(err(
            StatusCode::FORBIDDEN,
            &format!("Database limit reached ({MAX_DATABASES_PER_USER} per account)"),
        ));
    }

    // Validate name
    if body.name.is_empty() || body.name.len() > 63 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid database name"));
    }
    if !body
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Database name must be alphanumeric with underscores",
        ));
    }
    // ⛔ The AGENT is the authority on this name — it is what creates the
    // container — and its `is_valid_name` demands an alphanumeric FIRST
    // character. Without this clause the panel accepted `_mydata`, called the
    // agent, and handed the operator the agent's own refusal: a form the product
    // had just validated, answered by a machine. The rule belongs where the
    // person typing it can read it.
    //
    // ⚠ The 63 above is NOT the same divergence and must not be "aligned" to the
    // agent's 64: a PostgreSQL identifier is 63 bytes, so 63 is the cross-engine
    // cap and the stricter side is the correct one. It refuses in the panel's own
    // words, which is the behaviour this clause exists to produce.
    if !body
        .name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Database name must start with a letter or a number",
        ));
    }

    // A LINKED database is one that already exists on someone else's server —
    // managed services often hand out `postgres` itself — so the reserved-name
    // rule, which protects container bootstrap identities, does not apply to it.
    // External fields only mean anything together: a mode with no server would
    // otherwise skip the reserved-name rule and fall through to the container path.
    if body.external_server_id.is_none()
        && (body.external_mode.is_some() || body.db_user.is_some() || body.password.is_some())
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "external_mode, db_user and password apply only with external_server_id",
        ));
    }
    let linked_external =
        body.external_server_id.is_some() && body.external_mode.as_deref() == Some("linked");
    if !linked_external && is_reserved_db_name(&body.name) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Database name is reserved (system/admin name)",
        ));
    }

    // Check uniqueness per-owner (site OR stack — whichever the caller supplied;
    // resolve_owner already refused a request naming both or neither).
    let existing: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM databases WHERE site_id IS NOT DISTINCT FROM $1 \
         AND stack_id IS NOT DISTINCT FROM $2 AND name = $3",
    )
    .bind(body.site_id)
    .bind(body.stack_id)
    .bind(&body.name)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("create databases", e))?;

    if existing.is_some() {
        return Err(err(
            StatusCode::CONFLICT,
            "Database name already exists for this owner",
        ));
    }

    // A name is also unique per HOST: dumps live in
    // /var/backups/dockpanel/databases/{name}/ on the owner's host, so two
    // databases of one name there (any owner, container or external) would see
    // and restore each other's dumps. Docker's container names used to enforce
    // this for container databases; an external one has no container.
    {
        let clash: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM databases d \
             LEFT JOIN sites s ON d.site_id = s.id \
             LEFT JOIN docker_stacks st ON d.stack_id = st.id \
             WHERE d.name = $1 \
             AND COALESCE(s.server_id, st.server_id) IS NOT DISTINCT FROM $2 LIMIT 1",
        )
        .bind(&body.name)
        .bind(owner_server_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("create databases", e))?;
        if clash.is_some() {
            return Err(err(
                StatusCode::CONFLICT,
                "A database with this name already exists on this server. Pick another name.",
            ));
        }
    }

    if body.external_server_id.is_some() {
        return create_external(&state, &claims, &body, owner_server_id, owner_user_id, &agent).await;
    }

    let engine = body.engine.as_deref().unwrap_or("postgres");
    if !["postgres", "mysql", "mariadb"].contains(&engine) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Engine must be postgres, mysql, or mariadb",
        ));
    }

    // Generate password and find available port
    let password = uuid::Uuid::new_v4().to_string().replace('-', "");
    let port = find_available_port(&state, engine).await?;

    // Encrypt the password before storing in the database
    let encrypted_password = crate::services::secrets_crypto::encrypt_credential(&password, &state.config.jwt_secret)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Encryption failed: {e}")))?;

    // Atomically reserve one slot against the site/stack owner's reseller quota (if any).
    // Symmetric with remove() and sites::remove() so admin-assisted provisioning and
    // deletion always charge and release the same reseller profile.
    let reserved_quota = reserve_reseller_db_slot(&state, owner_user_id).await?;

    // Insert DB record first to atomically claim the port (unique index prevents races).
    // container_id is empty until the agent creates it.
    let db_record: Database = match sqlx::query_as(
        "INSERT INTO databases (site_id, stack_id, name, engine, db_user, db_password_enc, container_id, port) \
         VALUES ($1, $2, $3, $4, $5, $6, '', $7) \
         RETURNING id, site_id, stack_id, name, engine, db_user, container_id, port, created_at, \
         external_server_id, external_mode, NULL::text AS external_server_name, NULL::text AS external_host",
    )
    .bind(body.site_id)
    .bind(body.stack_id)
    .bind(&body.name)
    .bind(engine)
    .bind(&body.name)
    .bind(&encrypted_password)
    .bind(port)
    .fetch_one(&state.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            if reserved_quota { release_reseller_db_slot(&state, owner_user_id).await; }
            if e.to_string().contains("unique") || e.to_string().contains("duplicate") {
                return Err(err(StatusCode::CONFLICT, "Port or database name conflict, please retry"));
            }
            return Err(internal_error("create databases", e));
        }
    };

    // Call agent to create container. `stack_id` tells the agent to join the
    // stack's own private bridge network (already used to give the stack's other
    // containers name-based reachability) instead of the shared, ICC-disabled
    // `dockpanel-db` bridge every site-owned database uses — the stack network is
    // single-tenant by construction, so this introduces no new cross-tenant
    // exposure, and every panel-side query/backup/credential operation already
    // reaches the container via `docker exec`, which is unaffected by which
    // network the container is on.
    let agent_body = serde_json::json!({
        "name": body.name,
        "engine": engine,
        "password": password,
        "port": port,
        "stack_id": body.stack_id.map(|id| id.to_string()),
    });

    let result = match agent.post("/databases", Some(agent_body)).await {
        Ok(r) => r,
        Err(e) => {
            // Clean up the DB record + release the reserved quota slot if the agent fails.
            let _ = sqlx::query("DELETE FROM databases WHERE id = $1")
                .bind(db_record.id)
                .execute(&state.db)
                .await;
            if reserved_quota { release_reseller_db_slot(&state, owner_user_id).await; }
            return Err(agent_error("Database creation", e));
        }
    };

    let container_id = result
        .get("container_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // Update with the actual container_id
    sqlx::query("UPDATE databases SET container_id = $1 WHERE id = $2")
        .bind(&container_id)
        .bind(db_record.id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("create databases", e))?;

    // (Reseller counter already incremented atomically by reserve_reseller_db_slot above.)

    tracing::info!("Database created: {} ({}, port {})", body.name, engine, port);

    Ok((StatusCode::CREATED, Json(db_record)))
}

/// Create a database on a registered external server (GH #225), in one of two
/// modes:
///
/// - `provisioned`: the agent signs in with the server's admin login and creates
///   database `name` and a login `name` that owns only it. Nothing is adopted: an
///   existing name on the server is a refusal, and a failure undoes only what
///   that call created.
/// - `linked`: an existing database, by its own login. The login is proved with
///   a `SELECT 1` from the owner's host before the row is kept.
///
/// Every call runs on the OWNER's host (`agent` was resolved from the site or
/// stack row), which also proves the server is reachable from where the app runs.
async fn create_external(
    state: &AppState,
    claims: &crate::auth::Claims,
    body: &CreateDbRequest,
    owner_server_id: Option<Uuid>,
    owner_user_id: Uuid,
    agent: &crate::services::agent::AgentHandle,
) -> Result<(StatusCode, Json<Database>), ApiError> {
    use crate::routes::external_db_servers::{admin_payload, agent_target, EXTERNAL_SERVER_CALLER_PREDICATE};

    let eds_id = body.external_server_id.ok_or_else(|| err(StatusCode::BAD_REQUEST, "external_server_id is required"))?;
    let mode = body.external_mode.as_deref().unwrap_or("provisioned");
    let is_admin = claims.role == "admin";

    let is_tracked_local_mysql = if let Some(sid) = owner_server_id {
        sqlx::query_scalar::<_, bool>(&format!(
            "SELECT EXISTS(SELECT 1 FROM servers s \
             JOIN external_db_servers eds ON eds.id = s.local_mysql_server_id \
             WHERE s.id = $1 AND eds.id = $2 AND {TRACKED_LOCAL_MYSQL_PREDICATE})",
        ))
        .bind(sid)
        .bind(eds_id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| internal_error("check local mysql server", e))?
    } else {
        false
    };

    if !is_admin && !can_non_admin_use_external_server(is_tracked_local_mysql, mode, body.engine.as_deref()) {
        require_admin(&claims.role)?;
    }

    let eds: Option<(Option<Uuid>, Option<String>, String, String, String, i32, String, bool, Option<bool>, Option<String>)> =
        if is_admin {
            sqlx::query_as(&format!(
                "SELECT eds.server_id, s.name, eds.name, eds.engine, eds.host, eds.port, eds.tls_mode, \
                 (eds.admin_password_enc IS NOT NULL), eds.can_provision, eds.server_version \
                 FROM external_db_servers eds LEFT JOIN servers s ON eds.server_id = s.id \
                 WHERE eds.id = $2 AND {EXTERNAL_SERVER_CALLER_PREDICATE}"
            ))
            .bind(claims.sub)
            .bind(eds_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("resolve external server", e))?
        } else {
            sqlx::query_as(&format!(
                "SELECT eds.server_id, s.name, eds.name, eds.engine, eds.host, eds.port, eds.tls_mode, \
                 (eds.admin_password_enc IS NOT NULL), eds.can_provision, eds.server_version \
                 FROM servers s \
                 JOIN external_db_servers eds ON eds.id = s.local_mysql_server_id \
                 WHERE s.id = $1 AND eds.id = $2 AND {TRACKED_LOCAL_MYSQL_PREDICATE}",
            ))
            .bind(owner_server_id)
            .bind(eds_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("resolve local mysql server", e))?
        };
    let (pinned_to, pinned_name, server_name, engine, host, port, tls_mode, has_admin, can_provision, version) =
        eds.ok_or_else(|| err(StatusCode::NOT_FOUND, "External database server not found"))?;

    // A server pinned to one host is reachable (and was verified) from that host
    // only. Using it for a site elsewhere would send its credentials to a machine
    // nobody checked.
    if let Some(pin) = pinned_to {
        if owner_server_id != Some(pin) {
            return Err(err(
                StatusCode::CONFLICT,
                &format!(
                    "\"{server_name}\" is only usable from {}. Pick a site or stack on that server, \
                     or register the database server for any server.",
                    pinned_name.as_deref().unwrap_or("its pinned server")
                ),
            ));
        }
    }

    if let Some(e) = body.engine.as_deref() {
        if e != engine {
            return Err(err(
                StatusCode::BAD_REQUEST,
                &format!("\"{server_name}\" is a {engine} server, not {e}"),
            ));
        }
    }

    let target = agent_target(&engine, &host, port, &tls_mode, version.as_deref());

    let (db_user, password, agent_path, agent_body) = match mode {
        "provisioned" => {
            if !has_admin {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    &format!("\"{server_name}\" has no admin login, so DockPanel cannot create databases on it. Link an existing database instead."),
                ));
            }
            if can_provision == Some(false) {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    &format!("\"{server_name}\" does not have permission to create databases. Update its admin privileges and test the connection again."),
                ));
            }
            // MySQL caps a user name at 32 characters, and the login is named
            // like the database. Say so here instead of creating and undoing.
            if engine == "mysql" && body.name.len() > 32 {
                return Err(err(StatusCode::BAD_REQUEST, "On a MySQL server the database name can be at most 32 characters"));
            }
            let admin = admin_payload(state, eds_id)
                .await?
                .ok_or_else(|| err(StatusCode::BAD_REQUEST, "This server has no admin login"))?;
            let password = external_db_password();
            let agent_body = serde_json::json!({
                "target": target,
                "admin": admin,
                "name": body.name,
                "password": password,
            });
            (body.name.clone(), password, "/external-db/provision", agent_body)
        }
        "linked" => {
            let user = body.db_user.as_deref().map(str::trim).unwrap_or("");
            let password = body.password.as_deref().unwrap_or("");
            let login_ok = !user.is_empty()
                && user.len() <= 63
                && user.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                && user.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.');
            if !login_ok {
                return Err(err(StatusCode::BAD_REQUEST, "Database user must be letters, digits, _ - . (max 63)"));
            }
            if password.is_empty() || password.len() > 128 || password.contains(['\n', '\r', '\0']) {
                return Err(err(StatusCode::BAD_REQUEST, "Database password is required (max 128 characters, one line)"));
            }
            let agent_body = crate::routes::external_db_servers::linked_check_body(
                &target, user, password, &body.name,
            );
            (user.to_string(), password.to_string(), "/external-db/query", agent_body)
        }
        _ => return Err(err(StatusCode::BAD_REQUEST, "external_mode must be provisioned or linked")),
    };

    let encrypted_password = crate::services::secrets_crypto::encrypt_credential(&password, &state.config.jwt_secret)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Encryption failed: {e}")))?;

    let reserved_quota = reserve_reseller_db_slot(state, owner_user_id).await?;

    // Row first, like the container path: the partial unique index claims the
    // name on this server before anything is created remotely.
    let row: (Uuid, chrono::DateTime<chrono::Utc>) = match sqlx::query_as(
        "INSERT INTO databases (site_id, stack_id, name, engine, db_user, db_password_enc, \
         container_id, port, external_server_id, external_mode) \
         VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL, $7, $8) RETURNING id, created_at",
    )
    .bind(body.site_id)
    .bind(body.stack_id)
    .bind(&body.name)
    .bind(&engine)
    .bind(&db_user)
    .bind(&encrypted_password)
    .bind(eds_id)
    .bind(mode)
    .fetch_one(&state.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            if reserved_quota { release_reseller_db_slot(state, owner_user_id).await; }
            if e.to_string().contains("idx_databases_external_provisioned_name") {
                return Err(err(
                    StatusCode::CONFLICT,
                    &format!("DockPanel already provisioned a database named \"{}\" on \"{server_name}\"", body.name),
                ));
            }
            return Err(internal_error("create external database", e));
        }
    };

    // post_long: the agent may pull its client image and run several admin
    // statements; giving up early would delete this row while the agent goes on
    // to create the database, leaving a name that can never be used again. The
    // call and its cleanup run detached (`run_to_completion`) so the router's
    // 300s cut cannot stop between the agent's answer and this bookkeeping.
    {
        let (state, claims, agent) = (state.clone(), claims.clone(), agent.clone());
        let (row_id, db_name, server_name, engine, mode) =
            (row.0, body.name.clone(), server_name.clone(), engine.clone(), mode.to_string());
        run_to_completion(async move {
            if let Err(e) = agent
                .post_long(agent_path, Some(agent_body), crate::services::agent::EXTERNAL_DB_ADMIN_TIMEOUT_SECS)
                .await
            {
                let _ = sqlx::query("DELETE FROM databases WHERE id = $1").bind(row_id).execute(&state.db).await;
                if reserved_quota { release_reseller_db_slot(&state, owner_user_id).await; }
                let what = if mode == "linked" { "Linking the database" } else { "Creating the database" };
                return Err(sql_or_agent_error(what, e));
            }
            crate::services::activity::log_activity_on_server(
                &state.db, claims.sub, &claims.email, "database.create",
                Some("database"), Some(&db_name), Some(&format!("external:{server_name} ({mode})")),
                None, owner_server_id, claims.key_id,
            ).await;
            tracing::info!("External database {mode}: {db_name} on {server_name} ({engine})");
            Ok(())
        })
        .await?;
    }

    Ok((
        StatusCode::CREATED,
        Json(Database {
            id: row.0,
            site_id: body.site_id,
            stack_id: body.stack_id,
            name: body.name.clone(),
            engine,
            db_user,
            container_id: None,
            port: None,
            created_at: row.1,
            external_server_id: Some(eds_id),
            external_mode: Some(mode.to_string()),
            external_server_name: Some(server_name),
            external_host: Some(host),
        }),
    ))
}

/// A password for a login DockPanel creates or resets on an external server.
///
/// MySQL servers from Oracle's packages (and many managed services) run
/// `validate_password` at MEDIUM: at least one upper-case letter, lower-case
/// letter, digit and special character. A bare 32-hex uuid has no upper case
/// and no special character, so `CREATE USER` failed with ERROR 1819. The
/// random part is the same 122-bit uuid; the fixed letters only guarantee each
/// class, two of each special. `-` and `_` are URL-safe, so the connection
/// string the credentials panel shows stays valid without escaping.
pub(crate) fn external_db_password() -> String {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    format!("Dp{}-{}_7x", &hex[..16], hex[16..].to_ascii_uppercase())
}

/// Run an external admin call together with the panel write that records its
/// outcome, in a task the handler only waits on (GH #225).
///
/// Every handler is cut at 300s by the router's `TimeoutLayer` (`main.rs`), but
/// an external provision, drop or password reset may take the agent longer (an
/// image pull plus several statements). Cut inside the handler, the agent would
/// still finish the change on the server while the panel never recorded it: a
/// row for a database that was never created, a password the panel does not
/// know, a row for a database that is gone. A spawned task outlives the cut, so
/// the caller may see a 504 but the panel and the server stay in step.
pub(crate) async fn run_to_completion<T: Send + 'static>(
    fut: impl std::future::Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::spawn(fut).await.unwrap_or_else(|e| {
        Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Background task failed: {e}")))
    })
}

/// An agent refusal from an external server (422 — name taken, wrong password,
/// no privilege) keeps its own sentence; anything else is an agent fault.
fn sql_or_agent_error(context: &str, e: AgentError) -> ApiError {
    match e {
        AgentError::Status(code, _) if (400..500).contains(&code) => sql_error(e),
        other => agent_error(context, other),
    }
}

/// GET /api/databases/{id}/credentials — Get database connection details.
pub async fn credentials(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Admin-widened to match create()/list() — see the v2.216.0 audit note on list().
    // LEFT JOIN both owner tables + COALESCE, same pattern as list() — see its comment.
    let row: Option<(String, String, String, Option<i32>, Option<String>)> = sqlx::query_as(
        "SELECT d.name, d.engine, d.db_password_enc, d.port, d.container_id \
         FROM databases d \
         LEFT JOIN sites s ON d.site_id = s.id \
         LEFT JOIN docker_stacks st ON d.stack_id = st.id \
         WHERE d.id = $1 AND (COALESCE(s.user_id, st.user_id) = $2 OR EXISTS (SELECT 1 FROM users u, servers sv \
         WHERE u.id = $2 AND u.role = 'admin' AND sv.id = COALESCE(s.server_id, st.server_id) \
         AND (sv.is_local OR sv.user_id = u.id)))",
    )
    .bind(id)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("credentials", e))?;

    let (name, engine, password_enc, port, container_id) =
        row.ok_or_else(|| err(StatusCode::NOT_FOUND, "Database not found"))?;

    // GH #225: a database on an external server connects to that server, as its
    // own login, with the server's TLS mode.
    if let Some(info) = crate::services::db_target::load(&state.db, &state.config.jwt_secret, id)
        .await
        .map_err(|e| internal_error("credentials", e))?
        .filter(|i| i.is_external())
    {
        return Ok(Json(external_credentials(&state, &info).await));
    }

    // Decrypt password (with legacy plaintext fallback for pre-encryption records)
    let password = crate::services::secrets_crypto::decrypt_credential_or_legacy(&password_enc, &state.config.jwt_secret);

    let host = container_id
        .as_deref()
        .map(|_| format!("dockpanel-db-{name}"))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = port.unwrap_or(5432);

    let connection_string = match engine.as_str() {
        "mysql" | "mariadb" => format!("mysql://{name}:{password}@127.0.0.1:{port}/{name}"),
        _ => format!("postgresql://{name}:{password}@127.0.0.1:{port}/{name}"),
    };

    Ok(Json(serde_json::json!({
        "host": "127.0.0.1",
        "port": port,
        "database": name,
        "username": name,
        "password": password,
        "engine": engine,
        "connection_string": connection_string,
        "internal_host": host,
    })))
}

/// Connection details for an external database.
async fn external_credentials(state: &AppState, info: &DbInfo) -> serde_json::Value {
    let DbTarget::External { server_name, mode, host, port, tls_mode, .. } = &info.target else {
        return serde_json::json!({});
    };
    let (name, user, password) = (&info.name, &info.db_user, &info.password);
    // Userinfo is percent-encoded: a linked login's password can hold anything.
    let enc = |v: &str| -> String {
        v.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    let url_host = if host.contains(':') { format!("[{host}]") } else { host.clone() };
    let connection_string = match info.engine.as_str() {
        "postgres" => format!(
            "postgresql://{}:{}@{url_host}:{port}/{name}?sslmode={tls_mode}",
            enc(user), enc(password)
        ),
        _ => {
            let ssl = match tls_mode.as_str() {
                "disable" => "DISABLED",
                "require" => "REQUIRED",
                "verify-full" => "VERIFY_IDENTITY",
                _ => "PREFERRED",
            };
            format!("mysql://{}:{}@{url_host}:{port}/{name}?ssl-mode={ssl}", enc(user), enc(password))
        }
    };

    // A container in a stack cannot reach the HOST's loopback. Say so where the
    // operator copies the address from, instead of at the app's first timeout.
    let is_loopback = host == "localhost"
        || host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);
    let owned_by_stack: bool = sqlx::query_scalar("SELECT stack_id IS NOT NULL FROM databases WHERE id = $1")
        .bind(info.id)
        .fetch_one(&state.db)
        .await
        .unwrap_or(false);
    let warning = (is_loopback && owned_by_stack).then(|| {
        "This server is on the host's loopback address, which containers cannot reach. \
         Register it by the host's bridge or LAN address for Docker apps."
    });

    serde_json::json!({
        "host": host,
        "port": port,
        "database": name,
        "username": user,
        "password": password,
        "engine": info.engine,
        "connection_string": connection_string,
        "internal_host": host,
        "external": { "server_name": server_name, "mode": mode, "tls_mode": tls_mode },
        "warning": warning,
    })
}

#[derive(serde::Deserialize, Default)]
pub struct RemoveQuery {
    /// GH #225: for a database DockPanel provisioned on an external server, also
    /// drop it (and its login) there. Admin only; off unless asked for.
    #[serde(default)]
    pub drop_remote: bool,
}

/// DELETE /api/databases/{id} — Delete a database and its container.
pub async fn remove(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Query(opts): Query<RemoveQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Verify ownership through site — and take the host from the same row while we
    // are here. The join to `sites` was already carrying the ownership term; the
    // host it also knows about was thrown away, and the agent came from the request
    // header instead. That is a destructive mismatch in both directions: the panel
    // row is deleted whether or not the container was, so dispatching to the wrong
    // machine either destroys a same-named `dockpanel-db-{name}` container that
    // belongs to somebody else's tenant, or fails to find one while the real
    // container is orphaned on its own host with its row already gone.
    // Admin-widened to match create()/list() — see the v2.216.0 audit note on list().
    // LEFT JOIN both owner tables + COALESCE, same pattern as list() — see its comment.
    let db: Option<(Uuid, String, Option<String>, Option<Uuid>, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT d.id, d.name, d.container_id, COALESCE(s.server_id, st.server_id), \
         COALESCE(s.domain, st.name), COALESCE(s.user_id, st.user_id) FROM databases d \
         LEFT JOIN sites s ON d.site_id = s.id \
         LEFT JOIN docker_stacks st ON d.stack_id = st.id \
         WHERE d.id = $1 AND (COALESCE(s.user_id, st.user_id) = $2 OR EXISTS (SELECT 1 FROM users u, servers sv \
         WHERE u.id = $2 AND u.role = 'admin' AND sv.id = COALESCE(s.server_id, st.server_id) \
         AND (sv.is_local OR sv.user_id = u.id)))",
    )
    .bind(id)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("remove databases", e))?;

    let (_, name, container_id, owner_server_id, owner_label, owner_user_id) =
        db.ok_or_else(|| err(StatusCode::NOT_FOUND, "Database not found"))?;

    let agent =
        crate::helpers::agent_for_site_server(&state, owner_server_id, &owner_label).await?;

    // GH #225: an external database is unlinked by default — its data lives on a
    // server DockPanel does not own. Dropping it there is a separate, explicit,
    // admin-only choice, and only for a database DockPanel itself provisioned.
    let external = crate::services::db_target::load(&state.db, &state.config.jwt_secret, id)
        .await
        .map_err(|e| internal_error("remove databases", e))?
        .filter(|i| i.is_external());
    let mut remote_dropped = false;
    let mut deleted_row = false;
    if let Some(info) = &external {
        let DbTarget::External { server_id, server_name, mode, remote, .. } = &info.target else {
            unreachable!("filtered to external above");
        };
        if opts.drop_remote {
            require_admin(&claims.role)?;
            if mode != "provisioned" {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "This database was linked, not created by DockPanel, so it is only unlinked — \
                     drop it on its server yourself if you mean to",
                ));
            }
            let admin = crate::routes::external_db_servers::admin_payload(&state, *server_id)
                .await?
                .ok_or_else(|| err(
                    StatusCode::BAD_REQUEST,
                    &format!("\"{server_name}\" has no admin login stored, so DockPanel cannot drop the database there"),
                ))?;
            // Another panel row (a link from another stack or host) using the
            // same database on this server would be left pointing at nothing.
            // Matched by host and port: the same server may be registered twice.
            let shared: Vec<(String,)> = sqlx::query_as(
                "SELECT COALESCE(s.domain, st.name, '?') FROM databases d \
                 LEFT JOIN sites s ON d.site_id = s.id \
                 LEFT JOIN docker_stacks st ON d.stack_id = st.id \
                 WHERE d.external_server_id IN (SELECT o.id FROM external_db_servers o \
                 JOIN external_db_servers me ON lower(o.host) = lower(me.host) AND o.port = me.port \
                 WHERE me.id = $1) AND d.name = $2 AND d.id <> $3",
            )
            .bind(server_id)
            .bind(&name)
            .bind(id)
            .fetch_all(&state.db)
            .await
            .map_err(|e| internal_error("remove databases", e))?;
            if !shared.is_empty() {
                let users: Vec<String> = shared.into_iter().map(|(n,)| n).collect();
                return Err(err(
                    StatusCode::CONFLICT,
                    &format!(
                        "\"{name}\" on \"{server_name}\" is also linked by {} — unlink it there first, \
                         or delete this one without dropping it on the server",
                        users.join(", ")
                    ),
                ));
            }
            // Drop first; keep the row if the server refused, so the operator
            // still sees what is there. Detached with the row delete, so a
            // router cut after the drop cannot leave a row for a gone database.
            {
                let (state, agent, remote, name) = (state.clone(), agent.clone(), remote.clone(), name.clone());
                deleted_row = run_to_completion(async move {
                    agent
                        .post_long("/external-db/drop", Some(serde_json::json!({
                            "target": remote, "admin": admin, "name": name,
                        })), crate::services::agent::EXTERNAL_DB_ADMIN_TIMEOUT_SECS)
                        .await
                        .map_err(|e| sql_or_agent_error("Dropping the database on its server", e))?;
                    let res = sqlx::query("DELETE FROM databases WHERE id = $1")
                        .bind(id)
                        .execute(&state.db)
                        .await
                        .map_err(|e| internal_error("remove databases", e))?;
                    Ok(res.rows_affected() > 0)
                })
                .await?;
            }
            remote_dropped = true;
            crate::services::security_hardening::audit_log(
                &state.db, "database.remote_dropped", Some(&claims.email), None,
                Some("database"), Some(&name), Some(server_name), None, "warning", claims.key_id,
            ).await;
        }
    } else if opts.drop_remote {
        return Err(err(StatusCode::BAD_REQUEST, "drop_remote applies only to databases on an external server"));
    }

    // Remove container via agent (must succeed before DB deletion)
    if let Some(cid) = container_id.as_ref().filter(|c| !c.is_empty()) {
        let agent_path = format!("/databases/{cid}");
        agent.delete(&agent_path).await
            .map_err(|e| agent_error("Database removal", e))?;
    }

    // Delete from DB (skipped when drop_remote already deleted the row inside run_to_completion)
    if !remote_dropped {
        let res = sqlx::query("DELETE FROM databases WHERE id = $1")
            .bind(id)
            .execute(&state.db)
            .await
            .map_err(|e| internal_error("remove databases", e))?;
        deleted_row = res.rows_affected() > 0;
    }

    // Decrement reseller database counter exactly once against the charged owner
    // (not `claims.sub`, which may be an admin dropping a reseller client's DB).
    if deleted_row {
        let quota_user_id = owner_user_id.unwrap_or(claims.sub);
        let _ = sqlx::query(
            "UPDATE reseller_profiles SET used_databases = GREATEST(used_databases - 1, 0), updated_at = NOW() \
             WHERE user_id = (SELECT reseller_id FROM users WHERE id = $1 AND reseller_id IS NOT NULL)"
        ).bind(quota_user_id).execute(&state.db).await;
    }

    purge_dumps_if_unclaimed(&state, &agent, &name, owner_server_id).await;

    tracing::info!("Database deleted: {name}");

    if let Some(info) = &external {
        crate::services::activity::log_activity_on_server(
            &state.db, claims.sub, &claims.email,
            if remote_dropped { "database.delete" } else { "database.unlink" },
            Some("database"), Some(&name),
            Some(if remote_dropped { "dropped on its external server" } else { "unlinked; external data left in place" }),
            None, info.owner_server_id, claims.key_id,
        ).await;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "name": name,
        "external": external.is_some(),
        "remote_dropped": remote_dropped,
    })))
}

/// Remove a database's dump directory, but only once nothing else can claim it.
///
/// ⛔ ORDERING IS THE ONLY GUARD, and getting it wrong is silent. The `shared`
/// probe has no self-exclusion term, so every row still present answers the
/// question about ITSELF: call this before the row is gone and `shared` is
/// always true, nothing is ever purged, and the log line reads exactly like
/// correct behaviour. Call it only AFTER the row (or the cascade that takes it)
/// has committed.
pub(crate) async fn purge_dumps_if_unclaimed(
    state: &AppState,
    agent: &crate::services::agent::AgentHandle,
    name: &str,
    site_server_id: Option<Uuid>,
) {
    let name = name.to_string();
    // Take the dumps with it — but only once nothing else is using them.
    //
    // The dump directory is named for the DATABASE and nothing else, while the
    // name is unique only per SITE, so two live databases belonging to two
    // different sites on this host share one directory. Purging on the first
    // delete would take the survivor's backups with it, which is a worse failure
    // than the leak being closed and would be discovered at a restore.
    //
    // ⚠ A row whose site names no server is counted as possibly-here rather than
    // elsewhere. It cannot be acted on through the panel — the agent lookup above
    // refuses it — but its dumps, if any, are on some host, and this host is one
    // of the candidates. Doubt keeps the files; only positive evidence that
    // nothing else claims the name removes them. The reverse default trades a
    // disclosed leak for silent data loss.
    let shared: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM databases d \
         LEFT JOIN sites s ON s.id = d.site_id \
         LEFT JOIN docker_stacks st ON st.id = d.stack_id \
         WHERE d.name = $1 AND (COALESCE(s.server_id, st.server_id) = $2 \
         OR COALESCE(s.server_id, st.server_id) IS NULL))",
    )
    .bind(&name)
    .bind(site_server_id)
    .fetch_one(&state.db)
    .await
    .unwrap_or(true);

    if shared {
        tracing::info!(
            "Keeping the dump directory for {name}: another database on this server still uses that name"
        );
    } else {
        match agent.delete(&format!("/db-backups/{name}")).await {
            Ok(v) => tracing::info!(
                "Purged dump directory for {name}: {} file(s) removed, {} kept, directory removed: {}",
                v.get("removed").and_then(|x| x.as_u64()).unwrap_or(0),
                v.get("kept").and_then(|x| x.as_u64()).unwrap_or(0),
                v.get("dir_removed").and_then(|x| x.as_bool()).unwrap_or(false),
            ),
            // Best-effort on purpose: the database IS deleted by now, and failing
            // the request over leftover files would report a destructive operation
            // that succeeded as though it had not.
            Err(e) => tracing::warn!("Could not purge dump directory for {name}: {e}"),
        }
    }

}


/// Helper: fetch database info (name, engine, password, port) — and the id of the server
/// the owning site actually runs on — with an ownership check.
///
/// The join to `sites` was here all along for the ownership term, and `sites` is where the
/// authoritative `server_id` lives; the column simply was not selected. So every caller
/// below answered WHICH DATABASE from this row and then took WHICH HOST from `ServerScope`
/// — an `X-Server-Id` request header that falls back to the LOCAL agent whenever the caller
/// owns no `servers` row. No non-admin ever owns one (the only INSERT is admin-gated), so
/// for a tenant whose database lives on a fleet member that fallback was always the wrong
/// machine, and nothing in the response said so.
///
/// What that leaked matters as much as where it dispatched: this helper returns the
/// DECRYPTED database password, and every caller forwards it to the agent it chose, which
/// spends it on a `docker exec -e MYSQL_PWD=…` child process. A misdispatch therefore
/// handed one tenant's live credential to a host their database does not run on, in the
/// argv/environment of a process on that host — a disclosure that happened on ordinary
/// read-only calls like listing tables, with no error for anyone to notice.
///
/// The row is the authority for the host exactly as it is for the ownership check, so the
/// server id now comes back in the same tuple and each caller resolves its handle from it
/// via `agent_for_site_server`, which REFUSES rather than substituting a reachable host.
/// That helper's third argument only labels its refusal log line; no domain is loaded on
/// these paths, so callers identify the target by database name.
///
/// `Option<Uuid>` because the column is `NOT NULL` in the schema but optional in the
/// structs that predate the fleet work — a `None` means a row older than the backfill, and
/// guessing a host for it is the thing that must not happen.
async fn get_db_info(
    state: &AppState,
    id: Uuid,
    user_id: Uuid,
) -> Result<DbInfo, ApiError> {
    // Admin-widened to match create()/list() — see the v2.216.0 audit note on list().
    // This is the shared chokepoint for tables/table_schema/query/table_indexes/
    // foreign_keys/schema_overview/update_pitr_config/pitr_restore/reset_password/
    // dumps/import — one fix here covers all 11 callers.
    // LEFT JOIN both owner tables + COALESCE, same pattern as list() — see its comment.
    // `DB_TARGET_JOINS` adds the external server (GH #225), so each caller learns
    // from this one row whether it talks to a container or to a remote server.
    let row: Option<DbRow> = sqlx::query_as(&format!(
        "SELECT {DB_TARGET_COLUMNS} FROM databases d {DB_TARGET_JOINS} \
         WHERE d.id = $1 AND (COALESCE(s.user_id, st.user_id) = $2 OR EXISTS (SELECT 1 FROM users u, servers sv \
         WHERE u.id = $2 AND u.role = 'admin' AND sv.id = COALESCE(s.server_id, st.server_id) \
         AND (sv.is_local OR sv.user_id = u.id)))"
    ))
    .bind(id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("get database", e))?;

    let row = row.ok_or_else(|| err(StatusCode::NOT_FOUND, "Database not found"))?;
    let info = DbInfo::from_row(row, &state.config.jwt_secret);
    // Security (H1, v2.19.0): every exec/reset path resolves the target container by
    // the (per-site, NON-unique) name `dockpanel-db-{name}`. create() inserts the row
    // with an EMPTY container_id and only fills it after the agent confirms the
    // container was created; on a global Docker name collision the row is deleted, but
    // during the agent round-trip a tenant's transient colliding-name row is visible.
    // Docker's global name uniqueness guarantees a row with a NON-EMPTY container_id
    // owns its uniquely-named container, so refusing to operate on an empty container_id
    // closes the cross-tenant reset/query race for every get_db_info caller at once.
    //
    // An external row has no container by design and never resolves a container
    // name, so the guard is about container rows only.
    if let DbTarget::Container { container_id } = &info.target {
        if container_id.is_empty() {
            return Err(err(StatusCode::NOT_FOUND, "Database not found"));
        }
    }
    Ok(info)
}

/// `(agent path, body)` for one SQL statement against this database.
///
/// A container row keeps the `/databases/query` body exactly as every handler
/// built it inline (`user` is the database name, as it always was). An external
/// row goes to `/external-db/query` as its own login.
fn query_call(info: &DbInfo, sql: &str) -> (&'static str, serde_json::Value) {
    if let Some(body) = info.external_query_body(sql) {
        return ("/external-db/query", body);
    }
    let container = format!("dockpanel-db-{}", info.name);
    (
        "/databases/query",
        serde_json::json!({
            "container": container,
            "engine": info.engine,
            "user": info.name,
            "password": info.password,
            "database": info.name,
            "sql": sql,
        }),
    )
}

/// PITR settings describe a container this panel runs. An external server keeps
/// its own WAL/binlog policy, so the toggle would be a promise about nothing.
fn refuse_pitr_for_external(info: &DbInfo) -> Result<(), ApiError> {
    if info.is_external() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Point-in-time settings do not apply to a database on an external server — \
             use that server's own tooling",
        ));
    }
    Ok(())
}

/// GET /api/databases/{id}/tables — List tables in the database.
pub async fn tables(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let info = get_db_info(&state, id, claims.sub).await?;
    let (name, engine) = (info.name.clone(), info.engine.clone());
    let agent = crate::helpers::agent_for_site_server(&state, info.owner_server_id, &name).await?;

    let sql = match engine.as_str() {
        "mysql" | "mariadb" => {
            "SELECT table_name, table_type, table_rows, \
             ROUND((data_length + index_length) / 1024, 1) AS size_kb \
             FROM information_schema.tables WHERE table_schema = DATABASE() \
             ORDER BY table_name"
                .to_string()
        }
        _ => {
            "SELECT t.table_name, t.table_type, \
             pg_catalog.pg_size_pretty(pg_catalog.pg_total_relation_size(quote_ident(t.table_name))) AS size \
             FROM information_schema.tables t \
             WHERE t.table_schema = 'public' ORDER BY t.table_name"
                .to_string()
        }
    };

    let (path, agent_body) = query_call(&info, &sql);

    agent
        .post(path, Some(agent_body))
        .await
        .map(Json)
        .map_err(sql_error)
}

/// The one charset any table name is interpolated under.
///
/// `/databases/query` has no bind-parameter channel — the agent's `QueryDbRequest`
/// carries `sql` and nothing else, and the statement is handed verbatim to
/// `mariadb -e` / `psql -c`. So every table name that reaches a statement is
/// interpolated, and this predicate is the only thing standing between a path
/// segment and that statement. It admits no quote, no backslash and no shell
/// metacharacter, which is what makes `'{table}'` safe to build.
///
/// It lives here as ONE function on purpose. There were two copies with two
/// different charsets — the interpolating one refused `-`, the other allowed it —
/// and a divergence between a validator and the statement it guards is the bug
/// this file already shipped once.
fn is_safe_table_name(table: &str) -> bool {
    !table.is_empty()
        && table.len() <= 128
        && table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// GET /api/databases/{id}/tables/{table} — Get table schema (columns, types).
pub async fn table_schema(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, table)): Path<(Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !is_safe_table_name(&table) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid table name"));
    }

    let info = get_db_info(&state, id, claims.sub).await?;
    let (name, engine) = (info.name.clone(), info.engine.clone());
    let agent = crate::helpers::agent_for_site_server(&state, info.owner_server_id, &name).await?;

    // Interpolated, not bound. `29d959b` rewrote these two statements to use `?`/`$1`
    // for injection safety and sent the values under a `"params"` key — but the agent
    // has never had a `params` field to receive them, so serde dropped it and the
    // placeholder reached the engine unbound. Every column listing 400'd from
    // 2026-03-23 until this fix, invisibly, because the caller swallowed the error.
    // The sibling `table_indexes` below always interpolated and always worked; this
    // now matches it, which also keeps the fix backend-only — a bind channel would
    // need the agent to ship in lockstep, and an old agent would still fail.
    let sql = match engine.as_str() {
        "mysql" | "mariadb" => format!(
            "SELECT column_name, column_type, is_nullable, column_default, column_key, extra \
             FROM information_schema.columns \
             WHERE table_schema = DATABASE() AND table_name = '{table}' \
             ORDER BY ordinal_position"
        ),
        _ => format!(
            "SELECT column_name, data_type, character_maximum_length, is_nullable, column_default \
             FROM information_schema.columns \
             WHERE table_schema = 'public' AND table_name = '{table}' \
             ORDER BY ordinal_position"
        ),
    };

    let (path, agent_body) = query_call(&info, &sql);

    agent
        .post(path, Some(agent_body))
        .await
        .map(Json)
        .map_err(sql_error)
}

#[derive(serde::Deserialize)]
pub struct SqlQueryRequest {
    pub sql: String,
}

/// POST /api/databases/{id}/query — Execute a SQL query.
pub async fn query(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<SqlQueryRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.sql.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Query is empty"));
    }
    if body.sql.len() > 10_000 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Query too long (max 10KB)",
        ));
    }

    let info = get_db_info(&state, id, claims.sub).await?;
    let name = info.name.clone();
    // The host comes from the site's row, never from the caller's server switcher. This
    // request body carries the tenant's DECRYPTED database password to the agent, which
    // puts it in a `docker exec -e MYSQL_PWD=…` child process; sent to a machine the
    // database does not run on, the credential is disclosed to that host — and the query
    // either runs against a same-named container belonging to someone else or fails with a
    // "not found" that reads like an ordinary error.
    let agent = crate::helpers::agent_for_site_server(&state, info.owner_server_id, &name).await?;

    let (path, agent_body) = query_call(&info, &body.sql);

    agent
        .post(path, Some(agent_body))
        .await
        .map(Json)
        .map_err(sql_error)
}

/// GET /api/databases/{id}/indexes/{table} — Get indexes for a table.
pub async fn table_indexes(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, table)): Path<(Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !is_safe_table_name(&table) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid table name"));
    }

    let info = get_db_info(&state, id, claims.sub).await?;
    let (name, engine) = (info.name.clone(), info.engine.clone());
    let agent = crate::helpers::agent_for_site_server(&state, info.owner_server_id, &name).await?;

    let sql = match engine.as_str() {
        "mysql" | "mariadb" => format!(
            "SELECT index_name, GROUP_CONCAT(column_name ORDER BY seq_in_index) AS columns, \
             non_unique, index_type \
             FROM information_schema.statistics \
             WHERE table_schema = DATABASE() AND table_name = '{}' \
             GROUP BY index_name, non_unique, index_type \
             ORDER BY index_name", table
        ),
        _ => format!(
            "SELECT indexname AS index_name, indexdef AS definition \
             FROM pg_indexes \
             WHERE schemaname = 'public' AND tablename = '{}' \
             ORDER BY indexname", table
        ),
    };

    let (path, agent_body) = query_call(&info, &sql);

    agent.post(path, Some(agent_body)).await.map(Json).map_err(sql_error)
}

/// GET /api/databases/{id}/foreign-keys — Get all foreign key relationships.
pub async fn foreign_keys(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let info = get_db_info(&state, id, claims.sub).await?;
    let (name, engine) = (info.name.clone(), info.engine.clone());
    let agent = crate::helpers::agent_for_site_server(&state, info.owner_server_id, &name).await?;

    let sql = match engine.as_str() {
        "mysql" | "mariadb" =>
            "SELECT kcu.table_name AS source_table, kcu.column_name AS source_column, \
             kcu.referenced_table_name AS target_table, kcu.referenced_column_name AS target_column, \
             rc.constraint_name, rc.update_rule, rc.delete_rule \
             FROM information_schema.key_column_usage kcu \
             JOIN information_schema.referential_constraints rc \
               ON kcu.constraint_name = rc.constraint_name AND kcu.constraint_schema = rc.constraint_schema \
             WHERE kcu.table_schema = DATABASE() AND kcu.referenced_table_name IS NOT NULL \
             ORDER BY kcu.table_name, kcu.column_name".to_string(),
        _ =>
            "SELECT \
               tc.table_name AS source_table, \
               kcu.column_name AS source_column, \
               ccu.table_name AS target_table, \
               ccu.column_name AS target_column, \
               tc.constraint_name, \
               rc.update_rule, rc.delete_rule \
             FROM information_schema.table_constraints tc \
             JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name \
             JOIN information_schema.constraint_column_usage ccu ON tc.constraint_name = ccu.constraint_name \
             JOIN information_schema.referential_constraints rc ON tc.constraint_name = rc.constraint_name \
             WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = 'public' \
             ORDER BY tc.table_name, kcu.column_name".to_string(),
    };

    let (path, agent_body) = query_call(&info, &sql);

    agent.post(path, Some(agent_body)).await.map(Json).map_err(sql_error)
}

/// GET /api/databases/{id}/schema-overview — Full schema overview for visual browser.
/// Returns tables, columns, indexes, and foreign keys in a single call.
pub async fn schema_overview(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let info = get_db_info(&state, id, claims.sub).await?;
    let (name, engine) = (info.name.clone(), info.engine.clone());
    // Both halves of the join below go through this one handle, so it has to be the
    // site's own host — otherwise the two concurrent queries carry the decrypted
    // password to a foreign machine twice over.
    let agent = crate::helpers::agent_for_site_server(&state, info.owner_server_id, &name).await?;

    // Execute all queries concurrently
    let tables_sql = match engine.as_str() {
        "mysql" | "mariadb" =>
            "SELECT table_name, table_type, table_rows, \
             ROUND((data_length + index_length) / 1024, 1) AS size_kb \
             FROM information_schema.tables WHERE table_schema = DATABASE() \
             ORDER BY table_name".to_string(),
        _ =>
            "SELECT t.table_name, t.table_type, \
             pg_stat_user_tables.n_live_tup AS table_rows, \
             pg_total_relation_size(quote_ident(t.table_name))/1024 AS size_kb \
             FROM information_schema.tables t \
             LEFT JOIN pg_stat_user_tables ON pg_stat_user_tables.relname = t.table_name \
             WHERE t.table_schema = 'public' ORDER BY t.table_name".to_string(),
    };

    let fk_sql = match engine.as_str() {
        "mysql" | "mariadb" =>
            "SELECT kcu.table_name AS source_table, kcu.column_name AS source_column, \
             kcu.referenced_table_name AS target_table, kcu.referenced_column_name AS target_column, \
             rc.constraint_name \
             FROM information_schema.key_column_usage kcu \
             JOIN information_schema.referential_constraints rc \
               ON kcu.constraint_name = rc.constraint_name AND kcu.constraint_schema = rc.constraint_schema \
             WHERE kcu.table_schema = DATABASE() AND kcu.referenced_table_name IS NOT NULL".to_string(),
        _ =>
            "SELECT tc.table_name AS source_table, kcu.column_name AS source_column, \
             ccu.table_name AS target_table, ccu.column_name AS target_column, \
             tc.constraint_name \
             FROM information_schema.table_constraints tc \
             JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name \
             JOIN information_schema.constraint_column_usage ccu ON tc.constraint_name = ccu.constraint_name \
             WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = 'public'".to_string(),
    };

    let (tables_path, tables_body) = query_call(&info, &tables_sql);
    let (fk_path, fk_body) = query_call(&info, &fk_sql);
    let (tables_res, fk_res) = tokio::join!(
        agent.post(tables_path, Some(tables_body)),
        agent.post(fk_path, Some(fk_body))
    );

    let tables = tables_res.map_err(sql_error)?;
    let foreign_keys = fk_res.unwrap_or_else(|_| serde_json::json!({"columns":[],"rows":[]}));

    Ok(Json(serde_json::json!({
        "tables": tables,
        "foreign_keys": foreign_keys,
        "engine": engine,
    })))
}

/// Atomically reserve one database slot against the caller's reseller quota.
/// Returns Ok(true) if a slot was reserved (caller must release it on a later
/// failure), Ok(false) if the user has no reseller (nothing to enforce/release),
/// or Err(403) if the reseller's database quota is exhausted. The conditional
/// UPDATE ... RETURNING makes the quota check and the increment a single atomic
/// statement, closing the check-then-increment TOCTOU.
async fn reserve_reseller_db_slot(state: &AppState, user_id: Uuid) -> Result<bool, ApiError> {
    let reserved: Option<i32> = sqlx::query_scalar(
        "UPDATE reseller_profiles SET used_databases = used_databases + 1, updated_at = NOW() \
         WHERE user_id = (SELECT reseller_id FROM users WHERE id = $1 AND reseller_id IS NOT NULL) \
           AND (max_databases IS NULL OR used_databases < max_databases) \
         RETURNING 1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("reserve reseller quota", e))?;

    if reserved.is_some() {
        return Ok(true); // slot reserved + counter incremented atomically
    }

    // 0 rows updated: either the user has no reseller/profile (nothing to enforce),
    // or the profile exists but the quota condition failed (quota exhausted).
    let has_profile: Option<(Uuid,)> = sqlx::query_as(
        "SELECT rp.user_id FROM reseller_profiles rp \
         WHERE rp.user_id = (SELECT reseller_id FROM users WHERE id = $1 AND reseller_id IS NOT NULL)",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("reserve reseller quota", e))?;

    if has_profile.is_some() {
        return Err(err(StatusCode::FORBIDDEN, "Reseller database quota exceeded"));
    }
    Ok(false) // no reseller → nothing reserved
}

/// Release a reserved reseller database slot (compensating decrement) when a
/// create fails after `reserve_reseller_db_slot` succeeded.
async fn release_reseller_db_slot(state: &AppState, user_id: Uuid) {
    let _ = sqlx::query(
        "UPDATE reseller_profiles SET used_databases = GREATEST(used_databases - 1, 0), updated_at = NOW() \
         WHERE user_id = (SELECT reseller_id FROM users WHERE id = $1 AND reseller_id IS NOT NULL)",
    )
    .bind(user_id)
    .execute(&state.db)
    .await;
}

/// Find an available port using a single SQL query to find the first gap.
async fn find_available_port(state: &AppState, engine: &str) -> Result<i32, ApiError> {
    // Choose port range based on engine. Ranges are intentionally wide so that the
    // per-account cap (MAX_DATABASES_PER_USER) leaves ample headroom and one tenant
    // cannot exhaust the shared, host-wide pool.
    let (range_start, range_end) = match engine {
        "mysql" | "mariadb" => (3307, 3600),
        _ => (5433, 5700),
    };

    // Find first unused port in range with a single query
    let row: Option<(i32,)> = sqlx::query_as(
        "SELECT s.port FROM generate_series($1::int, $2::int) AS s(port) \
         WHERE s.port NOT IN (SELECT port FROM databases WHERE port IS NOT NULL) \
         LIMIT 1"
    )
    .bind(range_start)
    .bind(range_end)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("query", e))?;

    row.map(|(p,)| p).ok_or_else(|| err(
        StatusCode::INTERNAL_SERVER_ERROR,
        "No available ports for database",
    ))
}

// ─── Point-in-Time Recovery (PITR) ─────────────────────────────

#[derive(serde::Deserialize)]
pub struct PitrConfigRequest {
    pub pitr_enabled: Option<bool>,
    pub retention_hours: Option<i32>,
}

/// GET /api/databases/{id}/pitr — Get PITR configuration.
pub async fn pitr_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Verify ownership — admin-widened to match create()/list() (v2.216.0 audit note).
    // Owner is either a site or a stack (chk_databases_owner enforces exactly one).
    let _db: (String,) = sqlx::query_as(
        "SELECT name FROM databases WHERE id = $1 AND (\
         site_id IN (SELECT s.id FROM sites s WHERE s.user_id = $2 OR EXISTS \
         (SELECT 1 FROM users u, servers sv WHERE u.id = $2 AND u.role = 'admin' \
         AND sv.id = s.server_id AND (sv.is_local OR sv.user_id = u.id))) \
         OR stack_id IN (SELECT st.id FROM docker_stacks st WHERE st.user_id = $2 OR EXISTS \
         (SELECT 1 FROM users u, servers sv WHERE u.id = $2 AND u.role = 'admin' \
         AND sv.id = st.server_id AND (sv.is_local OR sv.user_id = u.id))))"
    )
        .bind(id).bind(claims.sub)
        .fetch_optional(&state.db).await
        .map_err(|e| internal_error("pitr config", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Database not found"))?;

    let config: Option<(bool, i32, Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>, i64)> =
        sqlx::query_as(
            "SELECT pitr_enabled, retention_hours, last_backup_at, last_wal_at, backup_size_bytes \
             FROM db_pitr_config WHERE database_id = $1"
        )
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("pitr config", e))?;

    match config {
        Some((enabled, hours, last_backup, last_wal, size)) => {
            Ok(Json(serde_json::json!({
                "pitr_enabled": enabled,
                "retention_hours": hours,
                "last_backup_at": last_backup,
                "last_wal_at": last_wal,
                "backup_size_bytes": size,
            })))
        }
        None => Ok(Json(serde_json::json!({
            "pitr_enabled": false,
            "retention_hours": 24,
        }))),
    }
}

/// PUT /api/databases/{id}/pitr — Enable/configure PITR.
pub async fn update_pitr_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    _scope: ServerScope,
    Json(body): Json<PitrConfigRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Ownership + container-readiness check (get_db_info also enforces the H1 guard).
    // No agent call on this path — the handler only persists the intent flag (see the
    // note below), so the server id this now returns has nothing to dispatch.
    let info = get_db_info(&state, id, claims.sub).await?;
    refuse_pitr_for_external(&info)?;
    let name = info.name.clone();
    let enabled = body.pitr_enabled.unwrap_or(false);
    let hours = body.retention_hours.unwrap_or(24).max(1).min(720);

    // NOTE (v2.19.0): the previous implementation ran `ALTER SYSTEM SET archive_mode='on'`
    // on enable but the disable path had no inverse — so archiving was un-revertable through
    // the panel and grew WAL without bound after a container restart (the archive_command
    // targeted a directory that the accompanying mkdir/pg_basebackup never created, because
    // those posted to a non-existent agent `/exec` route and were swallowed with `let _ =`).
    // The harmful/dead container mutation is removed; we persist only the intent flag until
    // real, symmetric WAL archiving is implemented (pitr_restore returns 501 until then).
    // Save config


    sqlx::query(
        "INSERT INTO db_pitr_config (database_id, pitr_enabled, retention_hours) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (database_id) DO UPDATE SET \
         pitr_enabled = $2, retention_hours = $3, updated_at = NOW()"
    )
    .bind(id)
    .bind(enabled)
    .bind(hours)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("update pitr config", e))?;

    crate::services::activity::log_activity(
        &state.db, claims.sub, &claims.email,
        if enabled { "database.pitr_enabled" } else { "database.pitr_disabled" },
        Some("database"), Some(&name), None, None, claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/databases/{id}/pitr/restore — Restore to a specific point in time.
pub async fn pitr_restore(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    _scope: ServerScope,
    Json(_body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Ownership + container-readiness check (get_db_info also enforces the H1 guard).
    let info = get_db_info(&state, id, claims.sub).await?;
    refuse_pitr_for_external(&info)?;

    // Honesty (v2.19.0): point-in-time restore was never functional and used to LIE.
    // The postgres branch only wrote a WAL restore-point marker (pg_create_restore_point
    // performs NO rollback) then returned {ok:true, restored_to:...}; the mysql branch +
    // the WAL-archive setup posted to a non-existent agent `/exec` route so nothing ran.
    // Return an explicit 501 instead of a false success until real PITR is implemented
    // (this also retires the dead mysqlbinlog shell string that only reached the 404 route).
    Err(err(
        StatusCode::NOT_IMPLEMENTED,
        "Point-in-time restore is not yet implemented",
    ))
}

/// POST /api/databases/{id}/reset-password — Reset the database password.
/// Generates a new random password, updates the database container via the agent,
/// then stores the encrypted password in the panel DB and returns it to the user.
pub async fn reset_password(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Fetch current db info with ownership check (returns decrypted old password)
    let info = get_db_info(&state, id, claims.sub).await?;
    let (name, engine, old_password) = (info.name.clone(), info.engine.clone(), info.password.clone());

    // The host MUST come from the site's row here, and this is the handler where taking
    // it from the request header did the most damage. Container names are
    // `dockpanel-db-{name}` and are unique only per host, so a request dispatched to the
    // wrong machine acts on ANY same-named container living there, for a tenant who has
    // nothing to do with the caller. `ServerScope` made that the DEFAULT rather than the
    // edge case: a non-admin owns no `servers` row, so their scope always fell back to
    // the local agent even when their database lives on a fleet member. The panel row is
    // then updated with the new password regardless, so the real database is left with a
    // credential the panel no longer knows.
    //
    // The agent's mysql/mariadb branch used to reach the account as container-root and
    // ignore the `old_password` this body sends. That never worked — the branch could not
    // authenticate at all — and it now authenticates AS THE TENANT with this password, so
    // the value below is load-bearing rather than decorative. See the note on
    // `services::database::reset_password` in the agent crate for the measurement.
    let agent = crate::helpers::agent_for_site_server(&state, info.owner_server_id, &name).await?;

    // Generate a new random password (same pattern as create())
    // An external server may enforce a password policy (MySQL's
    // `validate_password`); a container one keeps its old shape.
    let new_password = if info.is_external() {
        external_db_password()
    } else {
        uuid::Uuid::new_v4().to_string().replace('-', "")
    };

    // Reset password in the actual database container via the agent
    // An external database changes its own login's password on its server
    // (`/external-db/reset-password`); a container one keeps its route.
    let (reset_path, agent_body) = match info.external_reset_body(&new_password) {
        Some(body) => ("/external-db/reset-password", body),
        None => {
            let container = format!("dockpanel-db-{name}");
            ("/databases/reset-password", serde_json::json!({
                "container": container,
                "engine": engine,
                "user": name,
                "old_password": old_password,
                "new_password": new_password,
            }))
        }
    };

    // Encrypt before the change, so nothing can fail between the server taking
    // the new password and the panel storing it.
    let encrypted = crate::services::secrets_crypto::encrypt_credential(&new_password, &state.config.jwt_secret)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Encryption failed: {e}")))?;

    // An external reset may pull the client image first, past the router's 300s
    // cut; the reset and the store run detached so the server is never left on
    // a password the panel did not keep.
    let external = info.is_external();
    {
        let (state, agent) = (state.clone(), agent.clone());
        run_to_completion(async move {
            let reset = if external {
                agent
                    .post_long(reset_path, Some(agent_body), crate::services::agent::EXTERNAL_DB_ADMIN_TIMEOUT_SECS)
                    .await
            } else {
                agent.post(reset_path, Some(agent_body)).await
            };
            reset.map_err(|e| agent_error("Database password reset", e))?;
            sqlx::query("UPDATE databases SET db_password_enc = $1 WHERE id = $2")
                .bind(&encrypted)
                .bind(id)
                .execute(&state.db)
                .await
                .map_err(|e| internal_error("reset password", e))?;
            Ok(())
        })
        .await?;
    }

    // Log activity
    let ip = crate::routes::client_ip(&headers);
    crate::services::activity::log_activity(
        &state.db, claims.sub, &claims.email, "database.password_reset",
        Some("database"), Some(&name), None, ip.as_deref(), claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db,
        "database.password_reset",
        Some(&claims.email),
        ip.as_deref(),
        Some("database"),
        Some(&name),
        None,
        None,
        "warning",
        claims.key_id,
    ).await;

    tracing::info!("Database password reset: {name}");

    Ok(Json(serde_json::json!({
        "ok": true,
        "password": new_password,
    })))
}

/// GET /api/databases/{id}/dumps — What is sitting in this database's dump directory.
///
/// The intake pattern here is the migration wizard's, not the file manager's: the
/// operator puts the dump on the server themselves and the panel takes it by NAME. That
/// is deliberate. A dump travels as base64-in-JSON through two axum services with a 2 MiB
/// body limit each, so the file manager tops out around 1.5 MB — and a `.sql` under
/// 1.5 MB is close to a rounding error. `Migration.tsx` has told operators to SFTP the
/// archive up and hand the panel a path since the wizard shipped, and a 40 GB cPanel
/// backup already moves through this product that way.
///
/// ⛔ ADMIN ONLY, and this is a security boundary rather than a tidiness rule. The
/// directory is keyed by DATABASE NAME, and a name is reusable. Deleting a database now
/// also purges that directory — but only when no surviving row on the same host still
/// answers to the name, so the door below still has to assume leftovers exist: dumps
/// written before this behaviour shipped are still there, and a shared name keeps them
/// deliberately. `databases.name` is unique only per SITE (the global
/// constraint was dropped in `20260312000000_data_integrity.sql`). So a tenant who
/// creates a database with a name a previous tenant used would, under a
/// tenant-reachable listing, see and be able to import that tenant's leftover dumps —
/// which are unencrypted for ad-hoc backups. Row-scoping (what
/// `/api/backup-orchestrator/db-backups` does) cannot fix it, because the whole point of
/// this door is files that have no row. `require_admin` can, and costs nothing real:
/// putting a file in this directory needs root on the box, there is no per-site SFTP,
/// and an admin can already read `/var/backups` directly.
pub async fn dumps(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let info = get_db_info(&state, id, claims.sub).await?;
    let (name, engine) = (info.name.clone(), info.engine.clone());
    let agent = crate::helpers::agent_for_site_server(&state, info.owner_server_id, &name).await?;

    let listing = agent
        .get(&format!("/db-backups/{name}/list"))
        .await
        .map_err(|e| agent_error("Database dump listing", e))?;

    // The agent answers "is this a backup at all". Whether a given backup can go into
    // THIS database is a second question it cannot answer, because it does not know the
    // engine — so it is answered here and annotated onto each entry, and the import
    // handler enforces the identical rule below. Annotating without enforcing would be a
    // UI that merely asks nicely.
    let mut entries = match listing {
        serde_json::Value::Array(a) => a,
        // A shape we do not recognise is not an empty directory, and must not render as
        // one — the empty state is a positive claim about the disk.
        other => return Ok(Json(other)),
    };
    for entry in &mut entries {
        let filename = entry.get("filename").and_then(|f| f.as_str()).unwrap_or("").to_string();
        if entry.get("unsupported").and_then(|u| u.as_str()).is_some() {
            continue; // Already explained: not a backup file at all.
        }
        if let Some(reason) = import_blocked_reason(&filename, &engine) {
            entry["import_blocked"] = serde_json::Value::String(reason);
        }
    }

    Ok(Json(serde_json::Value::Array(entries)))
}

/// Why a real backup still cannot be imported into THIS database, if it cannot.
///
/// Split out as a pure function so the boundary is judgeable with no request, no agent
/// and no database — the `exceeds_upload_limit` shape from v2.137.0 — and so the
/// listing and the import door cannot drift apart: they are the same call.
fn import_blocked_reason(filename: &str, engine: &str) -> Option<String> {
    if filename.ends_with(".enc") {
        // Not an operator mistake. This is a backup the PANEL took and encrypted with a
        // key derived from the panel's own secret; the import door has no key to offer,
        // so the agent would answer "Encryption key required" every single time. Naming
        // the door that CAN open it is the difference between a dead end and an answer.
        return Some(
            "Encrypted panel backup. Restore it from Backup Manager, which holds the key."
                .to_string(),
        );
    }
    // `.archive.gz` is MongoDB's dump format — `dump_mongo` is its only producer. Fed to
    // a postgres or mariadb restore it becomes a BSON stream piped into `psql`, which
    // fails deep inside the pipe on content rather than at the door.
    let is_mongo = matches!(engine, "mongo" | "mongodb");
    if filename.ends_with(".archive.gz") && !is_mongo {
        return Some(format!(
            "MongoDB archive format. This database is {engine}, which reads .sql.gz."
        ));
    }
    if filename.ends_with(".sql.gz") && is_mongo {
        return Some("SQL dump. This database is MongoDB, which reads .archive.gz.".to_string());
    }
    None
}

#[derive(serde::Deserialize)]
pub struct ImportDbRequest {
    pub filename: String,
}

/// POST /api/databases/{id}/import — Import a dump the operator placed on the server.
///
/// Answers the half of issue #121 that v2.137.0 left open. The importer itself is not new
/// and is not written here: the agent's `POST /db-backups/{db}/restore/{filename}` already
/// pins the path per database, validates every identifier it puts on an argv, passes the
/// password by environment rather than command line, and reads the child's exit status
/// instead of treating EOF as success. What did not exist was a door onto it for a dump the
/// operator brought themselves — only for one the panel had taken.
///
/// ⛔ Admin only, for the reason documented on [`dumps`] above.
pub async fn import(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(body): Json<ImportDbRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let filename = body.filename.trim();
    // The agent's `is_safe_filename` is the real gate, but this name is about to be
    // interpolated into an HTTP request line, and a character that is merely UNUSUAL
    // rather than dangerous breaks that far from anything that can explain it: a single
    // space makes `Request::builder().uri(...)` fail, which surfaced as a transport error
    // and not as "that filename cannot be used". So the charset is checked HERE, where
    // the answer can still be a sentence about the file.
    let charset_ok = !filename.is_empty()
        && filename.len() <= 255
        && !filename.contains("..")
        && filename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if !charset_ok {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "That filename cannot be used. Backup names may contain letters, digits, \
             dash, underscore and dot only — rename the file on the server and try again.",
        ));
    }

    let info = get_db_info(&state, id, claims.sub).await?;
    let (name, engine, password) = (info.name.clone(), info.engine.clone(), info.password.clone());
    let site_server_id = info.owner_server_id;

    // The same rule the listing shows, ENFORCED. A caller that posts a filename the UI
    // greyed out gets the same sentence the UI displayed, rather than a failure from
    // inside a decompression pipe.
    if let Some(reason) = import_blocked_reason(filename, &engine) {
        return Err(err(StatusCode::BAD_REQUEST, &reason));
    }

    // Same rule as `reset_password` and for the same reason: the host comes from the
    // site's row, never from the caller's scope. `dockpanel-db-{name}` is unique only per
    // machine, and this call hands the tenant's decrypted password to whichever agent
    // answers.
    let agent = crate::helpers::agent_for_site_server(&state, site_server_id, &name).await?;

    // An external database restores through `/external-db/restore/…`, run on
    // the owner's host where the dump file lives.
    let (agent_path, agent_body) = if info.is_external() {
        info.restore_call(filename, &name, None)
    } else {
        (
            format!("/db-backups/{name}/restore/{filename}"),
            serde_json::json!({
                "container_name": format!("dockpanel-db-{name}"),
                "db_type": engine,
                "user": name,
                "password": password,
            }),
        )
    };

    // ⛔ The timeout is taken HERE rather than read off the error that comes back, and
    // that is not a style choice. `AgentError::Request` is minted for a URI that would
    // not build and for a connection that dropped mid-flight as well as for a timeout,
    // and the REMOTE client does not mint it for a timeout at all — it maps every
    // failure, timeouts included, to `AgentError::Connection`. So matching on the variant
    // told fleet operators their agent was offline while the import ran fine, and told
    // local operators an import was "still running" when nothing had ever been sent.
    // `Elapsed` here is unambiguous on both transports. The inner budget is deliberately
    // larger so the inner clock can never be the one that fires.
    let budget = crate::services::agent::DB_RESTORE_TIMEOUT_SECS;
    let call = agent.post_long(&agent_path, Some(agent_body), budget + 60);

    let result = match tokio::time::timeout(std::time::Duration::from_secs(budget), call).await {
        Ok(inner) => inner.map_err(|e| agent_error("Database import", e))?,
        Err(_elapsed) => {
            tracing::warn!(
                database = %name, filename = %filename,
                "import outlasted the panel's request timeout; the agent is still running it"
            );
            // Deliberately NOT reported as a failure. The import is still running inside
            // the container, and the operator's natural response to "failed" is to run it
            // again — on top of a database that is mid-write, which is the one genuinely
            // destructive thing this information could cause.
            return Err(err(
                StatusCode::GATEWAY_TIMEOUT,
                &format!(
                    "The import is still running on the server — it was NOT cancelled and \
                     must not be started again. A dump that takes longer than {budget}s \
                     outlasts the panel's request timeout, so there is nothing left here to \
                     watch it with. Browse the tables in a few minutes to see it finish."
                ),
            ));
        }
    };

    let ip = crate::routes::client_ip(&headers);
    crate::services::activity::log_activity_on_server(
        &state.db, claims.sub, &claims.email, "database.import",
        Some("database"), Some(&name), Some(filename), ip.as_deref(), site_server_id, claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db,
        "database.import",
        Some(&claims.email),
        ip.as_deref(),
        Some("database"),
        Some(&name),
        Some(filename),
        None,
        "info",
        claims.key_id,
    ).await;

    crate::services::extensions::fire_event(&state.db, "database.imported", serde_json::json!({
        "database": &name,
        "database_id": id.to_string(),
        "filename": filename,
    }));

    tracing::info!("Database import completed: {name} from {filename}");

    Ok(Json(result))
}

#[cfg(test)]
mod tests {
    use super::is_reserved_db_name;

    #[test]
    fn external_passwords_meet_a_medium_password_policy() {
        for _ in 0..200 {
            let p = super::external_db_password();
            assert!(p.len() >= 8 && p.len() <= 128);
            assert!(p.chars().any(|c| c.is_ascii_uppercase()), "{p}");
            assert!(p.chars().any(|c| c.is_ascii_lowercase()), "{p}");
            assert!(p.chars().any(|c| c.is_ascii_digit()), "{p}");
            assert!(p.chars().filter(|c| !c.is_ascii_alphanumeric()).count() >= 1, "{p}");
            // URL-safe: shown inside connection strings unescaped.
            assert!(p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'), "{p}");
        }
        assert_ne!(super::external_db_password(), super::external_db_password());
    }

    #[test]
    fn reserved_db_names_rejected_case_insensitive() {
        for n in ["postgres", "Postgres", "TEMPLATE1", "template0", "mysql", "information_schema", "performance_schema", "sys"] {
            assert!(is_reserved_db_name(n), "{n} should be reserved");
        }
        for n in ["blog", "app_db", "wordpress", "shop", "my_data"] {
            assert!(!is_reserved_db_name(n), "{n} should be allowed");
        }
    }

    #[test]
    fn non_admin_external_db_is_restricted_to_tracked_local_mysql_provisioned() {
        assert!(super::can_non_admin_use_external_server(true, "provisioned", Some("mysql")));
        assert!(super::can_non_admin_use_external_server(true, "provisioned", None));
        assert!(!super::can_non_admin_use_external_server(true, "linked", Some("mysql")));
        assert!(!super::can_non_admin_use_external_server(true, "provisioned", Some("postgres")));
        assert!(!super::can_non_admin_use_external_server(false, "provisioned", Some("mysql")));
    }
}
