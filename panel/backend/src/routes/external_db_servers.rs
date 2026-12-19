//! External database servers (GH #225).
//!
//! An admin registers a PostgreSQL / MySQL / MariaDB server that DockPanel did
//! not create — a separate DB host or a managed service — verifies it from the
//! host that will use it, and then provisions or links databases on it through
//! `POST /api/databases` (`routes::databases::create`).
//!
//! Modelled on `routes::backup_destinations`, and it keeps that module's
//! credential rules: the admin password is encrypted at rest, never returned
//! (absent from the response struct BY CONSTRUCTION), and a masked or absent
//! value on update carries the stored ciphertext across VERBATIM, never
//! re-encrypted.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use uuid::Uuid;

use crate::AppState;
use crate::auth::AdminUser;
use crate::error::{ApiError, agent_actionable, err, internal_error};

/// Which external servers a caller may see and use. `$1` is the caller.
///
/// Same scope as `backup_destinations::DESTINATION_CALLER_PREDICATE` plus the
/// local box: a fleet-wide server, one on this machine, or one pinned to a
/// server the caller registered. Requires
/// `LEFT JOIN servers s ON eds.server_id = s.id` in scope.
pub const EXTERNAL_SERVER_CALLER_PREDICATE: &str =
    "(eds.server_id IS NULL OR s.is_local OR s.user_id = $1)";

/// The sentinel the UI sends back for a stored password it never saw.
pub const MASK: &str = "********";

pub const ENGINES: &[&str] = &["postgres", "mysql", "mariadb"];
pub const TLS_MODES: &[&str] = &["disable", "prefer", "require", "verify-full"];

/// What the API returns. There is no password field here, so no future edit can
/// forget to mask one.
#[derive(serde::Serialize, sqlx::FromRow)]
pub struct ExternalDbServer {
    pub id: Uuid,
    pub server_id: Option<Uuid>,
    pub server_name: Option<String>,
    pub name: String,
    pub engine: String,
    pub host: String,
    pub port: i32,
    pub tls_mode: String,
    pub admin_user: Option<String>,
    pub has_admin_credentials: bool,
    pub maintenance_db: String,
    pub user_host: String,
    pub server_version: Option<String>,
    pub can_provision: Option<bool>,
    pub last_checked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_check_ok: Option<bool>,
    pub last_check_message: Option<String>,
    pub database_count: i64,
    pub is_local_mysql: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

const SELECT_SERVER: &str = "SELECT eds.id, eds.server_id, s.name AS server_name, eds.name, \
     eds.engine, eds.host, eds.port, eds.tls_mode, eds.admin_user, \
     (eds.admin_password_enc IS NOT NULL) AS has_admin_credentials, \
     eds.maintenance_db, eds.user_host, eds.server_version, eds.can_provision, \
     eds.last_checked_at, eds.last_check_ok, eds.last_check_message, \
     (SELECT COUNT(*) FROM databases d WHERE d.external_server_id = eds.id) AS database_count, \
     EXISTS(SELECT 1 FROM servers ls WHERE ls.local_mysql_server_id = eds.id) AS is_local_mysql, \
     eds.created_at, eds.updated_at \
     FROM external_db_servers eds LEFT JOIN servers s ON eds.server_id = s.id";

/// The connection facts an agent needs to reach a server, with no credential.
/// This is the `target` object every `/external-db/*` agent route takes.
pub fn agent_target(
    engine: &str,
    host: &str,
    port: i32,
    tls_mode: &str,
    server_version: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "engine": engine,
        "host": host,
        "port": port,
        "tls_mode": tls_mode,
        "server_major": server_version.and_then(server_major),
    })
}

/// The major version from what `test` stored: `"170002"`-style
/// `server_version_num` for PostgreSQL, or `"8.4.3"` / `"11.4.2-MariaDB"`.
pub fn server_major(version: &str) -> Option<u32> {
    let v = version.trim();
    if v.len() >= 5 && v.chars().all(|c| c.is_ascii_digit()) {
        return v.parse::<u32>().ok().map(|n| n / 10_000);
    }
    v.split(|c: char| !c.is_ascii_digit())
        .find(|p| !p.is_empty())
        .and_then(|p| p.parse().ok())
}

/// An IP literal, or a DNS name of letters, digits, dots and dashes. It ends up
/// on a client's argv (`-h`), so nothing may start with `-`.
pub fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('-') {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    host.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !host.starts_with('.')
        && !host.contains("..")
}

/// A role / user name, or a PostgreSQL maintenance database name.
fn is_valid_identifier(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// MySQL account host part: `%`, an IP / CIDR-ish pattern or a host name.
fn is_valid_user_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_%:/".contains(c))
}

fn is_valid_password(p: &str) -> bool {
    !p.is_empty() && p.len() <= 128 && !p.contains(['\n', '\r', '\0'])
}

#[derive(serde::Deserialize)]
pub struct CreateRequest {
    pub name: String,
    pub engine: String,
    pub host: String,
    pub port: Option<i32>,
    pub tls_mode: Option<String>,
    #[serde(default)]
    pub server_id: Option<Uuid>,
    pub admin_user: Option<String>,
    pub admin_password: Option<String>,
    pub maintenance_db: Option<String>,
    pub user_host: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct UpdateRequest {
    pub name: Option<String>,
    pub host: Option<String>,
    pub port: Option<i32>,
    pub tls_mode: Option<String>,
    pub admin_user: Option<String>,
    /// Absent or the mask: keep the stored ciphertext. `""` is refused.
    pub admin_password: Option<String>,
    #[serde(default)]
    pub clear_admin_credentials: bool,
    pub maintenance_db: Option<String>,
    pub user_host: Option<String>,
}

fn default_port(engine: &str) -> i32 {
    if engine == "postgres" { 5432 } else { 3306 }
}

fn validate_common(
    host: &str,
    port: i32,
    tls_mode: &str,
    maintenance_db: &str,
    user_host: &str,
) -> Result<(), ApiError> {
    if !is_valid_host(host) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Host must be an IP address or a host name (letters, digits, dots, dashes)",
        ));
    }
    if !(1..=65535).contains(&port) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Port must be between 1 and 65535",
        ));
    }
    if !TLS_MODES.contains(&tls_mode) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "TLS mode must be disable, prefer, require or verify-full",
        ));
    }
    if !is_valid_identifier(maintenance_db, 63) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Invalid maintenance database name",
        ));
    }
    if !is_valid_user_host(user_host) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid user host pattern"));
    }
    Ok(())
}

async fn fetch_visible(
    state: &AppState,
    id: Uuid,
    caller: Uuid,
) -> Result<ExternalDbServer, ApiError> {
    sqlx::query_as::<_, ExternalDbServer>(&format!(
        "{SELECT_SERVER} WHERE eds.id = $2 AND {EXTERNAL_SERVER_CALLER_PREDICATE}"
    ))
    .bind(caller)
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("fetch external_db_server", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "External database server not found"))
}

/// GET /api/external-db-servers
pub async fn list(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
) -> Result<Json<Vec<ExternalDbServer>>, ApiError> {
    let rows = sqlx::query_as::<_, ExternalDbServer>(&format!(
        "{SELECT_SERVER} WHERE {EXTERNAL_SERVER_CALLER_PREDICATE} ORDER BY eds.name LIMIT 200"
    ))
    .bind(claims.sub)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list external_db_servers", e))?;
    Ok(Json(rows))
}

/// POST /api/external-db-servers
pub async fn create(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Json(body): Json<CreateRequest>,
) -> Result<(StatusCode, Json<ExternalDbServer>), ApiError> {
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Name is required (max 100 characters)",
        ));
    }
    if !ENGINES.contains(&body.engine.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Engine must be postgres, mysql or mariadb",
        ));
    }
    let host = body.host.trim();
    let port = body.port.unwrap_or_else(|| default_port(&body.engine));
    let tls_mode = body.tls_mode.as_deref().unwrap_or("prefer");
    let maintenance_db = body
        .maintenance_db
        .as_deref()
        .map(str::trim)
        .unwrap_or("postgres");
    let user_host = body.user_host.as_deref().map(str::trim).unwrap_or("%");
    validate_common(host, port, tls_mode, maintenance_db, user_host)?;

    // The admin login is optional (a link-only server has none), but it is a
    // pair: half of one would read as "can provision" and then fail.
    let admin_user = body
        .admin_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let admin_password = body.admin_password.as_deref().filter(|s| !s.is_empty());
    let admin_password_enc = match (admin_user, admin_password) {
        (None, None) => None,
        (Some(u), Some(p)) => {
            if !is_valid_identifier(u, 128) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid admin user name"));
            }
            if !is_valid_password(p) || p == MASK {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid admin password"));
            }
            Some(
                crate::services::secrets_crypto::encrypt_credential(p, &state.config.jwt_secret)
                    .map_err(|e| {
                        err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("Encryption failed: {e}"),
                        )
                    })?,
            )
        }
        _ => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Give both an admin user and an admin password, or neither",
            ));
        }
    };

    // Refuse a server the caller does not operate, rather than storing an id
    // that widens which host gets this server's admin credential.
    if let Some(sid) = body.server_id {
        let owned: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM servers WHERE id = $1 AND (is_local OR user_id = $2)")
                .bind(sid)
                .bind(claims.sub)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| internal_error("resolve external_db_server server", e))?;
        if owned.is_none() {
            return Err(err(
                StatusCode::NOT_FOUND,
                "Server not found or access denied",
            ));
        }
    }

    let id: (Uuid,) = sqlx::query_as(
        "INSERT INTO external_db_servers (user_id, server_id, name, engine, host, port, tls_mode, \
         admin_user, admin_password_enc, maintenance_db, user_host) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id",
    )
    .bind(claims.sub)
    .bind(body.server_id)
    .bind(name)
    .bind(&body.engine)
    .bind(host)
    .bind(port)
    .bind(tls_mode)
    .bind(admin_user)
    .bind(admin_password_enc.as_deref())
    .bind(maintenance_db)
    .bind(user_host)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if e.to_string().contains("idx_eds_name") {
            err(
                StatusCode::CONFLICT,
                "An external database server with this name already exists",
            )
        } else {
            internal_error("create external_db_server", e)
        }
    })?;

    let ip = crate::routes::client_ip(&headers);
    crate::services::activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "external_db_server.create",
        Some("external_db_server"),
        Some(name),
        Some(&format!("{}://{host}:{port}", body.engine)),
        ip.as_deref(),
        claims.key_id,
    )
    .await;

    let row = fetch_visible(&state, id.0, claims.sub).await?;
    Ok((StatusCode::CREATED, Json(row)))
}

/// PUT /api/external-db-servers/{id}
pub async fn update(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(body): Json<UpdateRequest>,
) -> Result<Json<ExternalDbServer>, ApiError> {
    let current = fetch_visible(&state, id, claims.sub).await?;

    let host = body
        .host
        .as_deref()
        .map(str::trim)
        .unwrap_or(&current.host)
        .to_string();
    let port = body.port.unwrap_or(current.port);
    let tls_mode = body
        .tls_mode
        .clone()
        .unwrap_or_else(|| current.tls_mode.clone());
    let maintenance_db = body
        .maintenance_db
        .as_deref()
        .map(str::trim)
        .unwrap_or(&current.maintenance_db)
        .to_string();
    let user_host = body
        .user_host
        .as_deref()
        .map(str::trim)
        .unwrap_or(&current.user_host)
        .to_string();
    validate_common(&host, port, &tls_mode, &maintenance_db, &user_host)?;

    // A tracked Local MySQL registration backs self-service native MySQL for
    // every site owner on that host, so its address/port/login host cannot be
    // repointed to another machine even while database_count == 0.
    if current.is_local_mysql
        && (host != current.host || port != current.port || user_host != current.user_host)
    {
        return Err(err(
            StatusCode::CONFLICT,
            "This server is managed as Local MySQL, so its host, port and login host cannot change. \
             Reconnect Local MySQL if the host port changed, or register a separate external server.",
        ));
    }

    // Repointing a server that live apps use would move them to a different
    // machine without a word. The login host part is locked too: provisioned
    // logins were created as 'name'@'<user_host>', so a later drop under a new
    // value would miss the real login and leave it with full rights on the
    // database. Name, TLS and credentials stay editable.
    if current.database_count > 0
        && (host != current.host || port != current.port || user_host != current.user_host)
    {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "{} database(s) use this server, so its host, port and login host cannot change. \
                 Register the new settings as a separate server instead.",
                current.database_count
            ),
        ));
    }

    let name = match body.name.as_deref().map(str::trim) {
        Some(n) if n.is_empty() || n.len() > 100 => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Name is required (max 100 characters)",
            ));
        }
        Some(n) => n.to_string(),
        None => current.name.clone(),
    };

    // Credentials: clear, keep (absent / mask) or replace — never re-encrypt
    // the stored ciphertext (the double-encryption trap `backup_destinations::
    // update` documents).
    let stored: (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT admin_user, admin_password_enc FROM external_db_servers WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("update external_db_server", e))?;

    // A kept password must not follow the server to a new address: that would
    // hand it to whatever answers there, to an admin who never knew it.
    let repointed = host != current.host || port != current.port;
    if repointed
        && !body.clear_admin_credentials
        && stored.1.is_some()
        && matches!(body.admin_password.as_deref(), None | Some(MASK))
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "The host or port changed: enter the admin password again",
        ));
    }

    let mut credentials_changed = false;
    let (admin_user, admin_password_enc) = if body.clear_admin_credentials {
        credentials_changed = stored.0.is_some();
        (None, None)
    } else {
        let user = body
            .admin_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(stored.0.clone());
        let enc = match body.admin_password.as_deref() {
            None | Some(MASK) => stored.1.clone(),
            Some("") => {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "Admin password cannot be empty — leave it masked to keep the stored one",
                ));
            }
            Some(p) => {
                if !is_valid_password(p) {
                    return Err(err(StatusCode::BAD_REQUEST, "Invalid admin password"));
                }
                credentials_changed = true;
                Some(
                    crate::services::secrets_crypto::encrypt_credential(
                        p,
                        &state.config.jwt_secret,
                    )
                    .map_err(|e| {
                        err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("Encryption failed: {e}"),
                        )
                    })?,
                )
            }
        };
        if user != stored.0 {
            credentials_changed = true;
        }
        if let Some(u) = &user
            && !is_valid_identifier(u, 128)
        {
            return Err(err(StatusCode::BAD_REQUEST, "Invalid admin user name"));
        }
        if user.is_some() != enc.is_some() {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Give both an admin user and an admin password, or neither",
            ));
        }
        (user, enc)
    };

    sqlx::query(
        "UPDATE external_db_servers SET name = $1, host = $2, port = $3, tls_mode = $4, \
         admin_user = $5, admin_password_enc = $6, maintenance_db = $7, user_host = $8, \
         can_provision = CASE WHEN $9 THEN NULL ELSE can_provision END, \
         updated_at = NOW() WHERE id = $10",
    )
    .bind(&name)
    .bind(&host)
    .bind(port)
    .bind(&tls_mode)
    .bind(admin_user.as_deref())
    .bind(admin_password_enc.as_deref())
    .bind(&maintenance_db)
    .bind(&user_host)
    .bind(credentials_changed)
    .bind(id)
    .execute(&state.db)
    .await
    .map_err(|e| {
        if e.to_string().contains("idx_eds_name") {
            err(
                StatusCode::CONFLICT,
                "An external database server with this name already exists",
            )
        } else {
            internal_error("update external_db_server", e)
        }
    })?;

    let ip = crate::routes::client_ip(&headers);
    crate::services::activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "external_db_server.update",
        Some("external_db_server"),
        Some(&name),
        None,
        ip.as_deref(),
        claims.key_id,
    )
    .await;
    if credentials_changed {
        crate::services::security_hardening::audit_log(
            &state.db,
            "external_db_server.credentials_changed",
            Some(&claims.email),
            ip.as_deref(),
            Some("external_db_server"),
            Some(&name),
            None,
            None,
            "warning",
            claims.key_id,
        )
        .await;
    }

    Ok(Json(fetch_visible(&state, id, claims.sub).await?))
}

/// DELETE /api/external-db-servers/{id}
pub async fn remove(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let current = fetch_visible(&state, id, claims.sub).await?;

    // Forgetting a server that databases still point at would leave rows with
    // no way to reach their data. Name them, so the operator knows what to move.
    let users: Vec<(String,)> = sqlx::query_as(
        "SELECT name FROM databases WHERE external_server_id = $1 ORDER BY name LIMIT 20",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("remove external_db_server", e))?;
    if !users.is_empty() {
        let names = users
            .into_iter()
            .map(|(n,)| n)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "These databases still use this server: {names}. Delete or unlink them first."
            ),
        ));
    }

    sqlx::query("DELETE FROM external_db_servers WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("remove external_db_server", e))?;

    let ip = crate::routes::client_ip(&headers);
    crate::services::activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "external_db_server.delete",
        Some("external_db_server"),
        Some(&current.name),
        None,
        ip.as_deref(),
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// `POST /external-db/query` body that proves a linked database's own login
/// works (`SELECT 1`) before the panel keeps it.
pub fn linked_check_body(
    target: &serde_json::Value,
    user: &str,
    password: &str,
    database: &str,
) -> serde_json::Value {
    serde_json::json!({
        "target": target,
        "user": user,
        "password": password,
        "database": database,
        "sql": "SELECT 1",
    })
}

/// The decrypted admin login for an agent call, or `None` when the server has
/// none. Built only right before the call that needs it.
pub async fn admin_payload(
    state: &AppState,
    id: Uuid,
) -> Result<Option<serde_json::Value>, ApiError> {
    let row: Option<(Option<String>, Option<String>, String, String)> = sqlx::query_as(
        "SELECT admin_user, admin_password_enc, maintenance_db, user_host \
         FROM external_db_servers WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("external_db_server admin", e))?;
    let Some((Some(user), Some(enc), maintenance_db, user_host)) = row else {
        return Ok(None);
    };
    let password = crate::services::secrets_crypto::decrypt_credential_or_legacy(
        &enc,
        &state.config.jwt_secret,
    );
    Ok(Some(serde_json::json!({
        "user": user,
        "password": password,
        "maintenance_db": maintenance_db,
        "user_host": user_host,
    })))
}

/// POST /api/external-db-servers/{id}/test — verify FROM the host that will use
/// the server. A pinned server is tested from its host only (refuse rather than
/// substitute: another host's reachability answers a question nobody asked); a
/// fleet-wide one from every online host, the shape
/// `backup_destinations::test_from_whole_fleet` established.
pub async fn test_connection(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let current = fetch_visible(&state, id, claims.sub).await?;

    let mut body = serde_json::json!({
        "target": agent_target(
            &current.engine, &current.host, current.port, &current.tls_mode,
            current.server_version.as_deref(),
        ),
    });
    if let Some(admin) = admin_payload(&state, id).await? {
        body["admin"] = admin;
    }

    // (host name, Ok(report) | Err(message))
    let mut results: Vec<(String, Result<serde_json::Value, String>)> = Vec::new();
    match current.server_id {
        Some(sid) => {
            let agent = state.agents.for_server(sid).await.map_err(|e| {
                tracing::warn!(
                    "Refusing to test external DB server {}: host {sid} unreachable ({e})",
                    current.name
                );
                err(
                    StatusCode::BAD_GATEWAY,
                    "The server this database server is pinned to is unreachable",
                )
            })?;
            let host_name = current
                .server_name
                .clone()
                .unwrap_or_else(|| "pinned server".into());
            let r = agent.post_long("/external-db/test", Some(body.clone()), crate::services::agent::EXTERNAL_DB_ADMIN_TIMEOUT_SECS).await;
            results.push((host_name, r.map_err(|e| describe(&e))));
        }
        None => {
            let fleet = state.agents.online_fleet().await;
            if fleet.is_empty() {
                return Err(err(
                    StatusCode::BAD_GATEWAY,
                    "No server is online to test from",
                ));
            }
            for m in &fleet {
                let r = m.agent.post_long("/external-db/test", Some(body.clone()), crate::services::agent::EXTERNAL_DB_ADMIN_TIMEOUT_SECS).await;
                results.push((m.name.clone(), r.map_err(|e| describe(&e))));
            }
        }
    }

    // A host passes when it reached the server and, if a login is stored,
    // signed in with it.
    let has_login = current.has_admin_credentials;
    let mut per_host = Vec::new();
    let mut all_ok = true;
    let mut version: Option<String> = None;
    let mut can_provision: Option<bool> = None;
    let mut first_problem: Option<String> = None;
    for (host, r) in &results {
        match r {
            Ok(report) => {
                let reachable = report["reachable"].as_bool().unwrap_or(false);
                let authed = report["authenticated"].as_bool().unwrap_or(false);
                let ok = reachable && (!has_login || authed);
                if ok {
                    if version.is_none() {
                        version = report["version"].as_str().map(str::to_string);
                    }
                    if let Some(cp) = report["can_provision"].as_bool() {
                        can_provision = Some(can_provision.unwrap_or(true) && cp);
                    }
                } else {
                    all_ok = false;
                    first_problem.get_or_insert_with(|| {
                        format!(
                            "{host}: {}",
                            report["message"].as_str().unwrap_or("not reachable")
                        )
                    });
                }
                per_host.push(serde_json::json!({ "server": host, "ok": ok, "report": report }));
            }
            Err(e) => {
                all_ok = false;
                first_problem.get_or_insert_with(|| format!("{host}: {e}"));
                per_host.push(serde_json::json!({ "server": host, "ok": false, "error": e }));
            }
        }
    }

    let message = if all_ok {
        match &version {
            Some(v) => format!("Connected ({v})"),
            None => "Reachable (no admin login stored, so sign-in was not tested)".to_string(),
        }
    } else {
        first_problem.unwrap_or_else(|| "Connection failed".to_string())
    };

    sqlx::query(
        "UPDATE external_db_servers SET last_checked_at = NOW(), last_check_ok = $1, \
         last_check_message = $2, server_version = COALESCE($3, server_version), \
         can_provision = CASE WHEN $5 THEN $4 ELSE can_provision END WHERE id = $6",
    )
    .bind(all_ok)
    .bind(&message)
    .bind(version.as_deref())
    .bind(can_provision.filter(|_| has_login))
    .bind(all_ok)
    .bind(id)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("record external_db_server test", e))?;

    Ok(Json(serde_json::json!({
        "ok": all_ok,
        "message": message,
        "version": version,
        "can_provision": if has_login { can_provision } else { Some(false) },
        "results": per_host,
    })))
}

fn describe(e: &crate::services::agent::AgentError) -> String {
    match agent_actionable(e) {
        Some((_, msg)) => msg,
        None => e.to_string(),
    }
}

/// Default display name for a host's auto-registered native MySQL server.
fn local_mysql_display_name(server_name: Option<&str>, is_local: bool) -> String {
    let base = if is_local {
        "Local MySQL".to_string()
    } else if let Some(name) = server_name.map(str::trim).filter(|s| !s.is_empty()) {
        format!("Local MySQL ({name})")
    } else {
        "Local MySQL".to_string()
    };
    if base.len() <= 100 {
        base
    } else {
        base.chars().take(100).collect()
    }
}

/// Enforce the same immutability safeguard as `update` when reconnecting the
/// tracked native local MySQL server while managed databases still reference it.
fn validate_local_mysql_reconnect_target(
    existing_host: &str,
    existing_port: i32,
    existing_user_host: &str,
    new_port: i32,
    database_count: i64,
) -> Result<(), ApiError> {
    if database_count > 0
        && (existing_host != "127.0.0.1"
            || existing_port != new_port
            || existing_user_host != "127.0.0.1")
    {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "{database_count} database(s) use this Local MySQL registration, so its host, port and login host \
                 cannot change on reconnect. Update or register the new target as a separate server instead."
            ),
        ));
    }
    Ok(())
}

/// Look up the DockPanel-tracked native local MySQL registration for `server_id`.
/// Never matches arbitrary manually registered loopback MySQL rows.
pub(crate) async fn find_local_mysql_server(
    db: &sqlx::PgPool,
    server_id: Uuid,
) -> Result<Option<(Uuid, String, Option<bool>)>, ApiError> {
    sqlx::query_as(
        "SELECT eds.id, eds.name, eds.can_provision FROM servers s \
         JOIN external_db_servers eds ON eds.id = s.local_mysql_server_id \
         WHERE s.id = $1 AND eds.engine = 'mysql'",
    )
    .bind(server_id)
    .fetch_optional(db)
    .await
    .map_err(|e| internal_error("find local mysql server", e))
}

/// Refuse uninstalling native MySQL while any managed database row still
/// references this host's tracked native MySQL server.
pub(crate) async fn ensure_local_mysql_unused(
    db: &sqlx::PgPool,
    server_id: Uuid,
) -> Result<(), ApiError> {
    let names: Vec<(String,)> = sqlx::query_as(
        "SELECT d.name FROM databases d \
         JOIN servers s ON d.external_server_id = s.local_mysql_server_id \
         WHERE s.id = $1 \
         ORDER BY d.name LIMIT 20",
    )
    .bind(server_id)
    .fetch_all(db)
    .await
    .map_err(|e| internal_error("check local mysql databases", e))?;
    if !names.is_empty() {
        let list = names
            .into_iter()
            .map(|(n,)| n)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "These databases still use Local MySQL: {list}. Delete or unlink them first."
            ),
        ));
    }
    Ok(())
}

/// Remove this server's tracked native local MySQL row if no remaining databases
/// reference it (called after native MySQL uninstall). Leaves manual loopback
/// registrations untouched. `ON DELETE SET NULL` clears `servers.local_mysql_server_id`.
pub(crate) async fn delete_unused_local_mysql_servers(db: &sqlx::PgPool, server_id: Uuid) {
    let _ = sqlx::query(
        "DELETE FROM external_db_servers eds \
         WHERE eds.id = (SELECT local_mysql_server_id FROM servers WHERE id = $1) \
         AND NOT EXISTS (SELECT 1 FROM databases d WHERE d.external_server_id = eds.id)",
    )
    .bind(server_id)
    .execute(db)
    .await;
}

/// Register or update this server's tracked native loopback MySQL entry in
/// `external_db_servers` after the agent bootstraps and verifies the
/// loopback-only management login. Never overwrites a manually registered entry.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upsert_local_mysql_server(
    db: &sqlx::PgPool,
    jwt_secret: &str,
    user_id: Uuid,
    server_id: Uuid,
    port: i32,
    admin_user: &str,
    admin_password: &str,
    server_version: Option<&str>,
    check_message: &str,
) -> Result<ExternalDbServer, ApiError> {
    if !is_valid_identifier(admin_user, 128) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid admin user name"));
    }
    if !is_valid_password(admin_password) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid admin password"));
    }
    if !(1..=65535).contains(&port) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid MySQL port"));
    }
    let admin_password_enc = crate::services::secrets_crypto::encrypt_credential(
        admin_password,
        jwt_secret,
    )
    .map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Encryption failed: {e}"),
        )
    })?;

    let mut tx = db
        .begin()
        .await
        .map_err(|e| internal_error("begin local mysql upsert tx", e))?;

    let existing: Option<(Uuid, String, i32, String, i64)> = sqlx::query_as(
        "SELECT eds.id, eds.host, eds.port, eds.user_host, \
                (SELECT COUNT(*)::bigint FROM databases d WHERE d.external_server_id = eds.id) \
         FROM servers s \
         JOIN external_db_servers eds ON eds.id = s.local_mysql_server_id \
         WHERE s.id = $1 FOR UPDATE OF s, eds",
    )
    .bind(server_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal_error("lookup tracked local mysql server", e))?;

    let id = if let Some((existing_id, existing_host, existing_port, existing_user_host, db_count)) = existing {
        validate_local_mysql_reconnect_target(
            &existing_host,
            existing_port,
            &existing_user_host,
            port,
            db_count,
        )?;
        sqlx::query(
            "UPDATE external_db_servers \
             SET host = '127.0.0.1', port = $1, admin_user = $2, admin_password_enc = $3, \
                 maintenance_db = 'mysql', user_host = '127.0.0.1', \
                 server_version = COALESCE($4, server_version), \
                 can_provision = true, last_checked_at = NOW(), \
                 last_check_ok = true, last_check_message = $5, updated_at = NOW() \
             WHERE id = $6",
        )
        .bind(port)
        .bind(admin_user)
        .bind(&admin_password_enc)
        .bind(server_version)
        .bind(check_message)
        .bind(existing_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal_error("update local mysql server", e))?;
        existing_id
    } else {
        let srv: Option<(String, bool)> =
            sqlx::query_as("SELECT name, is_local FROM servers WHERE id = $1 FOR UPDATE")
                .bind(server_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| internal_error("lookup server name", e))?;
        let base_name = match srv {
            Some((n, is_local)) => local_mysql_display_name(Some(&n), is_local),
            None => local_mysql_display_name(None, true),
        };
        let short = &server_id.simple().to_string()[..8];
        let fallback_name = format!("Local MySQL ({short})");
        let port_name = format!("Local MySQL ({short}-{port})");

        let mut inserted: Option<Uuid> = None;
        for candidate in [&base_name, &fallback_name, &port_name] {
            match sqlx::query_as::<_, (Uuid,)>(
                "INSERT INTO external_db_servers \
                 (user_id, server_id, name, engine, host, port, tls_mode, \
                  admin_user, admin_password_enc, maintenance_db, user_host, \
                  server_version, can_provision, last_checked_at, last_check_ok, last_check_message) \
                 VALUES ($1, $2, $3, 'mysql', '127.0.0.1', $4, 'prefer', \
                         $5, $6, 'mysql', '127.0.0.1', $7, true, NOW(), true, $8) \
                 ON CONFLICT (name) DO NOTHING \
                 RETURNING id",
            )
            .bind(user_id)
            .bind(server_id)
            .bind(candidate)
            .bind(port)
            .bind(admin_user)
            .bind(&admin_password_enc)
            .bind(server_version)
            .bind(check_message)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| internal_error("insert local mysql server", e))?
            {
                Some((new_id,)) => {
                    inserted = Some(new_id);
                    break;
                }
                None => continue,
            }
        }
        let new_id = inserted.ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                "A Local MySQL server entry with that name already exists",
            )
        })?;
        sqlx::query("UPDATE servers SET local_mysql_server_id = $1 WHERE id = $2")
            .bind(new_id)
            .bind(server_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| internal_error("link tracked local mysql server", e))?;
        new_id
    };

    tx.commit()
        .await
        .map_err(|e| internal_error("commit local mysql upsert tx", e))?;

    sqlx::query_as::<_, ExternalDbServer>(&format!("{SELECT_SERVER} WHERE eds.id = $1"))
        .bind(id)
        .fetch_one(db)
        .await
        .map_err(|e| internal_error("fetch local mysql server", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        for ok in [
            "db.example.com",
            "10.0.0.5",
            "::1",
            "fd00::5",
            "my-db",
            "rds.eu-west-1.amazonaws.com",
        ] {
            assert!(is_valid_host(ok), "{ok}");
        }
        for bad in ["", "-h", "a b", "db;rm", "a..b", ".a", "x/y", "$(id)"] {
            assert!(!is_valid_host(bad), "{bad}");
        }
    }

    #[test]
    fn majors() {
        assert_eq!(server_major("170002"), Some(17));
        assert_eq!(server_major("90624"), Some(9));
        assert_eq!(server_major("8.4.3"), Some(8));
        assert_eq!(server_major("11.4.2-MariaDB-ubu2404"), Some(11));
        assert_eq!(server_major(""), None);
    }

    #[test]
    fn the_target_carries_no_credential() {
        let t = agent_target("postgres", "db", 5432, "require", Some("160004"));
        assert_eq!(t["server_major"], 16);
        assert!(t.get("password").is_none());
    }

    #[test]
    fn user_host_patterns() {
        assert!(is_valid_user_host("%"));
        assert!(is_valid_user_host("10.0.%"));
        assert!(!is_valid_user_host("a'b"));
        assert!(!is_valid_user_host(""));
    }

    #[test]
    fn local_mysql_display_names_are_clean_and_bounded() {
        assert_eq!(local_mysql_display_name(Some("Local Server"), true), "Local MySQL");
        assert_eq!(local_mysql_display_name(Some("app-01"), false), "Local MySQL (app-01)");
        assert_eq!(local_mysql_display_name(Some("  "), false), "Local MySQL");
        let huge = "x".repeat(200);
        assert!(local_mysql_display_name(Some(&huge), false).len() <= 100);
    }

    #[test]
    fn reconnect_target_guard_locks_host_port_and_user_host_when_in_use() {
        assert!(validate_local_mysql_reconnect_target("127.0.0.1", 3306, "127.0.0.1", 3306, 3).is_ok());
        assert!(validate_local_mysql_reconnect_target("127.0.0.1", 3306, "%", 3307, 0).is_ok());
        assert!(validate_local_mysql_reconnect_target("127.0.0.1", 3306, "127.0.0.1", 3307, 1).is_err());
        assert!(validate_local_mysql_reconnect_target("127.0.0.1", 3306, "%", 3306, 2).is_err());
        assert!(validate_local_mysql_reconnect_target("10.0.0.5", 3306, "127.0.0.1", 3306, 1).is_err());
    }
}
