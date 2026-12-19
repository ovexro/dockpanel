use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use uuid::Uuid;

use crate::auth::{AuthUser, Claims};
use crate::error::{agent_error, err, internal_error, ApiError};
use crate::models::Site;
use crate::routes::site_workers::validate_socket_relpath;
use crate::routes::sites::is_safe_proxy_port;
use crate::services::activity;
use crate::AppState;

const MAX_PROXY_ROUTES_PER_SITE: i64 = 32;

static SITE_FOR_CALLER_ALL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!("SELECT s.* FROM sites s WHERE {}", crate::helpers::SITE_CALLER_PREDICATE)
});

#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct SiteProxyRoute {
    pub id: Uuid,
    pub site_id: Uuid,
    pub path_prefix: String,
    pub target_type: String,
    pub target_socket: Option<String>,
    pub target_port: Option<i32>,
    pub websocket: bool,
    pub proxy_buffering: bool,
    pub no_logs: bool,
    pub no_store: bool,
    pub max_body_kb: i32,
    pub read_timeout_secs: i32,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(serde::Deserialize)]
pub struct CreateProxyRouteRequest {
    pub path_prefix: String,
    pub target_type: String,
    #[serde(default)]
    pub target_socket: Option<String>,
    #[serde(default)]
    pub target_port: Option<i32>,
    #[serde(default = "default_true")]
    pub websocket: bool,
    #[serde(default)]
    pub proxy_buffering: bool,
    #[serde(default)]
    pub no_logs: bool,
    #[serde(default)]
    pub no_store: bool,
    #[serde(default = "default_max_body_kb")]
    pub max_body_kb: i32,
    #[serde(default = "default_read_timeout_secs")]
    pub read_timeout_secs: i32,
}

#[derive(serde::Deserialize)]
pub struct UpdateProxyRouteRequest {
    pub path_prefix: Option<String>,
    pub target_type: Option<String>,
    pub target_socket: Option<String>,
    pub target_port: Option<i32>,
    pub websocket: Option<bool>,
    pub proxy_buffering: Option<bool>,
    pub no_logs: Option<bool>,
    pub no_store: Option<bool>,
    pub max_body_kb: Option<i32>,
    pub read_timeout_secs: Option<i32>,
}

fn default_true() -> bool {
    true
}
fn default_max_body_kb() -> i32 {
    1024
}
fn default_read_timeout_secs() -> i32 {
    75
}

fn validate_path_prefix(raw: &str) -> Result<String, ApiError> {
    let p = raw.trim();
    if p.len() < 2 || p.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "path_prefix must be 2-128 characters (e.g. /peerjs/)",
        ));
    }
    if !p.starts_with('/') || p == "/" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "path_prefix must start with '/' and cannot be root '/'",
        ));
    }
    if p.starts_with("/.well-known") {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "path_prefix cannot override /.well-known",
        ));
    }
    if p.contains("..") || p.contains("//") || p.contains('\0') {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "path_prefix contains invalid path sequence",
        ));
    }
    if !p
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "path_prefix may only contain letters, digits, '/', '-', '_', and '.'",
        ));
    }
    Ok(p.to_string())
}

fn validate_route_target(
    target_type_raw: &str,
    target_socket_raw: Option<&str>,
    target_port_raw: Option<i32>,
) -> Result<(String, Option<String>, Option<i32>), ApiError> {
    match target_type_raw.trim().to_ascii_lowercase().as_str() {
        "unix" => {
            let sock = target_socket_raw
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    err(
                        StatusCode::BAD_REQUEST,
                        "target_socket is required for unix proxy routes",
                    )
                })?;
            let clean = validate_socket_relpath(sock)?;
            Ok(("unix".to_string(), Some(clean), None))
        }
        "tcp" => {
            let port = target_port_raw.ok_or_else(|| {
                err(
                    StatusCode::BAD_REQUEST,
                    "target_port is required for tcp proxy routes",
                )
            })?;
            if !is_safe_proxy_port(port) {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "target_port must be between 1024 and 65535 and not a reserved/system port",
                ));
            }
            Ok(("tcp".to_string(), None, Some(port)))
        }
        _ => Err(err(
            StatusCode::BAD_REQUEST,
            "target_type must be 'unix' or 'tcp'",
        )),
    }
}

fn validate_route_limits(max_body_kb: i32, read_timeout_secs: i32) -> Result<(), ApiError> {
    if !(1..=1_048_576).contains(&max_body_kb) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "max_body_kb must be between 1 and 1048576",
        ));
    }
    if !(5..=86_400).contains(&read_timeout_secs) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "read_timeout_secs must be between 5 and 86400",
        ));
    }
    Ok(())
}

async fn resolve_site(state: &AppState, site_id: Uuid, claims: &Claims) -> Result<Site, ApiError> {
    sqlx::query_as(SITE_FOR_CALLER_ALL.as_str())
        .bind(site_id)
        .bind(claims.sub)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("resolve site for proxy routes", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Site not found"))
}

async fn lock_site_for_proxy_routes(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    site_id: Uuid,
) -> Result<(), ApiError> {
    let locked: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM sites WHERE id = $1 FOR UPDATE")
            .bind(site_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| internal_error("lock site for proxy routes", e))?;
    if locked.is_none() {
        return Err(err(StatusCode::NOT_FOUND, "Site not found"));
    }
    Ok(())
}

fn sync_payload(routes: &[SiteProxyRoute]) -> serde_json::Value {
    let list: Vec<serde_json::Value> = routes
        .iter()
        .map(|r| {
            serde_json::json!({
                "path_prefix": r.path_prefix,
                "target_type": r.target_type,
                "target_socket": r.target_socket,
                "target_port": r.target_port,
                "websocket": r.websocket,
                "proxy_buffering": r.proxy_buffering,
                "no_logs": r.no_logs,
                "no_store": r.no_store,
                "max_body_kb": r.max_body_kb,
                "read_timeout_secs": r.read_timeout_secs,
            })
        })
        .collect();
    serde_json::json!({ "routes": list })
}

/// GET /api/sites/{id}/proxy-routes — list structured sub-path proxy routes.
pub async fn list(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<SiteProxyRoute>>, ApiError> {
    let _site = resolve_site(&state, id, &claims).await?;
    let routes: Vec<SiteProxyRoute> = sqlx::query_as(
        "SELECT * FROM site_proxy_routes WHERE site_id = $1 ORDER BY path_prefix ASC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list site proxy routes", e))?;
    Ok(Json(routes))
}

/// POST /api/sites/{id}/proxy-routes — add a sub-path proxy route and sync nginx.
pub async fn create(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<CreateProxyRouteRequest>,
) -> Result<(StatusCode, Json<SiteProxyRoute>), ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    let site = resolve_site(&state, id, &claims).await?;
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;

    let path_prefix = validate_path_prefix(&body.path_prefix)?;
    let (target_type, target_socket, target_port) = validate_route_target(
        &body.target_type,
        body.target_socket.as_deref(),
        body.target_port,
    )?;
    validate_route_limits(body.max_body_kb, body.read_timeout_secs)?;

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| internal_error("begin proxy route tx", e))?;
    lock_site_for_proxy_routes(&mut tx, id).await?;

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM site_proxy_routes WHERE site_id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| internal_error("count proxy routes", e))?;
    if count >= MAX_PROXY_ROUTES_PER_SITE {
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!("Maximum {MAX_PROXY_ROUTES_PER_SITE} proxy routes per site reached"),
        ));
    }

    let route: SiteProxyRoute = sqlx::query_as(
        "INSERT INTO site_proxy_routes (site_id, path_prefix, target_type, target_socket, target_port, websocket, proxy_buffering, no_logs, no_store, max_body_kb, read_timeout_secs) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING *",
    )
    .bind(id)
    .bind(&path_prefix)
    .bind(&target_type)
    .bind(&target_socket)
    .bind(target_port)
    .bind(body.websocket)
    .bind(body.proxy_buffering)
    .bind(body.no_logs)
    .bind(body.no_store)
    .bind(body.max_body_kb)
    .bind(body.read_timeout_secs)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(ref db_err) = e
            && db_err.code().as_deref() == Some("23505")
        {
            return err(
                StatusCode::CONFLICT,
                "A proxy route for this path prefix already exists on this site",
            );
        }
        internal_error("create site proxy route", e)
    })?;

    let all_routes: Vec<SiteProxyRoute> = sqlx::query_as(
        "SELECT * FROM site_proxy_routes WHERE site_id = $1 ORDER BY path_prefix ASC",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| internal_error("reload proxy routes", e))?;

    agent
        .put(
            &format!("/nginx/proxy-routes/{}", site.domain),
            sync_payload(&all_routes),
        )
        .await
        .map_err(|e| agent_error("Site proxy routes sync", e))?;

    tx.commit()
        .await
        .map_err(|e| internal_error("commit proxy route tx", e))?;

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "site.proxy_route_create",
        Some("site"),
        Some(&site.domain),
        Some(&format!("{path_prefix} ({target_type})")),
        None,
        claims.key_id,
    )
    .await;

    Ok((StatusCode::CREATED, Json(route)))
}

/// PUT /api/sites/{id}/proxy-routes/{route_id} — update a sub-path proxy route and sync nginx.
pub async fn update(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, route_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<UpdateProxyRouteRequest>,
) -> Result<Json<SiteProxyRoute>, ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    let site = resolve_site(&state, id, &claims).await?;
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| internal_error("begin proxy route update tx", e))?;
    lock_site_for_proxy_routes(&mut tx, id).await?;

    let existing: SiteProxyRoute = sqlx::query_as(
        "SELECT * FROM site_proxy_routes WHERE id = $1 AND site_id = $2",
    )
    .bind(route_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal_error("load proxy route", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Proxy route not found"))?;

    let path_prefix = match body.path_prefix {
        Some(ref p) => validate_path_prefix(p)?,
        None => existing.path_prefix.clone(),
    };
    let target_type_input = body.target_type.as_deref().unwrap_or(&existing.target_type);
    let target_socket_input = body.target_socket.as_deref().or(existing.target_socket.as_deref());
    let target_port_input = body.target_port.or(existing.target_port);
    let (target_type, target_socket, target_port) =
        validate_route_target(target_type_input, target_socket_input, target_port_input)?;

    let websocket = body.websocket.unwrap_or(existing.websocket);
    let proxy_buffering = body.proxy_buffering.unwrap_or(existing.proxy_buffering);
    let no_logs = body.no_logs.unwrap_or(existing.no_logs);
    let no_store = body.no_store.unwrap_or(existing.no_store);
    let max_body_kb = body.max_body_kb.unwrap_or(existing.max_body_kb);
    let read_timeout_secs = body.read_timeout_secs.unwrap_or(existing.read_timeout_secs);
    validate_route_limits(max_body_kb, read_timeout_secs)?;

    let updated: SiteProxyRoute = sqlx::query_as(
        "UPDATE site_proxy_routes SET path_prefix = $1, target_type = $2, target_socket = $3, \
         target_port = $4, websocket = $5, proxy_buffering = $6, no_logs = $7, no_store = $8, \
         max_body_kb = $9, read_timeout_secs = $10, updated_at = NOW() \
         WHERE id = $11 AND site_id = $12 RETURNING *",
    )
    .bind(&path_prefix)
    .bind(&target_type)
    .bind(&target_socket)
    .bind(target_port)
    .bind(websocket)
    .bind(proxy_buffering)
    .bind(no_logs)
    .bind(no_store)
    .bind(max_body_kb)
    .bind(read_timeout_secs)
    .bind(route_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(ref db_err) = e
            && db_err.code().as_deref() == Some("23505")
        {
            return err(
                StatusCode::CONFLICT,
                "A proxy route for this path prefix already exists on this site",
            );
        }
        internal_error("update site proxy route", e)
    })?;

    let all_routes: Vec<SiteProxyRoute> = sqlx::query_as(
        "SELECT * FROM site_proxy_routes WHERE site_id = $1 ORDER BY path_prefix ASC",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| internal_error("reload proxy routes", e))?;

    agent
        .put(
            &format!("/nginx/proxy-routes/{}", site.domain),
            sync_payload(&all_routes),
        )
        .await
        .map_err(|e| agent_error("Site proxy routes sync", e))?;

    tx.commit()
        .await
        .map_err(|e| internal_error("commit proxy route update tx", e))?;

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "site.proxy_route_update",
        Some("site"),
        Some(&site.domain),
        Some(&format!("{path_prefix} ({target_type})")),
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(updated))
}

/// DELETE /api/sites/{id}/proxy-routes/{route_id} — remove a sub-path proxy route and sync nginx.
pub async fn remove(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, route_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    let site = resolve_site(&state, id, &claims).await?;
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| internal_error("begin proxy route delete tx", e))?;
    lock_site_for_proxy_routes(&mut tx, id).await?;

    let existing: Option<SiteProxyRoute> = sqlx::query_as(
        "DELETE FROM site_proxy_routes WHERE id = $1 AND site_id = $2 RETURNING *",
    )
    .bind(route_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal_error("delete site proxy route", e))?;

    let Some(removed) = existing else {
        return Err(err(StatusCode::NOT_FOUND, "Proxy route not found"));
    };

    let remaining: Vec<SiteProxyRoute> = sqlx::query_as(
        "SELECT * FROM site_proxy_routes WHERE site_id = $1 ORDER BY path_prefix ASC",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| internal_error("reload proxy routes", e))?;

    agent
        .put(
            &format!("/nginx/proxy-routes/{}", site.domain),
            sync_payload(&remaining),
        )
        .await
        .map_err(|e| agent_error("Site proxy routes sync", e))?;

    tx.commit()
        .await
        .map_err(|e| internal_error("commit proxy route delete tx", e))?;

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "site.proxy_route_delete",
        Some("site"),
        Some(&site.domain),
        Some(&removed.path_prefix),
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_route_path_prefix_and_target_validation() {
        assert_eq!(validate_path_prefix("/peerjs/").unwrap(), "/peerjs/");
        assert_eq!(validate_path_prefix("/api/v1/ws").unwrap(), "/api/v1/ws");
        for bad in ["", "/", "peerjs/", "/.well-known/acme-challenge/", "/a/../b", "/a//b", "/a;b"] {
            assert!(validate_path_prefix(bad).is_err(), "accepted {bad}");
        }

        let (kind, sock, port) = validate_route_target("unix", Some("shared/run/peerjs.sock"), None).unwrap();
        assert_eq!(kind, "unix");
        assert_eq!(sock.as_deref(), Some("shared/run/peerjs.sock"));
        assert_eq!(port, None);
        let abs_socket = "/run/peerjs/peerjs.sock";
        assert!(validate_route_target("unix", Some(abs_socket), None).is_err());

        let (kind, sock, port) = validate_route_target("tcp", None, Some(8090)).unwrap();
        assert_eq!(kind, "tcp");
        assert_eq!(sock, None);
        assert_eq!(port, Some(8090));
        assert!(validate_route_target("tcp", None, Some(3306)).is_err());
        assert!(validate_route_target("tcp", None, Some(80)).is_err());
        assert!(validate_route_target("http", None, Some(8090)).is_err());
    }
}
