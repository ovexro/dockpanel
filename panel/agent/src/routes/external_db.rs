//! `/external-db/*` — databases on servers DockPanel did not create (GH #225).
//!
//! ⛔ These are NEW routes on purpose, never optional fields on the container
//! routes (`/databases/*`, `/db-backups/*`). A pre-upgrade agent answers 404
//! here, so a newer panel can never make an old agent fall back to `docker exec`
//! into a same-named local container — container names are unique only per
//! host, and the fallback would act on whatever answers to that name.
//!
//! The prefix also sits outside `/db-backups/{db_name}/…`, so no database name
//! can collide with a static segment (the `dump` collision `database_backup.rs`
//! documents).

use axum::{Json, Router, extract::Path, http::StatusCode, routing::post};

use super::{AppState, is_valid_name};
use crate::services::{
    backups::BackupInfo,
    database_backup, encryption,
    external_db::{self, AdminLogin, RemoteTarget, is_valid_login, is_valid_password},
};

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn bad(msg: &str) -> ApiErr {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
}
fn fail(status: StatusCode, msg: String) -> ApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

fn check_target(t: &RemoteTarget) -> Result<(), ApiErr> {
    t.validate().map_err(|e| bad(&e))
}
fn check_admin(a: &AdminLogin) -> Result<(), ApiErr> {
    a.validate().map_err(|e| bad(&e))
}
fn check_login(user: &str, password: &str) -> Result<(), ApiErr> {
    if !is_valid_login(user) {
        return Err(bad("Invalid username"));
    }
    if !is_valid_password(password) {
        return Err(bad("Invalid password"));
    }
    Ok(())
}

/// Run a remote change as its own task, so a dropped request cannot stop it
/// between two statements.
async fn detached<T: Send + 'static>(
    fut: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, ApiErr> {
    tokio::spawn(fut).await.map_err(|e| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("The operation stopped unexpectedly: {e}"),
        )
    })
}

#[derive(serde::Deserialize)]
struct TestRequest {
    target: RemoteTarget,
    admin: Option<AdminLogin>,
}

/// POST /external-db/test — reachability, sign-in, version, provisioning rights.
async fn test(Json(req): Json<TestRequest>) -> Result<Json<external_db::TestReport>, ApiErr> {
    check_target(&req.target)?;
    if let Some(a) = &req.admin {
        check_admin(a)?;
    }
    external_db::test(&req.target, req.admin.as_ref())
        .await
        .map(Json)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))
}

#[derive(serde::Deserialize)]
struct ProvisionRequest {
    target: RemoteTarget,
    admin: AdminLogin,
    name: String,
    password: String,
}

/// POST /external-db/provision — create database `name` + login `name`.
async fn provision(Json(req): Json<ProvisionRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    check_target(&req.target)?;
    check_admin(&req.admin)?;
    if !is_valid_name(&req.name) || req.name.len() > 63 {
        return Err(bad("Invalid database name"));
    }
    check_login(&req.name, &req.password)?;
    // 422: the server refused (name taken, no privilege) — an answer the
    // operator can act on, which the panel only passes through for a 4xx.
    // Detached: if the caller goes away mid-way, provisioning still runs to
    // the end — including undoing a partial create — instead of stopping
    // between statements and leaving half-made objects behind.
    detached(async move {
        external_db::provision(&req.target, &req.admin, &req.name, &req.password).await
    })
    .await?
    .map_err(|e| fail(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

#[derive(serde::Deserialize)]
struct DropRequest {
    target: RemoteTarget,
    admin: AdminLogin,
    name: String,
}

/// POST /external-db/drop — drop database `name` and login `name`.
async fn drop_db(Json(req): Json<DropRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    check_target(&req.target)?;
    check_admin(&req.admin)?;
    if !is_valid_name(&req.name) || req.name.len() > 63 {
        return Err(bad("Invalid database name"));
    }
    detached(async move { external_db::drop_database(&req.target, &req.admin, &req.name).await })
        .await?
        .map_err(|e| fail(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

#[derive(serde::Deserialize)]
struct QueryRequest {
    target: RemoteTarget,
    user: String,
    password: String,
    database: String,
    sql: String,
}

/// POST /external-db/query — one statement as the database's own login.
async fn query(Json(req): Json<QueryRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    check_target(&req.target)?;
    check_login(&req.user, &req.password)?;
    if !is_valid_login(&req.database) {
        return Err(bad("Invalid database name"));
    }
    if req.sql.trim().is_empty() {
        return Err(bad("Query is empty"));
    }
    if req.sql.len() > 10_000 {
        return Err(bad("Query too long (max 10KB)"));
    }
    let r = external_db::query(
        &req.target,
        &req.user,
        &req.password,
        &req.database,
        &req.sql,
    )
    .await
    .map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({
        "columns": r.columns,
        "rows": r.rows,
        "row_count": r.row_count,
        "execution_time_ms": r.execution_time_ms,
        "truncated": r.truncated,
    })))
}

#[derive(serde::Deserialize)]
struct ResetRequest {
    target: RemoteTarget,
    user: String,
    database: String,
    old_password: String,
    new_password: String,
}

/// POST /external-db/reset-password — the login changes its own password.
async fn reset_password(Json(req): Json<ResetRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    check_target(&req.target)?;
    check_login(&req.user, &req.old_password)?;
    if !is_valid_password(&req.new_password) {
        return Err(bad("Invalid new_password"));
    }
    if !is_valid_login(&req.database) {
        return Err(bad("Invalid database name"));
    }
    detached(async move {
        external_db::reset_password(
            &req.target,
            &req.user,
            &req.database,
            &req.old_password,
            &req.new_password,
        )
        .await
    })
    .await?
    .map_err(|e| fail(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

#[derive(serde::Deserialize)]
struct DumpRequest {
    target: RemoteTarget,
    db_name: String,
    user: String,
    password: String,
    encryption_key: Option<String>,
}

/// POST /external-db/dump — dump into `/var/backups/dockpanel/databases/{db}/`.
async fn dump(Json(req): Json<DumpRequest>) -> Result<Json<BackupInfo>, ApiErr> {
    check_target(&req.target)?;
    check_login(&req.user, &req.password)?;
    if !database_backup::is_db_dir_name(&req.db_name) {
        return Err(bad("Invalid database name"));
    }
    let mut info = external_db::dump(&req.target, &req.db_name, &req.user, &req.password)
        .await
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Encrypted by the very code `/db-backups/dump` uses, so restores and the
    // verifier need no second path.
    if let Some(key) = req.encryption_key.as_deref() {
        super::database_backup::encrypt_dump(&req.db_name, &mut info, key).await?;
    }
    Ok(Json(info))
}

#[derive(serde::Deserialize)]
struct RestoreRequest {
    target: RemoteTarget,
    user: String,
    password: String,
    encryption_key: Option<String>,
}

/// POST /external-db/restore/{db_name}/{filename}
async fn restore(
    Path((db_name, filename)): Path<(String, String)>,
    Json(req): Json<RestoreRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    check_target(&req.target)?;
    check_login(&req.user, &req.password)?;
    if !database_backup::is_db_dir_name(&db_name) {
        return Err(bad("Invalid database name"));
    }
    if filename.ends_with(".archive.gz") || filename.ends_with(".archive.gz.enc") {
        return Err(bad(
            "MongoDB archives cannot be restored into an SQL server",
        ));
    }
    let filepath = database_backup::get_backup_path(&db_name, &filename)
        .map_err(|e| fail(StatusCode::NOT_FOUND, e))?;
    if filepath.ends_with(".enc") && req.encryption_key.as_deref().unwrap_or("").is_empty() {
        return Err(bad("Encryption key required for encrypted backup"));
    }
    let plaintext = encryption::plaintext_of(&filepath, req.encryption_key.as_deref())
        .await
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let path = plaintext.as_ref().map_or(filepath.as_str(), |p| p.path());

    // 422 for the same reason `/db-backups/.../restore` uses it: the failure is
    // about the file, and only a 4xx keeps the client's sentence intact.
    external_db::restore(&req.target, &db_name, &req.user, &req.password, path)
        .await
        .map_err(|e| fail(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    Ok(Json(serde_json::json!({
        "success": true,
        "db_name": db_name,
        "filename": filename,
        "db_type": req.target.engine,
    })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/external-db/test", post(test))
        .route("/external-db/provision", post(provision))
        .route("/external-db/drop", post(drop_db))
        .route("/external-db/query", post(query))
        .route("/external-db/reset-password", post(reset_password))
        .route("/external-db/dump", post(dump))
        .route("/external-db/restore/{db_name}/{filename}", post(restore))
}
