use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Path, Query},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use tokio_stream::StreamExt;

use super::{is_valid_domain, AppState};
use crate::safe_cmd::site_command;
use crate::services::deploy;

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

#[derive(Deserialize)]
pub struct DeployRequest {
    pub domain: String,
    pub repo_url: String,
    pub branch: String,
    pub deploy_script: Option<String>,
    /// Absent means no: the script runs as the site's user.
    #[serde(default)]
    pub script_as_root: bool,
    pub key_path: Option<String>,
}

#[derive(Deserialize)]
pub struct AtomicDeployRequest {
    pub domain: String,
    pub repo_url: String,
    pub branch: String,
    pub deploy_script: Option<String>,
    /// Absent means no: the script runs as the site's user.
    #[serde(default)]
    pub script_as_root: bool,
    pub key_path: Option<String>,
    pub keep_releases: Option<u32>,
    pub shared_dirs: Option<Vec<String>>,
    pub(crate) rust_build: Option<crate::services::rust_build::Build>,
}

#[derive(Deserialize)]
pub struct ActivateReleaseRequest {
    pub domain: String,
    pub release_id: String,
}

#[derive(Serialize)]
pub struct ReleaseInfoResponse {
    pub id: String,
    pub active: bool,
    pub commit_hash: Option<String>,
    pub created_at: String,
}

#[derive(Deserialize)]
pub struct KeygenRequest {
    pub domain: String,
}

/// POST /deploy/run — Clone/pull and optionally run deploy script.
async fn run_deploy(
    Json(body): Json<DeployRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    // Validate domain
    if !is_valid_domain(&body.domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }

    // Validate repo_url
    if body.repo_url.is_empty() || body.repo_url.starts_with('-') {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid repo_url"));
    }
    if !body.repo_url.starts_with("https://") && !body.repo_url.starts_with("http://")
        && !body.repo_url.starts_with("git@") && !body.repo_url.starts_with("ssh://") {
        return Err(err(StatusCode::BAD_REQUEST, "repo_url must use https://, http://, ssh://, or git@ protocol"));
    }

    // Validate branch
    if body.branch.is_empty() || body.branch.starts_with('-') || body.branch.contains("..") {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid branch name"));
    }

    tracing::info!("Deploying {} from {} ({})", body.domain, body.repo_url, body.branch);

    // 1. Clone or pull
    let git_result = deploy::clone_or_pull(
        &body.domain,
        &body.repo_url,
        &body.branch,
        body.key_path.as_deref(),
    )
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    if !git_result.success {
        return Ok(Json(serde_json::json!({
            "success": false,
            "output": git_result.output,
            "commit_hash": git_result.commit_hash,
            "duration_ms": git_result.duration_ms,
            "stage": "git",
        })));
    }

    let mut total_output = git_result.output;
    let total_duration = git_result.duration_ms;

    // 2. Run deploy script (if provided)
    if let Some(ref script) = body.deploy_script {
        if !script.trim().is_empty() {
            total_output.push_str("\n--- Deploy Script ---\n");

            let (script_ok, script_output) = deploy::run_script(&body.domain, script, body.script_as_root)
                .await
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

            total_output.push_str(&script_output);

            if !script_ok {
                return Ok(Json(serde_json::json!({
                    "success": false,
                    "output": total_output,
                    "commit_hash": git_result.commit_hash,
                    "duration_ms": total_duration,
                    "stage": "script",
                })));
            }
        }
    }

    match crate::services::app_process::restart_app_service(&body.domain) {
        Ok(true) => total_output.push_str("\n==> Restarted app service\n"),
        Ok(false) => {}
        Err(e) => {
            total_output.push_str(&format!("\n==> Failed to restart app service: {e}\n"));
            return Ok(Json(serde_json::json!({
                "success": false,
                "output": total_output,
                "commit_hash": git_result.commit_hash,
                "duration_ms": total_duration,
                "stage": "restart",
            })));
        }
    }

    match crate::services::site_workers::restart_deploy_workers(&body.domain) {
        Ok(0) => {}
        Ok(n) => total_output.push_str(&format!("==> Restarted {n} worker process(es)\n")),
        Err(e) => {
            total_output.push_str(&format!("\n==> Failed to restart workers: {e}\n"));
            return Ok(Json(serde_json::json!({
                "success": false,
                "output": total_output,
                "commit_hash": git_result.commit_hash,
                "duration_ms": total_duration,
                "stage": "restart",
            })));
        }
    }

    tracing::info!(
        "Deploy complete for {} (commit: {:?})",
        body.domain,
        git_result.commit_hash
    );

    Ok(Json(serde_json::json!({
        "success": true,
        "output": total_output,
        "commit_hash": git_result.commit_hash,
        "duration_ms": total_duration,
    })))
}

/// POST /deploy/keygen — Generate SSH deploy key pair.
async fn keygen(
    Json(body): Json<KeygenRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&body.domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }

    let (public_key, key_path) = deploy::generate_deploy_key(&body.domain)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    Ok(Json(serde_json::json!({
        "public_key": public_key,
        "key_path": key_path,
    })))
}

/// POST /deploy/atomic — Zero-downtime deploy with atomic symlink swap.
async fn atomic_deploy(
    Json(body): Json<AtomicDeployRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if body.rust_build.is_some() {
        return Err(err(StatusCode::BAD_REQUEST, "Use the Rust build endpoint"));
    }
    deploy_atomic_inner(body).await
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RustStep {
    Resume { ticket: String },
    Prepare(Box<AtomicDeployRequest>),
}

// A distinct route makes older agents fail closed instead of silently
// treating this as an ordinary deployment, or bypassing the checkpoints.
async fn rust_deploy(Json(step): Json<RustStep>) -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::rust_build::Gate;
    let (tx, rx) = tokio::sync::oneshot::channel();
    match step {
        RustStep::Resume { ticket } => {
            if !uuid::Uuid::parse_str(&ticket).is_ok_and(|id| Gate::resume(id, tx)) {
                return Err(err(StatusCode::CONFLICT, "Build authorization expired"));
            }
        }
        RustStep::Prepare(mut body) => {
            let Some(build) = body.rust_build.as_mut() else {
                return Err(err(StatusCode::BAD_REQUEST, "Missing Rust build"));
            };
            if body.script_as_root || body.deploy_script.as_deref().is_some_and(|s| !s.is_empty()) {
                return Err(err(StatusCode::BAD_REQUEST, "Rust builds cannot run deploy scripts"));
            }
            let gate = Gate::start(tx);
            build.gate = gate.clone();
            body.shared_dirs = Some(vec!["storage".into(), ".env".into()]);
            tokio::spawn(async move {
                let value = match deploy_atomic_inner(*body).await {
                    Ok(Json(report)) => report,
                    Err((_, Json(error))) => serde_json::json!({"success":false, "output":error["error"]}),
                };
                gate.respond(value);
            });
        }
    }
    rx.await.map(Json).map_err(|_| err(StatusCode::CONFLICT, "Rust build interrupted"))
}

async fn deploy_atomic_inner(body: AtomicDeployRequest) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&body.domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    if body.repo_url.is_empty() || body.repo_url.starts_with('-') {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid repo_url"));
    }
    if !body.repo_url.starts_with("https://") && !body.repo_url.starts_with("http://")
        && !body.repo_url.starts_with("git@") && !body.repo_url.starts_with("ssh://") {
        return Err(err(StatusCode::BAD_REQUEST, "repo_url must use https://, http://, ssh://, or git@ protocol"));
    }
    if body.branch.is_empty() || body.branch.starts_with('-') || body.branch.contains("..") {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid branch name"));
    }

    let keep = body.keep_releases.unwrap_or(5).clamp(2, 20);

    // Default shared dirs for PHP sites (WordPress-compatible)
    let default_shared = vec![
        "wp-content/uploads".to_string(),
        ".env".to_string(),
    ];
    let shared = body.shared_dirs.as_ref().unwrap_or(&default_shared);
    let shared_refs: Vec<&str> = shared.iter().map(|s| s.as_str()).collect();

    // Validate shared paths (no traversal)
    for s in &shared_refs {
        if s.contains("..") || s.starts_with('/') {
            return Err(err(StatusCode::BAD_REQUEST, "Shared paths must not contain '..' or start with '/'"));
        }
    }

    tracing::info!("Atomic deploy {} ({}) keep={}", body.domain, body.branch, keep);

    let _site_guard = if body.rust_build.is_some() {
        crate::site_lock::try_lock_site(&body.domain)
            .ok_or_else(|| err(StatusCode::CONFLICT, "Site is busy; retry deployment later"))?
    } else {
        crate::site_lock::lock_site(&body.domain).await
    };
    if body.rust_build.is_some() && (!crate::services::nginx::is_site_live(&body.domain)
        || crate::services::app_process::owned_service_name(&body.domain).is_none())
    {
        return Err(err(StatusCode::CONFLICT, "Rust build requires an enabled site with a managed app"));
    }
    let result = deploy::atomic_deploy(
        &body.domain,
        &body.repo_url,
        &body.branch,
        body.key_path.as_deref(),
        body.deploy_script.as_deref(),
        body.script_as_root,
        keep,
        &shared_refs,
        body.rust_build.as_ref(),
    )
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    Ok(Json(serde_json::json!({
        "success": result.success,
        "output": result.output,
        "commit_hash": result.commit_hash,
        "duration_ms": result.duration_ms,
    })))
}

/// GET /deploy/releases/:domain — List releases for a site.
async fn list_releases(
    Path(domain): Path<String>,
) -> Result<Json<Vec<ReleaseInfoResponse>>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }

    let releases = deploy::list_releases(&domain)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    let response: Vec<ReleaseInfoResponse> = releases
        .into_iter()
        .map(|r| ReleaseInfoResponse {
            id: r.id,
            active: r.active,
            commit_hash: r.commit_hash,
            created_at: r.created_at,
        })
        .collect();

    Ok(Json(response))
}

/// POST /deploy/activate — Activate (rollback to) a specific release.
async fn activate_release(
    Json(body): Json<ActivateReleaseRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&body.domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }

    let _site_guard = crate::site_lock::lock_site(&body.domain).await;
    deploy::activate_release(&body.domain, &body.release_id)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    tracing::info!("Activated release {} for {}", body.release_id, body.domain);

    Ok(Json(serde_json::json!({
        "success": true,
        "message": format!("Release {} activated", body.release_id),
    })))
}

/// POST /sites/{domain}/laravel-migrate — Run Laravel migrations safely.
/// Uses argument arrays instead of shell interpolation to prevent injection.
async fn laravel_migrate(
    Path(domain): Path<String>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }

    let site_dir = format!("/var/www/{domain}");
    if !std::path::Path::new(&site_dir).exists() {
        return Err(err(StatusCode::NOT_FOUND, "Site directory not found"));
    }

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        // `artisan` is a file in the site's own repository.
        site_command(&site_dir, "php")
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
            .args(["artisan", "migrate", "--force"])
            .current_dir(&site_dir)
            .output(),
    )
    .await
    .map_err(|_| err(StatusCode::GATEWAY_TIMEOUT, "Migration timed out"))?
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Migration failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if output.status.success() {
        tracing::info!("Laravel migrations completed for {domain}");
        Ok(Json(serde_json::json!({
            "success": true,
            "output": stdout,
        })))
    } else {
        tracing::warn!("Laravel migrations failed for {domain}: {stderr}");
        Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Migration failed: {stderr}")))
    }
}

#[derive(Deserialize)]
pub struct UploadReleaseQuery {
    pub commit: Option<String>,
    pub keep_releases: Option<u32>,
    pub runtime: Option<String>,
    pub app_command: Option<String>,
    /// Comma-separated relative paths persisted in `/var/www/{domain}/shared/`.
    pub shared_dirs: Option<String>,
    #[serde(default)]
    pub migrate: bool,
}

/// RAII guard so a staged upload tarball is always removed on error or exit.
struct TempArchive(PathBuf);

impl Drop for TempArchive {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// POST /deploy/upload/{domain} — Stream a prebuilt `.tar.gz` release archive
/// and activate it atomically under `/var/www/{domain}/releases/{timestamp}`.
async fn upload_release(
    Path(domain): Path<String>,
    Query(query): Query<UploadReleaseQuery>,
    body: Body,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    if let Some(ref c) = query.commit {
        if c.len() > 64
            || !c
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/' | '@' | '+'))
        {
            return Err(err(StatusCode::BAD_REQUEST, "Invalid commit/version label"));
        }
    }
    let runtime = query.runtime.as_deref().unwrap_or("rust");
    if !matches!(runtime, "static" | "php" | "proxy" | "node" | "python" | "rust") {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid runtime"));
    }
    let keep = query.keep_releases.unwrap_or(5).clamp(2, 20);

    let shared_owned: Vec<String> = match query.shared_dirs {
        Some(ref raw) => raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => match runtime {
            "rust" => vec!["storage".to_string()],
            "php" => vec!["wp-content/uploads".to_string()],
            _ => Vec::new(),
        },
    };
    for s in &shared_owned {
        if s.contains("..") || s.starts_with('/') {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Shared paths must not contain '..' or start with '/'",
            ));
        }
    }
    let shared_refs: Vec<&str> = shared_owned.iter().map(String::as_str).collect();

    // Stage under `/var/lib/dockpanel/run` (inside the agent's ReadWritePaths).
    let stage_dir = if cfg!(test) {
        std::env::temp_dir().join("dockpanel-upload-stage")
    } else {
        PathBuf::from("/var/lib/dockpanel/run")
    };
    std::fs::create_dir_all(&stage_dir)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Cannot create upload staging dir: {e}")))?;
    let archive_path = stage_dir.join(format!("release-{}-{}.tar.gz", domain, uuid::Uuid::new_v4()));
    let _guard = TempArchive(archive_path.clone());

    let mut file = {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        opts.open(&archive_path)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Cannot create temp archive: {e}")))?
    };

    let mut stream = body.into_data_stream();
    let mut total_bytes: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk
            .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Upload stream error: {e}")))?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > deploy::MAX_RELEASE_ARCHIVE_BYTES {
            return Err(err(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!(
                    "Release archive exceeds {} MiB limit",
                    deploy::MAX_RELEASE_ARCHIVE_BYTES / (1024 * 1024)
                ),
            ));
        }
        file.write_all(&bytes)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed writing archive: {e}")))?;
    }
    file.flush()
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed flushing archive: {e}")))?;
    drop(file);

    if total_bytes == 0 {
        return Err(err(StatusCode::BAD_REQUEST, "Uploaded release archive is empty"));
    }

    tracing::info!(
        "Deploying uploaded release archive for {} ({} bytes, runtime={})",
        domain,
        total_bytes,
        runtime
    );

    let _site_guard = crate::site_lock::lock_site(&domain).await;
    let result = deploy::deploy_release_archive(
        &domain,
        &archive_path,
        query.commit.as_deref(),
        keep,
        &shared_refs,
        query.app_command.as_deref(),
        runtime,
        query.migrate,
    )
    .await
    .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    Ok(Json(serde_json::json!({
        "success": result.success,
        "output": result.output,
        "commit_hash": result.commit_hash,
        "duration_ms": result.duration_ms,
    })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/deploy/run", post(run_deploy))
        .route("/deploy/atomic", post(atomic_deploy))
        .route("/deploy/rust/prepare", post(rust_deploy))
        .route(
            "/deploy/upload/{domain}",
            post(upload_release).layer(DefaultBodyLimit::disable()),
        )
        .route("/deploy/releases/{domain}", get(list_releases))
        .route("/deploy/activate", post(activate_release))
        .route("/deploy/keygen", post(keygen))
        .route("/sites/{domain}/laravel-migrate", post(laravel_migrate))
}
