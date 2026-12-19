use axum::{
    body::Body,
    extract::{Path, Query},
    http::StatusCode,
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::Deserialize;

use super::{is_valid_domain, AppState};
use crate::services::files;

#[derive(Deserialize)]
struct PathQuery {
    path: Option<String>,
}

#[derive(Deserialize)]
struct CreateQuery {
    path: Option<String>,
    r#type: Option<String>, // "file" or "dir"
}

#[derive(Deserialize)]
struct RenameBody {
    from: String,
    to: String,
}

#[derive(Deserialize)]
struct WriteBody {
    path: String,
    content: String,
}

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

/// GET /files/{domain}/list?path=
async fn list_dir(
    Path(domain): Path<String>,
    Query(q): Query<PathQuery>,
) -> Result<Json<Vec<files::FileEntry>>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let rel = q.path.as_deref().unwrap_or("/");
    let safe = files::resolve_safe_path(&domain, rel)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    if !safe.path().is_dir() {
        return Err(err(StatusCode::BAD_REQUEST, "Not a directory"));
    }

    let site_root = std::path::PathBuf::from(format!("/var/www/{domain}"));
    let entries = files::list_directory(&safe, Some(&site_root))
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(entries))
}

/// Status for a file-service error: a refusal the operator can act on, or a
/// fault only an incident id should describe.
///
/// Every sentence below is a decision the service made deliberately — a size
/// cap, a text-vs-binary test, a name that is already taken, a path that is
/// already gone. The agent stat'd the file successfully and refused; nothing
/// broke. As 5xx the panel replaced all of them with "Operation failed.
/// Reference: {uuid}", so "New Folder" onto an existing name and a genuine agent
/// outage were the same screen, and opening a .png in the editor looked like
/// infrastructure failure. The path refusals four lines up were already 400 and
/// already survived — these are the ones that did not.
fn file_status(e: String) -> ApiErr {
    let status = if e.starts_with("File not found")
        || e == "Source does not exist"
        || e == "Path does not exist"
    {
        StatusCode::NOT_FOUND
    } else if e == "Path already exists" || e == "Destination already exists" {
        StatusCode::CONFLICT
    } else if e == "File too large (max 2MB)" {
        StatusCode::PAYLOAD_TOO_LARGE
    } else if e == "File is binary or not readable as text" {
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    err(status, &e)
}

/// GET /files/{domain}/read?path=
async fn read_file(
    Path(domain): Path<String>,
    Query(q): Query<PathQuery>,
) -> Result<Json<files::FileContent>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let rel = q.path.as_deref().ok_or_else(|| err(StatusCode::BAD_REQUEST, "path required"))?;
    let safe = files::resolve_safe_path(&domain, rel)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    let content = files::read_file(&safe)
        .await
        .map_err(file_status)?;
    Ok(Json(content))
}

/// PUT /files/{domain}/write
async fn write_file(
    Path(domain): Path<String>,
    Json(body): Json<WriteBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let safe = files::resolve_safe_path(&domain, &body.path)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    files::write_file(&safe, &body.content)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    Ok(Json(serde_json::json!({ "success": true })))
}

/// POST /files/{domain}/create?path=&type=
async fn create_entry(
    Path(domain): Path<String>,
    Query(q): Query<CreateQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let rel = q.path.as_deref().ok_or_else(|| err(StatusCode::BAD_REQUEST, "path required"))?;
    let is_dir = q.r#type.as_deref() == Some("dir");
    let safe = files::resolve_safe_path(&domain, rel)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    files::create_entry(&safe, is_dir)
        .await
        .map_err(file_status)?;

    Ok(Json(serde_json::json!({ "success": true })))
}

/// POST /files/{domain}/rename
async fn rename_entry(
    Path(domain): Path<String>,
    Json(body): Json<RenameBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let from = files::resolve_safe_child(&domain, &body.from)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let to = files::resolve_safe_path(&domain, &body.to)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    files::rename_entry(&from, &to)
        .await
        .map_err(file_status)?;

    Ok(Json(serde_json::json!({ "success": true })))
}

/// DELETE /files/{domain}/delete?path=
async fn delete_entry(
    Path(domain): Path<String>,
    Query(q): Query<PathQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let rel = q.path.as_deref().ok_or_else(|| err(StatusCode::BAD_REQUEST, "path required"))?;
    let safe = files::resolve_safe_child(&domain, rel)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    files::delete_entry(&safe)
        .await
        .map_err(file_status)?;

    Ok(Json(serde_json::json!({ "success": true })))
}

/// GET /files/{domain}/download?path= — Download a file as raw bytes.
///
/// Streamed, not read into memory whole: a site's own webroot routinely holds
/// files well past the file manager's 2MB text-editor cap (DB dumps, logs,
/// media) with no per-site disk quota (see `resolve_safe_path`'s own callers),
/// and this handler is reachable by the site's own non-admin owner. The
/// agent — the one process per box mediating deploys/backups/terminal/Docker
/// for every tenant — runs under a 512MB `MemoryMax` cgroup
/// (`dockpanel-agent.service`); `tokio::fs::read`-ing an arbitrarily large
/// file into a `Vec<u8>` before sending a single response byte let an
/// ordinary tenant OOM-kill it with one request.
async fn download_file(
    Path(domain): Path<String>,
    Query(q): Query<PathQuery>,
) -> Result<impl axum::response::IntoResponse, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let rel = q.path.as_deref().ok_or_else(|| err(StatusCode::BAD_REQUEST, "path required"))?;
    let safe = files::resolve_safe_path(&domain, rel)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    if safe.path().is_dir() {
        return Err(err(StatusCode::BAD_REQUEST, "Cannot download a directory"));
    }

    let file = safe
        .open_file()
        .map(tokio::fs::File::from_std)
        .map_err(|_| err(StatusCode::NOT_FOUND, "File not found"))?;
    let len = file
        .metadata()
        .await
        .map(|m| m.len())
        .map_err(|_| err(StatusCode::NOT_FOUND, "File not found"))?;

    let filename = safe
        .path()
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("download");
    let safe_filename = filename.replace('"', "").replace(['\\', '\n', '\r'], "");

    let stream = tokio_util::io::ReaderStream::new(file);

    Ok((
        [
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{safe_filename}\""),
            ),
            (
                axum::http::header::CONTENT_TYPE,
                "application/octet-stream".to_string(),
            ),
            (axum::http::header::CONTENT_LENGTH, len.to_string()),
        ],
        Body::from_stream(stream),
    ))
}

#[derive(Deserialize)]
struct ChmodBody {
    path: String,
    mode: String,
    #[serde(default)]
    recursive: bool,
}

#[derive(Deserialize)]
struct CopyBody {
    from: String,
    to: String,
}

#[derive(Deserialize)]
struct CompressBody {
    paths: Vec<String>,
    destination: String,
    format: String,
}

#[derive(Deserialize)]
struct ExtractBody {
    path: String,
    #[serde(default)]
    destination: Option<String>,
}

#[derive(Deserialize)]
struct BulkBody {
    action: String, // "delete" | "move" | "copy"
    paths: Vec<String>,
    #[serde(default)]
    destination: Option<String>,
}

/// POST /files/{domain}/chmod
async fn chmod_entry(
    Path(domain): Path<String>,
    Json(body): Json<ChmodBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let mode = files::parse_octal_mode(&body.mode).map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let safe = files::resolve_safe_child(&domain, &body.path)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let updated = files::chmod_entry(&safe, mode, body.recursive)
        .await
        .map_err(file_status)?;
    Ok(Json(serde_json::json!({ "success": true, "updated": updated, "mode": format!("{:04o}", mode) })))
}

/// POST /files/{domain}/copy
async fn copy_entry(
    Path(domain): Path<String>,
    Json(body): Json<CopyBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let from = files::resolve_safe_child(&domain, &body.from)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let to = files::resolve_safe_path(&domain, &body.to)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    files::copy_entry(&from, &to).await.map_err(file_status)?;
    Ok(Json(serde_json::json!({ "success": true })))
}

/// POST /files/{domain}/compress
async fn compress_entries(
    Path(domain): Path<String>,
    Json(body): Json<CompressBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let result = files::compress_entries(&domain, &body.paths, &body.destination, &body.format)
        .await
        .map_err(file_status)?;
    Ok(Json(result))
}

/// POST /files/{domain}/extract
async fn extract_archive(
    Path(domain): Path<String>,
    Json(body): Json<ExtractBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let archive = files::resolve_safe_child(&domain, &body.path)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let dest_rel = body.destination.as_deref().unwrap_or("/");
    let dest = files::resolve_safe_path(&domain, dest_rel)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    let result = files::extract_archive(&domain, &archive, &dest)
        .await
        .map_err(file_status)?;
    Ok(Json(result))
}

/// POST /files/{domain}/bulk
async fn bulk_action(
    Path(domain): Path<String>,
    Json(body): Json<BulkBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    if body.paths.is_empty() || body.paths.len() > 200 {
        return Err(err(StatusCode::BAD_REQUEST, "Select between 1 and 200 paths"));
    }
    let mut succeeded = 0usize;
    let mut errors: Vec<serde_json::Value> = Vec::new();

    for p in &body.paths {
        let res: Result<(), String> = match body.action.as_str() {
            "delete" => match files::resolve_safe_child(&domain, p) {
                Ok(safe) => files::delete_entry(&safe).await,
                Err(e) => Err(e),
            },
            "move" | "copy" => {
                let dest_dir = body.destination.as_deref().unwrap_or(".").trim_matches('/');
                let base_name = std::path::Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if base_name.is_empty() {
                    Err("Invalid source filename".into())
                } else {
                    let target_rel = if dest_dir.is_empty() || dest_dir == "." {
                        base_name.to_string()
                    } else {
                        format!("{dest_dir}/{base_name}")
                    };
                    match (files::resolve_safe_child(&domain, p), files::resolve_safe_path(&domain, &target_rel)) {
                        (Ok(from), Ok(to)) => {
                            if body.action == "move" {
                                files::rename_entry(&from, &to).await
                            } else {
                                files::copy_entry(&from, &to).await
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => Err(e),
                    }
                }
            }
            _ => return Err(err(StatusCode::BAD_REQUEST, "Action must be delete, move, or copy")),
        };
        match res {
            Ok(()) => succeeded += 1,
            Err(e) => errors.push(serde_json::json!({ "path": p, "error": e })),
        }
    }

    Ok(Json(serde_json::json!({
        "success": errors.is_empty(),
        "succeeded": succeeded,
        "failed": errors.len(),
        "errors": errors,
    })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/files/{domain}/list", get(list_dir))
        .route("/files/{domain}/read", get(read_file))
        .route("/files/{domain}/download", get(download_file))
        .route("/files/{domain}/write", put(write_file))
        .route("/files/{domain}/create", post(create_entry))
        .route("/files/{domain}/rename", post(rename_entry))
        .route("/files/{domain}/delete", delete(delete_entry))
        .route("/files/{domain}/chmod", post(chmod_entry))
        .route("/files/{domain}/copy", post(copy_entry))
        .route("/files/{domain}/compress", post(compress_entries))
        .route("/files/{domain}/extract", post(extract_archive))
        .route("/files/{domain}/bulk", post(bulk_action))
}
