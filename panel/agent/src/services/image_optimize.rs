//! WebP/AVIF copies of a site's images.
//!
//! The tree is the site owner's, so root neither parses their image nor writes
//! by path: the source is read through the pinned layer into a private folder,
//! the converter runs there as the web user, and the result is created with
//! `O_EXCL` in the folder held open.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::safe_cmd::web_command;
use crate::services::files::{self, SitePath};

const MAX_IMAGE: u64 = 50 * 1024 * 1024;

pub enum Outcome {
    /// Bytes saved against the original (negative when the copy is larger).
    Converted(i64),
    Skipped,
    Failed,
}

struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn work_dir() -> std::io::Result<WorkDir> {
    let dir = std::env::temp_dir().join(format!("dp-img-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir)?;
    let work = WorkDir(dir);
    std::fs::set_permissions(&work.0, std::fs::Permissions::from_mode(0o755))?;
    let out = work.0.join("out");
    std::fs::create_dir(&out)?;
    let (uid, gid) = files::web_user().ok_or_else(|| std::io::Error::other("no web user"))?;
    std::os::unix::fs::chown(&out, Some(uid), Some(gid))?;
    Ok(work)
}

fn read_regular(file: std::fs::File) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_IMAGE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_IMAGE {
        return Err(std::io::Error::other("image too large"));
    }
    Ok(bytes)
}

/// Convert `relative` (inside `site_root`) to `<name>.<format>` beside it.
pub async fn convert(site_root: &Path, relative: &str, format: &str, quality: u64) -> Outcome {
    match try_convert(site_root, relative, format, quality).await {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!("Image conversion of {relative} failed: {e}");
            Outcome::Failed
        }
    }
}

async fn try_convert(
    site_root: &Path,
    relative: &str,
    format: &str,
    quality: u64,
) -> Result<Outcome, String> {
    let source = SitePath::new(site_root, relative)?;
    let target = SitePath::new(site_root, &format!("{relative}.{format}"))?;
    let file = source.open_file().map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let original = read_regular(file).map_err(|e| e.to_string())?;

    let extension = Path::new(relative)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("img");
    let work = work_dir().map_err(|e| e.to_string())?;
    let input = work.0.join(format!("in.{extension}"));
    std::fs::write(&input, &original).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    let output = work.0.join("out").join(format!("out.{format}"));

    let tool = if format == "avif" { "avifenc" } else { "cwebp" };
    let mut command = web_command(tool).map_err(|e| e.to_string())?;
    if format == "avif" {
        command
            .args(["--min", "0", "--max", "63", "-a", "end-usage=q", "-a"])
            .arg(format!("cq-level={}", 100 - quality))
            .args(["-a", "tune=ssim"])
            .arg(&input)
            .arg(&output);
    } else {
        command
            .arg("-q")
            .arg(quality.to_string())
            .arg(&input)
            .arg("-o")
            .arg(&output);
    }
    let run = tokio::time::timeout(Duration::from_secs(30), command.kill_on_drop(true).output())
        .await
        .map_err(|_| format!("{tool} timed out"))?
        .map_err(|e| format!("{tool}: {e}"))?;
    if !run.status.success() {
        return Ok(Outcome::Failed);
    }

    let result = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&output)
        .map_err(|e| e.to_string())?;
    if !result.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("converter output is not a file".into());
    }
    let converted = read_regular(result).map_err(|e| e.to_string())?;
    let created = files::create_new_file(&target, &converted, (meta.uid(), meta.gid()))
        .map_err(|e| e.to_string())?;
    Ok(if created {
        Outcome::Converted(original.len() as i64 - converted.len() as i64)
    } else {
        Outcome::Skipped
    })
}
