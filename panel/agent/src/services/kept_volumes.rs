//! The unnamed volumes a stack's services were holding when their containers were
//! removed to be redeployed, so the replacements get the same data back.
//!
//! Docker creates such a volume for an image's `VOLUME` path that nothing else mounts.
//! Its name is random, so once the container is gone nothing says whose it was: a
//! redeploy got a new, empty one, and the stack's database looked wiped. The record is
//! a file rather than something carried in the redeploy request so that it survives a
//! redeploy that fails, and a service that only comes back on a later edit.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DIR: &str = "/var/lib/dockpanel/stack-volumes";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeptVolume {
    /// The compose service key.
    pub service: String,
    /// Where the service had the volume mounted.
    pub path: String,
    pub volume: String,
}

fn record_path(dir: &Path, stack_id: &str) -> Result<PathBuf, String> {
    if stack_id.is_empty() || !stack_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(format!("Invalid stack id '{stack_id}'"));
    }
    Ok(dir.join(format!("{stack_id}.json")))
}

/// No file means nothing was ever kept. A file that cannot be read is an error:
/// answering "nothing" would redeploy the stack onto empty volumes.
pub fn load(dir: &Path, stack_id: &str) -> Result<Vec<KeptVolume>, String> {
    let path = record_path(dir, stack_id)?;
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("Volume record {} is damaged: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("Cannot read volume record {}: {e}", path.display())),
    }
}

/// Merge what the containers hold now into the record. A service that has no container
/// at the moment keeps its earlier entry.
pub fn record(dir: &Path, stack_id: &str, held: Vec<KeptVolume>) -> Result<(), String> {
    if held.is_empty() {
        return Ok(());
    }
    let mut all = load(dir, stack_id)?;
    all.retain(|old| !held.iter().any(|new| new.service == old.service && new.path == old.path));
    all.extend(held);

    let path = record_path(dir, stack_id)?;
    let staged = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(&all).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&staged, bytes))
        .and_then(|()| std::fs::rename(&staged, &path))
        .map_err(|e| format!("Cannot write volume record {}: {e}", path.display()))
}

pub fn forget(dir: &Path, stack_id: &str) -> Result<(), String> {
    match std::fs::remove_file(record_path(dir, stack_id)?) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("Cannot remove the volume record of stack {stack_id}: {e}"))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(service: &str, volume: &str) -> KeptVolume {
        KeptVolume { service: service.into(), path: "/data".into(), volume: volume.into() }
    }

    #[test]
    fn a_record_outlives_a_service_that_has_no_container() {
        let dir = std::env::temp_dir().join(format!("dockpanel-test-kept-{}", uuid::Uuid::new_v4()));
        assert_eq!(load(&dir, "s1").unwrap(), []);

        record(&dir, "s1", vec![kept("db", "a"), kept("cache", "b")]).unwrap();
        // The redeploy failed for db: only cache has a container to read.
        record(&dir, "s1", vec![kept("cache", "c")]).unwrap();
        assert_eq!(load(&dir, "s1").unwrap(), [kept("db", "a"), kept("cache", "c")]);

        std::fs::write(dir.join("s1.json"), "not json").unwrap();
        assert!(load(&dir, "s1").is_err());

        forget(&dir, "s1").unwrap();
        forget(&dir, "s1").unwrap();
        assert!(load(&dir, "../s1").is_err());
        std::fs::remove_dir(&dir).unwrap();
    }
}
