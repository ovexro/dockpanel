//! Where a Git Deploy site keeps its repository: beside the site, not in it.
//!
//! Root runs git, and git takes a repository's `config` and `hooks/` as
//! instructions, so the repository has to be root's. While it sat inside the
//! site folder, that folder had to be root's too, and could not be shut to the
//! other accounts the way every other site folder is (#246). Kept here, git is
//! run with an explicit `--git-dir`, and the folder is an ordinary site folder.
//!
//! Atomic deploys are not part of this: each release keeps its own `.git` inside
//! `releases/`, and the folder above was never root's.

use std::path::{Path, PathBuf};

use crate::safe_cmd::safe_command;

/// Root-only. Not `/var/lib/dockpanel/git`, which holds the checkouts of the
/// Docker-app Git deploys, keyed by app name.
const SITE_REPOS: &str = "/var/lib/dockpanel/site-repos";

pub fn path(domain: &str) -> PathBuf {
    Path::new(SITE_REPOS).join(domain)
}

/// Create the store, closed to everyone but root.
pub fn ensure_store() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(SITE_REPOS)
        .and_then(|()| std::fs::set_permissions(SITE_REPOS, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| format!("Could not prepare {SITE_REPOS}: {e}"))
}

/// Move a repository an earlier version left in the site folder into the store.
/// Nothing happens when there is none. A `.git` that is not root's is a file of
/// the site, and stays: git is never run against it.
pub async fn take_in(domain: &str) -> Result<(), String> {
    let inside = Path::new("/var/www").join(domain).join(".git");
    if !is_dir_of(&inside, 0) {
        return Ok(());
    }
    ensure_store()?;
    move_repo(&inside, &path(domain)).await
}

/// Whether `dir` is a real directory (not a link to one) owned by `uid`.
fn is_dir_of(dir: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == uid)
}

/// Move the repository at `from` to `to`. One already at `to` is the one the
/// deploys have been using: what turned up in the site folder since (a restored
/// backup) is removed.
async fn move_repo(from: &Path, to: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("Could not move the repository out of the site folder: {e}");
    if to.join("HEAD").exists() {
        return std::fs::remove_dir_all(from).map_err(fail);
    }
    replace_dir(to).map_err(fail)?;
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        // The agent's sandbox mounts `/var/www` and `/var/lib/dockpanel`
        // separately, so this is the usual way, not the exception.
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => copy_then_remove(from, to).await,
        Err(e) => Err(fail(e)),
    }
}

/// Copy under a temporary name first: a half-copied repository must never be
/// found under the real one.
async fn copy_then_remove(from: &Path, to: &Path) -> Result<(), String> {
    let part = to.with_extension("moving");
    let fail = |e: std::io::Error| format!("Could not move the repository out of the site folder: {e}");
    replace_dir(&part).map_err(fail)?;
    let out = safe_command("cp")
        .arg("-a")
        .arg("--")
        .arg(from)
        .arg(&part)
        .output()
        .await
        .map_err(fail)?;
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(&part);
        return Err(format!(
            "Could not copy the repository out of the site folder: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    std::fs::rename(&part, to).map_err(fail)?;
    std::fs::remove_dir_all(from).map_err(fail)
}

/// Clear away whatever is at `dir`, if anything.
pub fn replace_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Forget the repository of a deleted site, so the next site of that name does
/// not inherit it.
pub fn remove(domain: &str) -> std::io::Result<()> {
    replace_dir(&path(domain))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dp-site-repo-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn repo(dir: &Path, head: &str) {
        std::fs::create_dir_all(dir.join("refs")).unwrap();
        std::fs::write(dir.join("HEAD"), head).unwrap();
    }

    #[tokio::test]
    async fn a_repository_is_moved_and_an_older_store_wins() {
        let root = scratch();
        let (inside, store) = (root.join("site.git"), root.join("store"));

        repo(&inside, "first");
        move_repo(&inside, &store).await.unwrap();
        assert!(!inside.exists());
        assert_eq!(std::fs::read_to_string(store.join("HEAD")).unwrap(), "first");

        repo(&inside, "restored");
        move_repo(&inside, &store).await.unwrap();
        assert!(!inside.exists());
        assert_eq!(std::fs::read_to_string(store.join("HEAD")).unwrap(), "first");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn the_copy_used_across_mounts_leaves_one_whole_repository() {
        let root = scratch();
        let (inside, store) = (root.join("site.git"), root.join("store"));
        repo(&inside, "ref: refs/heads/main");

        copy_then_remove(&inside, &store).await.unwrap();

        assert!(!inside.exists());
        assert!(store.join("refs").is_dir());
        assert_eq!(std::fs::read_to_string(store.join("HEAD")).unwrap(), "ref: refs/heads/main");
        assert!(!root.join("store.moving").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_link_is_not_taken_for_a_repository() {
        use std::os::unix::fs::MetadataExt;
        let root = scratch();
        repo(&root.join("elsewhere"), "x");
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join(".git")).unwrap();
        let uid = std::fs::metadata(&root).unwrap().uid();

        assert!(!is_dir_of(&root.join(".git"), uid));
        assert!(is_dir_of(&root.join("elsewhere"), uid));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
