//! Who a site's files belong to.
//!
//! A site with SFTP enabled is owned by its own account
//! (see [`crate::services::sftp_accounts`]) and its PHP-FPM pool runs as that
//! account. Every other site belongs to the shared web user. Anything that
//! hands files over, creates them or runs code in a site's tree asks here:
//! assuming the web user took an SFTP site away from its owner and its own PHP.

use std::path::Path;

use crate::services::sftp_accounts::{OWNER_MARKER_DIR, sftp_groupname, sftp_username};

const WEBROOT: &str = "/var/www";

#[derive(Debug, Clone)]
pub struct SiteUser {
    pub name: String,
    pub group: String,
    pub uid: u32,
    pub gid: u32,
    /// An SFTP site's own account rather than the shared web user.
    pub dedicated: bool,
}

impl SiteUser {
    /// `user:group`, as `chown` takes it.
    pub fn owner(&self) -> String {
        format!("{}:{}", self.name, self.group)
    }

    pub fn ids(&self) -> (u32, u32) {
        (self.uid, self.gid)
    }
}

/// The identity of `domain`'s files. `None` only on a host with no web user.
pub fn of(domain: &str) -> Option<SiteUser> {
    sftp_account(domain).or_else(web)
}

/// [`of`] for a path: the site is the first folder under the webroot. A path
/// outside it, or one that belongs to no SFTP site, is the web user's.
pub fn of_path(path: &Path) -> Option<SiteUser> {
    match domain_of(path) {
        Some(domain) => of(domain),
        None => web(),
    }
}

fn domain_of(path: &Path) -> Option<&str> {
    path.strip_prefix(WEBROOT).ok()?.components().next()?.as_os_str().to_str()
}

fn web() -> Option<SiteUser> {
    let (name, group) = crate::services::host_env::php_site_owner();
    let (uid, gid) = crate::services::files::web_user()?;
    Some(SiteUser { name: name.into(), group: group.into(), uid, gid, dedicated: false })
}

fn sftp_account(domain: &str) -> Option<SiteUser> {
    let marked = marked_uid(Path::new(OWNER_MARKER_DIR), domain)?;
    let name = sftp_username(marked);
    let c_name = std::ffi::CString::new(name.as_str()).ok()?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer refers to a live local of the size passed.
    let rc = unsafe {
        libc::getpwnam_r(c_name.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found)
    };
    if rc != 0 || found.is_null() {
        return None;
    }
    Some(SiteUser {
        name,
        // The panel allocates the uid and the gid as one number.
        group: sftp_groupname(pwd.pw_gid as i32),
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        dedicated: true,
    })
}

/// The uid whose owner marker names `domain`. The markers sit outside every
/// site and jail, so a site's own user cannot write one.
fn marked_uid(markers: &Path, domain: &str) -> Option<i32> {
    let wanted = format!("Domain={domain}");
    std::fs::read_dir(markers).ok()?.flatten().find_map(|entry| {
        let uid = entry.file_name().to_str()?.strip_suffix(".owner")?.parse().ok()?;
        std::fs::read_to_string(entry.path())
            .ok()?
            .lines()
            .any(|line| line == wanted)
            .then_some(uid)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marker_names_exactly_its_own_domain() {
        let dir = std::env::temp_dir().join(format!("dp-site-user-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("30001.owner"), "Domain=a.example.test\n").unwrap();
        assert_eq!(marked_uid(&dir, "a.example.test"), Some(30001));
        // Neither a prefix nor a parent of another site's domain.
        assert_eq!(marked_uid(&dir, "example.test"), None);
        assert_eq!(marked_uid(&dir, "a.example"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_site_is_the_first_folder_under_the_webroot() {
        assert_eq!(domain_of(Path::new("/var/www/a.test")), Some("a.test"));
        assert_eq!(domain_of(Path::new("/var/www/a.test/public/x")), Some("a.test"));
        assert_eq!(domain_of(Path::new("/var/www")), None);
        assert_eq!(domain_of(Path::new("/tmp/a.test")), None);
    }
}
