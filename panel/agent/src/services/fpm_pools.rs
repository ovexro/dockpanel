//! Where PHP-FPM keeps its pools, on each family.
//!
//! Debian has one tree per version. The RHEL family has the distro's single
//! `php-fpm` and, beside it, one tree per Remi SCL version. Everything that
//! writes, finds, renames or removes a site's own pool asks here, so a pool
//! written on one family is also torn down there: a pool naming an account that
//! no longer exists stops the whole PHP-FPM service from starting.
//!
//! Debian gives every PHP site its own pool. The RHEL family gives one only to
//! a site with its own account (SFTP); the rest stay on the shared pool.

use std::path::Path;

use crate::safe_cmd::safe_command_unsandboxed;

const VERSIONS: [&str; 5] = ["8.1", "8.2", "8.3", "8.4", "8.5"];
/// Session and WSDL cache folders of the RHEL-family site pools. The distro's
/// own are `root:apache 0770`, closed to a site's account.
const RPM_STATE_DIR: &str = "/var/lib/php/dockpanel";
const STAGING_DIR: &str = "/var/lib/dockpanel/fpm-staging";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Debian,
    Remi,
    SystemRpm,
}

#[derive(Debug, Clone)]
pub struct Layout {
    pub version: String,
    pub family: Family,
    pub dir: String,
}

pub fn pool_name(domain: &str) -> String {
    domain.replace('.', "_")
}

impl Layout {
    fn new(version: &str, family: Family) -> Option<Self> {
        let dir = match family {
            Family::Debian => format!("/etc/php/{version}/fpm/pool.d"),
            Family::Remi => format!(
                "/etc/opt/remi/{}/php-fpm.d",
                crate::services::pkg::remi_php_prefix(version)?
            ),
            Family::SystemRpm => "/etc/php-fpm.d".to_string(),
        };
        Some(Self { version: version.to_string(), family, dir })
    }

    pub fn config_path(&self, domain: &str) -> String {
        format!("{}/{}.conf", self.dir, pool_name(domain))
    }

    pub fn socket_path(&self, domain: &str) -> String {
        let pool = pool_name(domain);
        let version = &self.version;
        match self.family {
            Family::Debian => format!("/run/php/php{version}-fpm-{pool}.sock"),
            Family::Remi => format!(
                "/var/opt/remi/php{}/run/php-fpm/{pool}.sock",
                version.replace('.', "")
            ),
            Family::SystemRpm => format!("/run/php-fpm/{pool}.sock"),
        }
    }
}

/// Every pool tree present on this host.
pub async fn layouts() -> Vec<Layout> {
    let mut found: Vec<Layout> = VERSIONS
        .iter()
        .flat_map(|v| [Layout::new(v, Family::Debian), Layout::new(v, Family::Remi)])
        .flatten()
        .filter(|l| Path::new(&l.dir).is_dir())
        .collect();
    if let Some(version) = crate::services::pkg::installed_php_version().await
        && let Some(system) = Layout::new(&version, Family::SystemRpm)
        && Path::new(&system.dir).is_dir()
    {
        found.push(system);
    }
    found
}

/// The pool tree serving `version`, in the order the socket resolver prefers.
pub async fn layout(version: &str) -> Option<Layout> {
    layouts().await.into_iter().find(|l| l.version == version)
}

/// Debian's tree is in the agent's `ReadWritePaths`. The RHEL ones are not, and
/// a Remi version installed after the agent started would be read-only anyway.
fn writable_in_sandbox(path: &str) -> bool {
    path.starts_with("/etc/php/")
}

async fn run(binary: &str, args: &[&str]) -> Result<(), String> {
    let out = safe_command_unsandboxed(binary, &[])
        .args(args)
        .output()
        .await
        .map_err(|e| format!("{binary} failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!("{binary}: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

pub async fn write(path: &str, config: &str) -> Result<(), String> {
    if writable_in_sandbox(path) {
        return std::fs::write(path, config).map_err(|e| format!("Failed to write {path}: {e}"));
    }
    std::fs::create_dir_all(STAGING_DIR).map_err(|e| format!("Failed to create {STAGING_DIR}: {e}"))?;
    let staged = format!("{STAGING_DIR}/{}", uuid::Uuid::new_v4().simple());
    std::fs::write(&staged, config).map_err(|e| format!("Failed to stage {path}: {e}"))?;
    let result = run("install", &["-m", "0644", &staged, path]).await;
    let _ = std::fs::remove_file(&staged);
    result
}

pub async fn remove(path: &str) -> Result<(), String> {
    if writable_in_sandbox(path) {
        return std::fs::remove_file(path).map_err(|e| format!("Failed to remove {path}: {e}"));
    }
    run("rm", &["-f", path]).await
}

fn state_dir(account: &str) -> String {
    format!("{RPM_STATE_DIR}/{account}")
}

/// The pool lines that move a site's sessions to its own folder. Keyed by
/// account, which a domain rename keeps.
pub fn session_lines(account: &str) -> String {
    let dir = state_dir(account);
    format!(
        "php_value[session.save_handler] = files\n\
         php_value[session.save_path] = {dir}/session\n\
         php_value[soap.wsdl_cache_dir] = {dir}/wsdlcache\n"
    )
}

pub async fn create_state_dirs(account: &str, group: &str) -> Result<(), String> {
    let dir = state_dir(account);
    for sub in ["session", "wsdlcache"] {
        run("install", &["-d", "-m", "0700", "-o", account, "-g", group, &format!("{dir}/{sub}")]).await?;
    }
    Ok(())
}

pub async fn remove_state_dirs(account: &str) {
    if account.is_empty() || account.contains('/') || account.contains('.') {
        return;
    }
    let dir = state_dir(account);
    if Path::new(&dir).is_dir()
        && let Err(e) = run("rm", &["-rf", &dir]).await
    {
        tracing::warn!("Failed to remove {dir}: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_family_has_its_own_pool_tree_and_socket() {
        let at = |family| {
            let l = Layout::new("8.4", family).unwrap();
            (l.config_path("a.example.com"), l.socket_path("a.example.com"))
        };
        assert_eq!(
            at(Family::Debian),
            (
                "/etc/php/8.4/fpm/pool.d/a_example_com.conf".into(),
                "/run/php/php8.4-fpm-a_example_com.sock".into()
            )
        );
        assert_eq!(
            at(Family::Remi),
            (
                "/etc/opt/remi/php84/php-fpm.d/a_example_com.conf".into(),
                "/var/opt/remi/php84/run/php-fpm/a_example_com.sock".into()
            )
        );
        assert_eq!(
            at(Family::SystemRpm),
            ("/etc/php-fpm.d/a_example_com.conf".into(), "/run/php-fpm/a_example_com.sock".into())
        );
    }
}
