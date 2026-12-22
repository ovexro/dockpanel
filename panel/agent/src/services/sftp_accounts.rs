//! Per-site accounts (GH #108, #246).
//!
//! A site's account and its SFTP login are two separate things. The ACCOUNT is
//! the site's own Linux uid/gid: it owns the files and runs the site's PHP-FPM
//! pool, which is what keeps one tenant's code from reading another's (#246). The
//! JAIL is the optional SFTP login for that account: a chroot tree, its mount and
//! membership of [`SFTP_GROUP`]. A site can have the account alone; SFTP is then
//! switched on and off without touching the files or the pool.
//!
//! Each account is a Linux uid/gid (allocated by the panel,
//! `sites.sftp_uid`/`sftp_gid`), which becomes the REAL owner of
//! `/var/www/{domain}` — the actual per-tenant isolation. A separate jail tree
//! under `/var/dockpanel-sftp/{domain}` is the OpenSSH `ChrootDirectory`
//! (root-owned, as OpenSSH requires); its one `content/` subdirectory is
//! bind-mounted (a dedicated systemd `.mount` unit, not `/etc/fstab`) onto the
//! real, UNMOVED `/var/www/{domain}` — no nginx/PHP-FPM/WP-CLI/CMS-installer
//! path anywhere else in the codebase ever needs to change. Membership in the
//! shared `SFTP_GROUP` is what scopes sshd's one `Match` block to these users;
//! it is created once and never touched again after the first site enables.
//!
//! `useradd`/`groupadd`/`chown`/`usermod` all run via `safe_command_unsandboxed`
//! (the `systemd-run` escape, same as the `vmail` user in `routes/mail.rs`) —
//! `/etc/passwd`/`shadow`/`group` sit outside the agent's own `ReadWritePaths`.

use crate::safe_cmd::{safe_command, safe_command_unsandboxed};
use crate::services::fpm_pools;
use sha_crypt::{PasswordHasher, ShaCrypt};

/// The shared secondary group every per-site SFTP user is a member of.
/// `Match Group` in the sshd drop-in scopes the chroot to exactly this group —
/// created once, by name (no fixed gid needed; useradd/sshd both accept names).
pub const SFTP_GROUP: &str = "sftp_sites";

const SSHD_DROPIN: &str = "/etc/ssh/sshd_config.d/99-dockpanel-sftp.conf";

/// Where the panel records which domain owns an allocated uid — read by
/// [`crate::services::ownership::sftp_user`] before any teardown touches a
/// real Linux account. Kept outside both the chroot jail and `/var/www` so
/// the SFTP user's own session can never reach or edit it.
pub const OWNER_MARKER_DIR: &str = "/etc/dockpanel/sftp-owners";

pub fn sftp_username(uid: i32) -> String {
    format!("sftp{uid}")
}

pub fn sftp_groupname(gid: i32) -> String {
    format!("sftpg{gid}")
}

fn jail_root(domain: &str) -> String {
    format!("/var/dockpanel-sftp/{domain}")
}

fn jail_content_dir(domain: &str) -> String {
    format!("{}/content", jail_root(domain))
}

pub fn owner_marker_path(uid: i32) -> String {
    format!("{OWNER_MARKER_DIR}/{uid}.owner")
}

/// Compute the systemd unit name for `content_dir`'s bind mount via
/// `systemd-escape`, rather than hand-rolling systemd's path-escaping rules
/// (`-` -> `\x2d` etc.) — a `.mount` unit's filename MUST exactly match the
/// escaped `Where=` path or systemd will not track the mount against it.
async fn mount_unit_name(content_dir: &str) -> Result<String, String> {
    let output = safe_command("systemd-escape")
        .args(["--path", "--suffix=mount", content_dir])
        .output()
        .await
        .map_err(|e| format!("systemd-escape failed to run: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "systemd-escape failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Write and start the unit that bind-mounts `domain`'s site into its jail.
async fn mount_jail(domain: &str) -> Result<(), String> {
    let site_dir = format!("/var/www/{domain}");
    let content_dir = jail_content_dir(domain);
    let unit_name = mount_unit_name(&content_dir).await?;
    let unit = format!(
        "[Unit]\n\
         Description=DockPanel SFTP jail content mount: {domain}\n\
         \n\
         [Mount]\n\
         What={site_dir}\n\
         Where={content_dir}\n\
         Type=none\n\
         Options=bind\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    let unit_path = format!("/etc/systemd/system/{unit_name}");
    if let Err(e) = std::fs::write(&unit_path, &unit) {
        return Err(format!("Failed to write mount unit {unit_path}: {e}"));
    }
    let _ = safe_command("systemctl").args(["daemon-reload"]).output().await;
    let out = safe_command("systemctl")
        .args(["enable", "--now", &unit_name])
        .output()
        .await
        .map_err(|e| format!("Failed to start {unit_name}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Failed to start {unit_name}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// Is `path` a mount point in the HOST's mount namespace? Read through the
/// unsandboxed door, because the mount was made by PID 1 and the agent's own
/// namespace may not show it. An unreadable table is an error, never "no".
async fn content_dir_is_mounted(path: &str) -> Result<bool, String> {
    let out = safe_command_unsandboxed("cat", &[])
        .args(["/proc/self/mountinfo"])
        .output()
        .await
        .map_err(|e| format!("Could not read the mount table: {e}"))?;
    if !out.status.success() {
        return Err(format!("Could not read the mount table: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(is_mount_point(&String::from_utf8_lossy(&out.stdout), path))
}

/// Pure half of [`content_dir_is_mounted`]: field 5 of a mountinfo line is the
/// mount point, with space, tab, newline and backslash written as octal escapes.
fn is_mount_point(mountinfo: &str, path: &str) -> bool {
    mountinfo.lines().filter_map(|l| l.split(' ').nth(4)).any(|mp| {
        mp.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\") == path
    })
}

/// Stop and remove the jail's mount unit. An error means the mount may still be
/// there, so nothing under the jail may be removed.
async fn unmount_jail(domain: &str) -> Result<(), String> {
    let unit_name = mount_unit_name(&jail_content_dir(domain)).await?;
    let unit_path = format!("/etc/systemd/system/{unit_name}");
    if !std::path::Path::new(&unit_path).exists() {
        // No unit does not mean no mount: a unit file removed by hand (or by an
        // earlier half-finished teardown) leaves the bind mount standing, and the
        // caller's `rm -rf` of the jail then deletes the SITE's files through it.
        // Measured: `rm -rf` on a directory holding a bind mount empties the
        // mounted tree, `--one-file-system` or not (same st_dev).
        let content_dir = jail_content_dir(domain);
        if content_dir_is_mounted(&content_dir).await? {
            let out = safe_command_unsandboxed("umount", &[]).args([&content_dir]).output().await
                .map_err(|e| format!("umount failed to run: {e}"))?;
            if !out.status.success() || content_dir_is_mounted(&content_dir).await? {
                return Err(format!(
                    "{content_dir} is still mounted and has no unit to stop it: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        return Ok(());
    }
    let out = safe_command("systemctl")
        .args(["stop", &unit_name])
        .output()
        .await
        .map_err(|e| format!("Failed to stop {unit_name}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Failed to stop {unit_name}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let _ = safe_command("systemctl").args(["disable", &unit_name]).output().await;
    let _ = std::fs::remove_file(&unit_path);
    let _ = safe_command("systemctl").args(["daemon-reload"]).output().await;
    Ok(())
}

/// The uid of `domain`'s SFTP account, if it has one.
pub fn account_of(domain: &str) -> Option<i32> {
    crate::services::site_user::of(domain)
        .filter(|u| u.dedicated)
        .map(|u| u.uid as i32)
}

/// The uid and gid of `domain`'s own account.
pub fn account_ids(domain: &str) -> Result<(i32, i32), String> {
    dedicated_user(domain).map(|u| (u.uid as i32, u.gid as i32))
}

fn jail_domain(home: &str) -> Option<&str> {
    home.strip_prefix("/var/dockpanel-sftp/")
}

fn uid_is_busy(uid: i32) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::read_dir("/proc").is_ok_and(|procs| {
        procs.flatten().any(|p| {
            p.file_name().to_str().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
                && p.metadata().is_ok_and(|m| m.uid() == uid as u32)
        })
    })
}

/// Point the account at another home. `usermod` refuses while anything runs as
/// the account, and the site's PHP-FPM pool always does, so the pool is taken
/// out for the change and put back whatever the outcome.
async fn set_home(uid: i32, home: &str) -> Result<(), String> {
    let username = sftp_username(uid);
    let runs_as_account = format!("user = {username}");
    let mut paused: Vec<(&str, std::path::PathBuf, String)> = Vec::new();
    let layouts = fpm_pools::layouts().await;
    for layout in &layouts {
        let version = layout.version.as_str();
        let Ok(pools) = std::fs::read_dir(&layout.dir) else {
            continue;
        };
        for pool in pools.flatten() {
            let path = pool.path();
            let Ok(config) = std::fs::read_to_string(&path) else {
                continue;
            };
            if config.lines().any(|l| l == runs_as_account)
                && fpm_pools::remove(&path.to_string_lossy()).await.is_ok()
            {
                paused.push((version, path, config));
            }
        }
    }
    for (version, ..) in &paused {
        if let Err(e) = crate::services::nginx::reload_php_fpm(version).await {
            tracing::warn!("Failed to reload PHP {version} while moving {username}: {e}");
        }
    }

    // Workers leave on their own after the reload; what is still there after
    // that is a session of the account, which cannot outlive its old home.
    for _ in 0..50 {
        if !uid_is_busy(uid) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if uid_is_busy(uid) {
        let _ = safe_command_unsandboxed("pkill", &[]).args(["-9", "-u", &uid.to_string()]).output().await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let result = safe_command_unsandboxed("usermod", &[])
        .args(["-d", home, &username])
        .output()
        .await;

    for (version, path, config) in &paused {
        if let Err(e) = fpm_pools::write(&path.to_string_lossy(), config).await {
            tracing::error!("Could not restore PHP-FPM pool {}: {e}", path.display());
        }
        if let Err(e) = crate::services::nginx::reload_php_fpm(version).await {
            tracing::warn!("Failed to reload PHP {version} after moving {username}: {e}");
        }
    }

    let out = result.map_err(|e| format!("usermod failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "usermod -d {home} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// Move a site's account to its new name, after the site directory has moved:
/// owner marker, jail and mount unit (when it has SFTP) and the account's home. The marker goes
/// first, because every ownership decision about the site reads it.
pub async fn move_account(old: &str, new: &str, uid: i32) -> Result<(), String> {
    // The new name is accepted too, so that an interrupted move can be finished.
    if !crate::services::ownership::sftp_user(uid, old).may_delete()
        && !crate::services::ownership::sftp_user(uid, new).may_delete()
    {
        return Err(format!("uid {uid} does not carry an owner marker naming {old}"));
    }
    std::fs::write(owner_marker_path(uid), format!("Domain={new}\n"))
        .map_err(|e| format!("Failed to rewrite the owner marker: {e}"))?;
    let (old_jail, new_jail) = (jail_root(old), jail_root(new));
    // An account without SFTP has no jail to move, only a home to point at the
    // new name. The new jail counts too: an interrupted move may have made it.
    let has_jail = std::path::Path::new(&old_jail).exists() || std::path::Path::new(&new_jail).exists();
    if has_jail {
        unmount_jail(old).await?;
        let content_dir = jail_content_dir(new);
        let out = safe_command_unsandboxed("mkdir", &[])
            .args(["-p", &content_dir])
            .output()
            .await
            .map_err(|e| format!("mkdir failed to run: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Failed to create jail tree {content_dir}: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        secure_jail_root(&new_jail).await?;
        mount_jail(new).await?;
    }

    set_home(uid, &new_jail).await?;

    if has_jail {
        // `rmdir`, never a recursive delete: it removes only what is empty, so a
        // mount that is somehow still attached cannot take the site with it.
        let old_content = jail_content_dir(old);
        let _ = safe_command_unsandboxed("rmdir", &[]).args([&old_content, &old_jail]).output().await;
    }
    Ok(())
}

/// The name a site renamed by an earlier version now has: its account stayed on
/// the old one. `sites` pairs each directory under the webroot with its owner's
/// uid. Only [`provision`] hands a whole site directory to an account, and the
/// webroot itself is root's, so one directory owned by this uid is that site.
fn renamed_to<'a>(marked: &str, uid: u32, sites: &'a [(String, u32)]) -> Option<&'a str> {
    if sites.iter().any(|(name, _)| name == marked) {
        return None;
    }
    let mut owned = sites.iter().filter(|(_, owner)| *owner == uid);
    match (owned.next(), owned.next()) {
        (Some((name, _)), None) => Some(name),
        _ => None,
    }
}

/// Run at agent start: bring the account of an already renamed site to its name.
/// Until then SFTP cannot be switched off, and the site's files are treated as
/// the web user's. The account's home says which name it was left on.
pub async fn heal_renamed_accounts() {
    use std::os::unix::fs::MetadataExt;
    let Ok(passwd) = std::fs::read_to_string("/etc/passwd") else {
        return;
    };
    let Ok(webroot) = std::fs::read_dir("/var/www") else {
        return;
    };
    let sites: Vec<(String, u32)> = webroot
        .flatten()
        .filter_map(|entry| {
            let meta = entry.metadata().ok().filter(|m| m.is_dir())?;
            Some((entry.file_name().into_string().ok()?, meta.uid()))
        })
        .collect();
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, _, uid, _, _, home, _] = fields[..] else {
            continue;
        };
        let Ok(uid) = uid.parse::<i32>() else {
            continue;
        };
        let Some(old) = jail_domain(home).filter(|_| name == sftp_username(uid)) else {
            continue;
        };
        let Some(new) = renamed_to(old, uid as u32, &sites) else {
            continue;
        };
        match move_account(old, new, uid).await {
            Ok(()) => tracing::info!("SFTP account of {old} moved to {new}, which it was renamed to"),
            Err(e) => tracing::warn!("Could not move the SFTP account of {old} to {new}: {e}"),
        }
        if let Err(e) = crate::services::wordpress::rename_auto_update_line(old, new).await {
            tracing::warn!("Could not move the auto-update cron of {old} to {new}: {e}");
        }
        if let Err(e) = crate::services::wordpress::resync_auto_update_user(new).await {
            tracing::warn!("Could not move the auto-update cron of {new} to its user: {e}");
        }
    }
}

/// Run at agent start: give an SFTP site back the files earlier versions handed
/// to the web user, which its own PHP then cannot read (500).
///
/// Only where the site's PHP runs as the account, and only entries the web user
/// owns. Without such a pool (RPM family) PHP IS the web user and those files
/// are its own.
pub async fn heal_web_owned_files() {
    let Ok(markers) = std::fs::read_dir(OWNER_MARKER_DIR) else {
        return;
    };
    let web = crate::services::host_env::php_site_owner().0;
    let layouts = fpm_pools::layouts().await;
    for marker in markers.flatten() {
        let Ok(content) = std::fs::read_to_string(marker.path()) else {
            continue;
        };
        let Some(domain) = content.lines().find_map(|l| l.strip_prefix("Domain=")) else {
            continue;
        };
        let Some(user) = crate::services::site_user::of(domain).filter(|u| u.dedicated) else {
            continue;
        };
        let has_own_pool = layouts.iter().any(|layout| {
            std::fs::read_to_string(layout.config_path(domain))
                .is_ok_and(|p| pool_runs_as(&p, &user.name))
        });
        let site_dir = format!("/var/www/{domain}");
        if !has_own_pool || !std::path::Path::new(&site_dir).is_dir() {
            continue;
        }
        let out = safe_command("chown")
            .args(["-R", &format!("--from={web}"), &user.owner(), &site_dir])
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => tracing::warn!(
                "Could not return the files of {domain} to {}: {}",
                user.name,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => tracing::warn!("Could not run chown for {domain}: {e}"),
        }
    }
}

/// `-M` because the jail is built below, root-owned. Without it a host with
/// `CREATE_HOME yes` (RHEL family) has `useradd` make the home itself, which
/// SELinux denies for `useradd_t` under `/var`, failing the whole enable.
///
/// The home is the jail's path whether or not a jail exists: an account without
/// SFTP is not in [`SFTP_GROUP`], so sshd never chroots to it, and the path is
/// what ties the account to its site when the site is renamed. The shared group
/// is joined by [`provision_jail`], not here.
fn useradd_args(uid: i32, groupname: &str, jail: &str, username: &str) -> Vec<String> {
    ["-M", "-u", &uid.to_string(), "-g", groupname, "-d", jail, "-s", "/usr/sbin/nologin", username]
        .map(String::from)
        .to_vec()
}

/// Provision the account AND the SFTP login of `domain`, for a site that has
/// neither. Idempotent on the group steps; NOT idempotent on the user/mount-unit
/// steps (`enable_sftp` on the backend already no-ops when `sftp_enabled` is
/// already true).
pub async fn provision(domain: &str, uid: i32, gid: i32) -> Result<(), String> {
    provision_account(domain, uid, gid).await?;
    if let Err(e) = provision_jail(domain, uid).await {
        return Err(match remove_account(domain, uid, gid, true).await {
            Ok(()) => format!("{e} (the new SFTP account was rolled back)"),
            Err(t) => format!("{e} (rolling back the new SFTP account also failed: {t})"),
        });
    }
    tracing::info!("SFTP provisioned for {domain}: user={} uid={uid} gid={gid}", sftp_username(uid));
    Ok(())
}

/// Give `domain` its own account: per-site group and user, the site's files, the
/// owner marker and the app service. No jail and no SFTP login (see
/// [`provision_jail`]); the site's PHP-FPM pool is re-pointed at the account by
/// the caller, through `pool_user`/`pool_group` on the next vhost rebuild.
pub async fn provision_account(domain: &str, uid: i32, gid: i32) -> Result<(), String> {
    let username = sftp_username(uid);
    let groupname = sftp_groupname(gid);
    let site_dir = format!("/var/www/{domain}");
    if !std::path::Path::new(&site_dir).exists() {
        return Err(format!("{site_dir} does not exist — cannot create its account"));
    }

    // Per-site primary group, then the user itself. Both are genuinely new per
    // site: a failure here must be a real error, not swallowed.
    let out = safe_command_unsandboxed("groupadd", &[])
        .args(["-g", &gid.to_string(), &groupname])
        .output()
        .await
        .map_err(|e| format!("groupadd failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "groupadd {groupname} (gid {gid}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    let out = safe_command_unsandboxed("useradd", &[])
        .args(useradd_args(uid, &groupname, &jail_root(domain), &username))
        .output()
        .await
        .map_err(|e| format!("useradd failed to run: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        // Roll back the group we just created — a half-provisioned site (group
        // present, no user) is worse than none, since a retry's groupadd would
        // then fail on "already exists" and mask the real problem.
        let _ = safe_command_unsandboxed("groupdel", &[]).args([&groupname]).output().await;
        return Err(format!("useradd {username} (uid {uid}) failed: {stderr}"));
    }

    // Everything from here on runs against a fresh account. A failure leaves that
    // account, maybe a re-owned site folder behind, while the backend keeps no
    // record of it and the next attempt allocates a NEW uid: nothing would ever
    // clean the first one up. So undo it here, where this call has just created
    // the account and so can prove it is its own (the owner marker is written
    // last, so `deprovision` would refuse).
    let mut handed = false;
    if let Err(e) = provision_files(domain, &username, &groupname, uid, &site_dir, &mut handed).await {
        return Err(match remove_account(domain, uid, gid, handed).await {
            Ok(()) => format!("{e} (the new account was rolled back)"),
            Err(t) => format!("{e} (rolling back the new account also failed: {t})"),
        });
    }

    tracing::info!("Account provisioned for {domain}: user={username} uid={uid} gid={gid}");
    Ok(())
}

/// `-r`: a system group. Without it `groupadd` takes the number after the highest
/// group in use, and once sites have accounts that is the next gid the panel's
/// sequence hands out (measured on a VPS: `sftp_sites` got 30004, and the next
/// site's own group then failed with "GID already exists").
fn shared_group_args() -> [&'static str; 2] {
    ["-r", SFTP_GROUP]
}

/// The SFTP login of a site that has an account: the jail tree, its bind mount,
/// membership of the shared group, and the sshd drop-in. The site's files and
/// pool are not touched.
pub async fn provision_jail(domain: &str, uid: i32) -> Result<(), String> {
    let username = sftp_username(uid);
    // Shared secondary group — idempotent, ignore "already exists".
    let _ = safe_command_unsandboxed("groupadd", &[]).args(shared_group_args()).output().await;
    let result = build_jail(domain, &username).await;
    if result.is_err() {
        // Half a jail is worse than none: it may leave a mount over the site.
        if let Err(t) = teardown_jail(domain, uid, false).await {
            tracing::warn!("Could not undo the half-built SFTP jail of {domain}: {t}");
        }
    }
    result
}

async fn build_jail(domain: &str, username: &str) -> Result<(), String> {
    // Jail tree: root-owned boundary (OpenSSH requires this, not configurable),
    // empty content/ mountpoint. `/var/dockpanel-sftp` is a brand-new top-level
    // directory this feature creates on first use, so a plain
    // `std::fs::create_dir_all` here hits the same EROFS the vmail directory does
    // in `routes/mail.rs`: ProtectSystem=strict namespaces the agent's writable
    // set at unit START, and a path that did not exist then is not in it
    // regardless of what ReadWritePaths later gets updated to say — only the
    // systemd-run escape can create it live. (Live-verified on a fresh VPS: the
    // plain std::fs call failed with exactly this error before this fix.)
    let content_dir = jail_content_dir(domain);
    let out = safe_command_unsandboxed("mkdir", &[])
        .args(["-p", &content_dir])
        .output()
        .await
        .map_err(|e| format!("mkdir failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Failed to create jail tree {content_dir}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    secure_jail_root(&jail_root(domain)).await?;

    // Bind-mount content/ onto the REAL, unmoved site directory.
    mount_jail(domain).await?;

    // `gpasswd`, not `usermod -aG`: it only edits the group file, so it works
    // while the site's PHP-FPM workers run as the account.
    let out = safe_command_unsandboxed("gpasswd", &[])
        .args(["-a", username, SFTP_GROUP])
        .output()
        .await
        .map_err(|e| format!("gpasswd failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "gpasswd -a {username} {SFTP_GROUP} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    ensure_sshd_dropin().await
}

/// Make the jail root root-owned and 0755, which sshd's ChrootDirectory demands:
/// with any other owner or mode it refuses every login. A failure here must stop
/// the enable, not leave an account that looks provisioned and cannot log in.
async fn secure_jail_root(jail: &str) -> Result<(), String> {
    for (cmd, arg) in [("chown", "root:root"), ("chmod", "0755")] {
        let out = safe_command_unsandboxed(cmd, &[])
            .args([arg, jail])
            .output()
            .await
            .map_err(|e| format!("{cmd} {jail} failed to run: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{cmd} {arg} {jail} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(())
}

/// Hand the site folder to the account, then record the account and move the
/// app service. `handed` turns true just before the folder is re-owned, so the
/// caller knows whether a rollback must hand it back.
async fn provision_files(
    domain: &str,
    username: &str,
    groupname: &str,
    uid: i32,
    site_dir: &str,
    handed: &mut bool,
) -> Result<(), String> {
    // The actual isolation: re-own the real site directory. PHP-FPM's pool is
    // re-pointed at this same identity by the caller (`put_site`, driven by
    // `pool_user`/`pool_group` on the next vhost rebuild).
    *handed = true;
    hand_site(site_dir, username, groupname).await?;
    close_site_root(site_dir).await?;

    // Owner marker — written last, only once every step above has actually
    // succeeded, so a marker on disk is never a promise this function did not
    // keep.
    if let Err(e) = std::fs::create_dir_all(OWNER_MARKER_DIR) {
        return Err(format!("Failed to create {OWNER_MARKER_DIR}: {e}"));
    }
    if let Err(e) = std::fs::write(owner_marker_path(uid), format!("Domain={domain}\n")) {
        return Err(format!("Failed to write owner marker for uid {uid}: {e}"));
    }

    // A running node/python app is a systemd unit with its own `User=`: left on
    // the web user it could no longer read the tree handed over above.
    crate::services::app_process::set_run_user(domain, username, groupname)
        .map_err(|e| format!("could not move the app service to {username}: {e}"))?;
    Ok(())
}

/// The `chown` runs that move a site tree to `user:group`.
///
/// A Git Deploy site keeps its repository, and the site folder itself, root's:
/// git runs as root there and refuses (or the next deploy discards) anything
/// another account owns. A `.git` that is not root's is the site's own file.
fn handover_runs(site_dir: &std::path::Path, user: &str, group: &str) -> Vec<Vec<String>> {
    let owner = format!("{user}:{group}");
    handover_plan(site_dir, &owner, group, has_root_repo(site_dir))
}

fn handover_plan(site_dir: &std::path::Path, owner: &str, group: &str, root_repo: bool) -> Vec<Vec<String>> {
    let path = |p: &std::path::Path| p.to_string_lossy().into_owned();
    if !root_repo {
        return vec![vec!["-R".into(), owner.into(), path(site_dir)]];
    }
    let mut children = vec!["-R".to_string(), owner.to_string()];
    children.extend(
        std::fs::read_dir(site_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name() != std::ffi::OsStr::new(".git"))
            .map(|e| path(&e.path())),
    );
    let mut runs = vec![vec![format!("root:{group}"), path(site_dir)]];
    if children.len() > 2 {
        runs.push(children);
    }
    runs
}

async fn hand_site(site_dir: &str, user: &str, group: &str) -> Result<(), String> {
    for args in handover_runs(std::path::Path::new(site_dir), user, group) {
        let out = safe_command_unsandboxed("chown", &[])
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("chown failed to run: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Could not hand {site_dir} to {user}:{group}: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    Ok(())
}

/// Mode of a site folder that only its own account and the web server may enter.
const SITE_ROOT_CLOSED: u32 = 0o750;
/// What every site folder was before it had an account of its own.
const SITE_ROOT_OPEN: u32 = 0o755;

fn has_root_repo(site_dir: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(site_dir.join(".git")).is_ok_and(|m| m.is_dir() && m.uid() == 0)
}

/// Shut the site folder to every other account: `owner:<web group> 0750`.
///
/// A uid of its own is not enough. Files a site writes are world-readable (nginx
/// has to read the static ones), so another tenant's PHP read them all (measured
/// on a VPS: `file_get_contents` and `scandir` of a neighbour's site worked from a
/// pool running as a different uid). Nothing can be reached without entering this
/// folder, so closing it closes the whole tree: the web server gets in as the
/// group, the site as the owner, everyone else not at all.
///
/// A Git Deploy site keeps a root-owned folder, which its own account could not
/// enter at 0750, so that one stays as it is.
async fn close_site_root(site_dir: &str) -> Result<(), String> {
    let dir = std::path::Path::new(site_dir);
    if has_root_repo(dir) {
        tracing::warn!("{site_dir} keeps a root-owned repository: its folder stays open to other accounts");
        return Ok(());
    }
    let (_, web_group) = crate::services::host_env::php_site_owner();
    set_root_access(site_dir, Some(web_group), SITE_ROOT_CLOSED).await
}

/// Shut a site folder again after something that writes the folder's own entry:
/// a restore unpacks the archive's `./`, mode included, so an archive made before
/// the site had an account reopened it.
pub async fn reclose_site_root(domain: &str) {
    let Some(user) = crate::services::site_user::of(domain).filter(|u| u.dedicated) else {
        return;
    };
    if let Err(e) = close_owned_root(&format!("/var/www/{domain}"), &user.name).await {
        tracing::warn!("{e}");
    }
}

/// [`close_site_root`] for a folder whose account already exists. The owner is
/// set too, so a folder an older version handed to the web user does not shut its
/// own account out. A Git Deploy folder is left alone.
async fn close_owned_root(site_dir: &str, username: &str) -> Result<(), String> {
    if has_root_repo(std::path::Path::new(site_dir)) {
        return Ok(());
    }
    let (_, web_group) = crate::services::host_env::php_site_owner();
    let owner = format!("{username}:{web_group}");
    let out = safe_command_unsandboxed("chown", &[])
        .args([&owner, site_dir])
        .output()
        .await
        .map_err(|e| format!("chown failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!("chown {owner} {site_dir} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    set_root_access(site_dir, None, SITE_ROOT_CLOSED).await
}

/// Bring a site that already has its account to what [`provision_account`] gives
/// a new one. An SFTP account made by an earlier version has its folder at
/// `0755`, which every other account can read, and may still have its app service
/// on the web user. Safe to repeat.
pub async fn close_existing_account(domain: &str) -> Result<(), String> {
    let user = dedicated_user(domain)?;
    close_owned_root(&format!("/var/www/{domain}"), &user.name).await?;
    crate::services::app_process::set_run_user(domain, &user.name, &user.group)
        .map_err(|e| format!("could not move the app service to {}: {e}", user.name))?;
    Ok(())
}

fn dedicated_user(domain: &str) -> Result<crate::services::site_user::SiteUser, String> {
    crate::services::site_user::of(domain)
        .filter(|u| u.dedicated)
        .ok_or_else(|| format!("{domain} has no account of its own"))
}

/// Whether a site is shut to every other account. `reason` says why not.
#[derive(Debug, PartialEq, Eq)]
pub struct Isolation {
    pub isolated: bool,
    pub reason: Option<&'static str>,
}

/// What the folder and the PHP pool of an account site are on disk now.
pub fn isolation(domain: &str) -> Result<Isolation, String> {
    use std::os::unix::fs::MetadataExt;
    let user = dedicated_user(domain)?;
    let (_, web_gid) = crate::services::files::web_user().ok_or("this host has no web user")?;
    let site_dir = format!("/var/www/{domain}");
    let meta = std::fs::symlink_metadata(&site_dir).map_err(|e| format!("{site_dir}: {e}"))?;
    let folder = folder_isolation(
        has_root_repo(std::path::Path::new(&site_dir)),
        (meta.uid(), meta.gid(), meta.mode() & 0o7777),
        (user.uid, web_gid),
    );
    // A disabled site keeps its real vhost parked; the live one is the stub.
    let (live, parked) = crate::services::nginx::vhost_paths(domain);
    let vhost = std::fs::read_to_string(parked)
        .or_else(|_| std::fs::read_to_string(live))
        .unwrap_or_default();
    Ok(with_php_pool(folder, crate::services::nginx::runs_in_shared_php_pool(domain, &vhost)))
}

/// A closed folder does not isolate a site whose PHP still runs as the shared
/// web user (the site's own pool was refused, say): that user is the folder's
/// group.
fn with_php_pool(folder: Isolation, shared_pool: bool) -> Isolation {
    if folder.isolated && shared_pool {
        return Isolation { isolated: false, reason: Some("PHP still runs in the shared pool") };
    }
    folder
}

/// `folder` is its owner, group and mode; `want` the account and the web group.
fn folder_isolation(root_repo: bool, folder: (u32, u32, u32), want: (u32, u32)) -> Isolation {
    let (owner, group, mode) = folder;
    let reason = if root_repo {
        Some("Git Deploy keeps the site folder owned by root, open to other accounts")
    } else if owner != want.0 {
        Some("the site folder does not belong to the site's account")
    } else if group != want.1 {
        Some("the site folder is not in the web server's group")
    } else if mode != SITE_ROOT_CLOSED {
        Some("the site folder is not at mode 0750")
    } else {
        None
    };
    Isolation { isolated: reason.is_none(), reason }
}

/// Undo [`close_site_root`] for a site going back to the shared web user. Only a
/// folder at the mode that function sets: anything else was changed by hand.
async fn reopen_site_root(site_dir: &str) {
    use std::os::unix::fs::PermissionsExt;
    let closed = std::fs::metadata(site_dir)
        .is_ok_and(|m| m.permissions().mode() & 0o7777 == SITE_ROOT_CLOSED);
    if !closed {
        return;
    }
    if let Err(e) = set_root_access(site_dir, None, SITE_ROOT_OPEN).await {
        tracing::warn!("{e}");
    }
}

async fn set_root_access(site_dir: &str, group: Option<&str>, mode: u32) -> Result<(), String> {
    if let Some(group) = group {
        let out = safe_command_unsandboxed("chgrp", &[])
            .args([group, site_dir])
            .output()
            .await
            .map_err(|e| format!("chgrp failed to run: {e}"))?;
        if !out.status.success() {
            return Err(format!("chgrp {group} {site_dir} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
    }
    let out = safe_command_unsandboxed("chmod", &[])
        .args([&format!("{mode:o}"), site_dir])
        .output()
        .await
        .map_err(|e| format!("chmod failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!("chmod {mode:o} {site_dir} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn pool_runs_as(pool: &str, username: &str) -> bool {
    pool.lines()
        .filter_map(|line| line.split_once('='))
        .any(|(key, value)| key.trim() == "user" && value.trim() == username)
}

/// Tear down everything [`provision`] created: the SFTP login (if the site has
/// one) and the account, and hand the files back to the web user.
/// `last_sftp_site` tells us whether to also remove the shared sshd drop-in — the
/// caller (the backend) derives this from the `sites` table, not from re-scanning
/// this box, since the DB is the source of truth for how many sites still have
/// SFTP enabled.
pub async fn deprovision(domain: &str, uid: i32, gid: i32, last_sftp_site: bool) -> Result<(), String> {
    check_marker(domain, uid)?;
    teardown_jail(domain, uid, last_sftp_site).await?;
    remove_account(domain, uid, gid, true).await
}

/// Switch SFTP off for a site and keep its account: the files stay the account's
/// and the PHP-FPM pool keeps running as it.
pub async fn deprovision_jail(domain: &str, uid: i32, last_sftp_site: bool) -> Result<(), String> {
    check_marker(domain, uid)?;
    teardown_jail(domain, uid, last_sftp_site).await
}

fn check_marker(domain: &str, uid: i32) -> Result<(), String> {
    if crate::services::ownership::sftp_user(uid, domain).may_delete() {
        return Ok(());
    }
    Err(format!(
        "uid {uid} does not carry an owner marker naming {domain} — refusing to tear down \
         an account this agent cannot prove belongs to this site"
    ))
}

/// `userdel`/`groupdel` exit 6 when the name is already gone: that is the goal,
/// so a retried teardown succeeds. Any other failure means the account (or its
/// group) is still on the box.
fn account_removal_verdict(tool: &str, name: &str, out: &std::process::Output) -> Result<(), String> {
    if out.status.success() || out.status.code() == Some(6) {
        return Ok(());
    }
    Err(format!(
        "{tool} {name} failed (the account may still exist): {}",
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Take the SFTP login away from an account: unmount and remove the jail, leave
/// the shared group, lock the password. Every step is idempotent, so a retry after
/// a failure finishes the job. The site's files and its pool are not touched.
async fn teardown_jail(domain: &str, uid: i32, last_sftp_site: bool) -> Result<(), String> {
    let username = sftp_username(uid);

    // Detach the bind mount FIRST: an error here means the mount may still be
    // there, so nothing under the jail may be removed.
    unmount_jail(domain).await?;

    // The jail is agent-created scaffolding, never site data (the real content
    // lived at the site folder the whole time). Same unsandboxed-escape
    // requirement as creation (see `build_jail`).
    let jail = jail_root(domain);
    let out = safe_command_unsandboxed("rm", &[]).args(["-rf", &jail]).output().await;
    match out {
        Ok(o) if !o.status.success() => tracing::warn!(
            "Failed to remove jail tree {jail}: {}",
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => tracing::warn!("Failed to remove jail tree {jail}: {e}"),
        Ok(_) => {}
    }

    // Not a member (any more, or yet) is the goal, so the exit code is ignored.
    let _ = safe_command_unsandboxed("gpasswd", &[]).args(["-d", &username, SFTP_GROUP]).output().await;
    // No password may outlive the login it was for.
    let _ = safe_command_unsandboxed("usermod", &[]).args(["-L", &username]).output().await;

    if last_sftp_site {
        let _ = std::fs::remove_file(SSHD_DROPIN);
        let _ = reload_sshd_validated().await;
    }
    Ok(())
}

/// Remove a site's account: its files back to the web user (`revert_owner`),
/// the app service back to the web user, the pool, the processes, the user, the
/// group and the owner marker. The jail must already be gone ([`teardown_jail`]).
async fn remove_account(domain: &str, uid: i32, gid: i32, revert_owner: bool) -> Result<(), String> {
    let username = sftp_username(uid);
    let groupname = sftp_groupname(gid);
    let site_dir = format!("/var/www/{domain}");

    // 1. Revert the real content back to the shared identity every other site
    // used to have. The caller rebuilds the vhost (reverting the PHP-FPM pool) in
    // the SAME transition — order between this and that rebuild does not matter,
    // since both converge on `www-data` and neither reads the other's
    // intermediate state.
    if revert_owner && std::path::Path::new(&site_dir).exists() {
        let (u, g) = crate::services::host_env::php_site_owner();
        if let Err(e) = hand_site(&site_dir, u, g).await {
            tracing::warn!("{e}");
        }
        reopen_site_root(&site_dir).await;
    }

    // 2. The app service back to the web user BEFORE the account goes: the unit
    // has `Restart=always`, so one still naming a deleted user crash-loops.
    {
        let (u, g) = crate::services::host_env::php_site_owner();
        if let Err(e) = crate::services::app_process::set_run_user(domain, u, g) {
            tracing::warn!("Could not move the app service of {domain} back to {u}: {e}");
        }
    }

    // 3. Stop a PHP-FPM pool still running as this account — the file removed
    // and RELOADED before any process is killed: the root-owned master respawns
    // workers for as long as the config names the uid, so `pkill` alone loses
    // that race and `userdel` then refuses.
    //
    // Only a pool of THIS account. The caller has already rewritten the pool for
    // the web user by the time this runs; removing that one left the vhost
    // pointing at a socket nobody served (502).
    for layout in fpm_pools::layouts().await {
        let version = layout.version.as_str();
        let pool_path = layout.config_path(domain);
        if std::fs::read_to_string(&pool_path).is_ok_and(|pool| pool_runs_as(&pool, &username)) {
            if let Err(e) = fpm_pools::remove(&pool_path).await {
                tracing::warn!("Failed to remove PHP-FPM pool {pool_path} before account removal: {e}");
            }
            if let Err(e) = crate::services::nginx::reload_php_fpm(version).await {
                tracing::warn!("Failed to reload php{version}-fpm before account removal: {e}");
            }
        }
    }

    // 4. Kill anything still running as this uid, THEN remove the account.
    //
    // Live-verified twice, via two DIFFERENT callers: `userdel` refuses to
    // remove a uid with a running process, and the PHP-FPM pool's own workers are
    // still alive under it at this point unless the caller happened to
    // revert+reload the pool first. The `disable` path does that (as a necessary
    // step in its own right — the pool must go back to www-data regardless),
    // which was enough to unblock userdel there. Site DELETION only ever
    // *removes the pool config file* (`nginx.rs::delete_site`, no reload) —
    // deleting the file does not stop an already-running worker, so the exact
    // same "account still exists after teardown reports success" failure
    // reproduced through that path with no shared code to have fixed it in one
    // place. So this function does not depend on the caller having cleared the
    // uid's processes at all: `pkill -9 -u` first, THEN userdel, makes it correct
    // on its own regardless of what else is or isn't still running under this
    // identity.
    let _ = safe_command_unsandboxed("pkill", &[]).args(["-9", "-u", &uid.to_string()]).output().await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // An account that is still there must not read as removed: the backend
    // clears its record on Ok, and a later create then fails on the stale
    // group/user. An error leaves the record, so the removal can be retried
    // (every step above is idempotent). `userdel` goes first: the group is the
    // user's primary one and cannot go while the user stands.
    let out = safe_command_unsandboxed("userdel", &[]).args([&username]).output().await
        .map_err(|e| format!("userdel {username} failed to run: {e}"))?;
    account_removal_verdict("userdel", &username, &out)?;
    let out = safe_command_unsandboxed("groupdel", &[]).args([&groupname]).output().await
        .map_err(|e| format!("groupdel {groupname} failed to run: {e}"))?;
    account_removal_verdict("groupdel", &groupname, &out)?;
    let _ = std::fs::remove_file(owner_marker_path(uid));
    fpm_pools::remove_state_dirs(&username).await;

    tracing::info!("Account removed for {domain}: user={username}");
    Ok(())
}

/// Set (or reset) `domain`'s SFTP password. Hashes in-process (glibc
/// SHA-512-crypt via `sha-crypt`) rather than piping plaintext through
/// `chpasswd`'s stdin — the shared `UnsandboxedCommand` primitive every
/// privileged call here goes through has no stdin support today, and a hash
/// (unlike plaintext) is not sensitive to pass as a `usermod -p` argument;
/// that is the entire reason hashing exists.
pub async fn set_password(uid: i32, plaintext: &str) -> Result<(), String> {
    let username = sftp_username(uid);
    // NOT `ShaCrypt::hash_password()` — its auto-generated salt is
    // `password_hash`'s generic RECOMMENDED_SALT_LEN (16 RAW BYTES), which
    // base64-encodes to 22 characters. SHA-crypt's own spec caps the salt at
    // 16 base64 CHARACTERS; glibc's crypt() (what PAM actually calls to
    // verify a login) truncates an over-long salt to that limit when
    // recomputing the hash, so it silently computes a DIFFERENT digest than
    // the one stored — authentication then fails for every correct password,
    // forever. Live-verified on a fresh VPS: a hash made with the default
    // 16-byte/22-char salt round-tripped through Rust's own crypt.crypt()
    // check as WRONG. 12 raw bytes base64-encodes to exactly 16 characters
    // (12*8/6 = 16, no truncation needed by any spec-compliant verifier).
    let salt: [u8; 12] = {
        use rand::Rng;
        rand::rng().random()
    };
    let hash = ShaCrypt::default()
        .hash_password_with_salt(plaintext.as_bytes(), &salt)
        .map_err(|e| format!("Failed to hash password: {e}"))?;
    let out = safe_command_unsandboxed("usermod", &[])
        .args(["-p", hash.as_str(), &username])
        .output()
        .await
        .map_err(|e| format!("usermod failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "usermod -p failed for {username}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// Write the sshd `Match Group` drop-in if it is not already present, then
/// validate and reload — never the bare `restart_sshd`/no-validation path
/// `services::security`'s existing SSH-hardening functions use today, since
/// that path has no `sshd -t` gate anywhere and a malformed Match block would
/// otherwise lock out SSH access on reload with no warning.
async fn ensure_sshd_dropin() -> Result<(), String> {
    if std::path::Path::new(SSHD_DROPIN).exists() {
        return Ok(());
    }
    let block = format!(
        "# Managed by DockPanel — per-site SFTP jails (GH #108). Do not edit by hand;\n\
         # regenerated the next time a site's SFTP account is enabled/disabled.\n\
         Match Group {SFTP_GROUP}\n\
         \tChrootDirectory %h\n\
         \tForceCommand internal-sftp\n\
         \tAllowTcpForwarding no\n\
         \tX11Forwarding no\n"
    );
    if let Err(e) = std::fs::write(SSHD_DROPIN, &block) {
        return Err(format!("Failed to write {SSHD_DROPIN}: {e}"));
    }
    if let Err(e) = reload_sshd_validated().await {
        let _ = std::fs::remove_file(SSHD_DROPIN);
        return Err(e);
    }
    Ok(())
}

/// `sshd -t` then `systemctl reload sshd` — reload, not restart, so an
/// unrelated config change never drops a live SSH session. On a failed
/// validation the caller is responsible for removing whatever it just wrote;
/// this function only ever validates the config CURRENTLY on disk.
async fn reload_sshd_validated() -> Result<(), String> {
    let test = safe_command("sshd").args(["-t"]).output().await
        .map_err(|e| format!("sshd -t failed to run: {e}"))?;
    if !test.status.success() {
        return Err(format!(
            "sshd config invalid after SFTP drop-in change: {}",
            String::from_utf8_lossy(&test.stderr)
        ));
    }
    let out = safe_command("systemctl").args(["reload", "sshd"]).output().await
        .map_err(|e| format!("systemctl reload sshd failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl reload sshd failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha_crypt::PasswordVerifier;

    #[test]
    fn a_folder_is_isolated_only_when_the_account_owns_it_and_others_cannot_enter() {
        let want = (30001, 33);
        assert_eq!(folder_isolation(false, (30001, 33, 0o750), want), Isolation { isolated: true, reason: None });
        // A Git Deploy folder, however it looks; a folder of the web user, of the
        // account's own group (the web server cannot enter), or left open.
        for (root_repo, folder) in [
            (true, (30001, 33, 0o750)),
            (false, (33, 33, 0o750)),
            (false, (30001, 30001, 0o750)),
            (false, (30001, 33, 0o755)),
        ] {
            let got = folder_isolation(root_repo, folder, want);
            assert!(!got.isolated && got.reason.is_some(), "{root_repo} {folder:?}: {got:?}");
        }
    }

    #[test]
    fn a_closed_folder_is_not_isolation_while_php_runs_in_the_shared_pool() {
        let closed = Isolation { isolated: true, reason: None };
        let got = with_php_pool(closed, true);
        assert!(!got.isolated && got.reason.is_some());
        assert!(with_php_pool(Isolation { isolated: true, reason: None }, false).isolated);
        let open = Isolation { isolated: false, reason: Some("folder") };
        assert_eq!(with_php_pool(open, true).reason, Some("folder"));
    }

    #[test]
    fn a_failed_account_removal_is_an_error_but_an_absent_account_is_not() {
        use std::os::unix::process::ExitStatusExt;
        let out = |code: i32, err: &str| std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: vec![],
            stderr: err.as_bytes().to_vec(),
        };
        assert!(account_removal_verdict("userdel", "u", &out(0, "")).is_ok());
        // exit 6: the name does not exist, so a retried teardown is done.
        assert!(account_removal_verdict("userdel", "u", &out(6, "no such user")).is_ok());
        // exit 8: the user is logged in / has a process: still on the box.
        let e = account_removal_verdict("userdel", "u", &out(8, "user u is currently used by process 42")).unwrap_err();
        assert!(e.contains("still exist") && e.contains("process 42"), "{e}");
        assert!(account_removal_verdict("groupdel", "g", &out(8, "cannot remove the primary group")).is_err());
    }

    #[test]
    fn a_standing_bind_mount_is_seen_without_its_unit() {
        let table = "36 25 0:32 / /var/dockpanel-sftp/a.com/content rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
                     37 25 0:33 / /var/dockpanel-sftp/my\\040site.com/content rw - ext4 /dev/sda1 rw\n";
        assert!(is_mount_point(table, "/var/dockpanel-sftp/a.com/content"));
        assert!(is_mount_point(table, "/var/dockpanel-sftp/my site.com/content"));
        assert!(!is_mount_point(table, "/var/dockpanel-sftp/b.com/content"));
        assert!(!is_mount_point(table, "/var/dockpanel-sftp/a.com"));
    }

    #[test]
    fn only_an_unambiguous_renamed_site_is_followed() {
        let sites = [("new.test".to_string(), 30001), ("other.test".to_string(), 33)];
        assert_eq!(renamed_to("old.test", 30001, &sites), Some("new.test"));
        // The marked site still exists: nothing was renamed.
        assert_eq!(renamed_to("new.test", 30001, &sites), None);
        assert_eq!(renamed_to("old.test", 30002, &sites), None);
        let two = [("a.test".to_string(), 30001), ("b.test".to_string(), 30001)];
        assert_eq!(renamed_to("old.test", 30001, &two), None);
    }

    /// The live-verified bug this pins: `$6$rounds=5000$8mwPPcuR8m7wfnYuiMKDK.$...`
    /// (a real hash this code produced before the fix) has a 22-character
    /// salt field. glibc's crypt() — what PAM actually calls to check a
    /// login — truncates a SHA-crypt salt to 16 characters when recomputing
    /// the hash to verify against, so an over-long salt makes EVERY future
    /// login attempt recompute a different digest than the one stored: not a
    /// crash, not an error anywhere, just permanent, silent authentication
    /// failure for a password that is actually correct. `hash_password()`'s
    /// auto-generated salt is `password_hash`'s generic
    /// `RECOMMENDED_SALT_LEN` (16 RAW bytes -> 22 base64 characters); this
    /// must never be used for a SHA-crypt hash a real `usermod -p` is going
    /// to store.
    #[test]
    fn the_generated_salt_is_at_most_sixteen_characters() {
        let salt: [u8; 12] = {
            use rand::Rng;
            rand::rng().random()
        };
        let hash = ShaCrypt::default()
            .hash_password_with_salt(b"irrelevant-test-password", &salt)
            .expect("hashing a test password must succeed");
        let fields: Vec<&str> = hash.as_str().split('$').collect();
        // ["", "6", ("rounds=N" |) salt, digest] — salt is always the
        // second-to-last field regardless of whether rounds= is present.
        let salt_field = fields[fields.len() - 2];
        assert!(
            salt_field.len() <= 16,
            "salt field '{salt_field}' is {} characters — glibc's crypt() will \
             truncate it on verify and every login will fail",
            salt_field.len()
        );
    }

    /// The actual property that matters: a hash this code produces must
    /// verify correctly via the SAME crate used to produce it (a necessary
    /// but not sufficient check — the salt-length assertion above is what
    /// catches the specific cross-implementation gap with glibc, since this
    /// crate happily verifies its OWN over-long-salt hashes without
    /// truncating, which is exactly why the bug was invisible to this check
    /// alone).
    #[test]
    fn a_produced_hash_verifies_against_the_password_that_made_it() {
        let salt: [u8; 12] = {
            use rand::Rng;
            rand::rng().random()
        };
        let hash = ShaCrypt::default()
            .hash_password_with_salt(b"a-real-looking-password-123", &salt)
            .expect("hashing must succeed");
        ShaCrypt::default()
            .verify_password(b"a-real-looking-password-123", &hash)
            .expect("the password that produced this hash must verify against it");
        assert!(
            ShaCrypt::default()
                .verify_password(b"a-different-password", &hash)
                .is_err(),
            "a wrong password must not verify"
        );
    }

    #[test]
    fn a_root_repository_is_never_handed_over() {
        let dir = std::env::temp_dir().join(format!("dp-handover-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join("public")).unwrap();

        let runs = super::handover_plan(&dir, "u:g", "g", true);
        assert_eq!(runs[0], ["root:g".to_string(), dir.to_string_lossy().into_owned()]);
        assert_eq!(runs[1], ["-R".to_string(), "u:g".into(), dir.join("public").to_string_lossy().into_owned()]);
        assert!(!runs.iter().flatten().any(|a| a.ends_with(".git")));

        let whole = super::handover_plan(&dir, "u:g", "g", false);
        assert_eq!(whole, [["-R".to_string(), "u:g".into(), dir.to_string_lossy().into_owned()]]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_this_accounts_pool_is_removed() {
        use super::pool_runs_as;
        assert!(pool_runs_as("[a]\nuser = sftp30001\ngroup = sftpg30001\n", "sftp30001"));
        assert!(!pool_runs_as("[a]\nuser = www-data\nlisten.owner = www-data\n", "sftp30001"));
        assert!(!pool_runs_as("[a]\nuser = sftp300010\n", "sftp30001"));
    }

    #[test]
    fn useradd_never_creates_the_home() {
        let args = super::useradd_args(30001, "sftpg30001", "/var/dockpanel-sftp/example.com", "sftp30001");
        assert!(args.contains(&"-M".to_string()), "{args:?}");
        assert!(!args.contains(&"-m".to_string()), "{args:?}");
        assert_eq!(args.last().map(String::as_str), Some("sftp30001"));
    }

    /// An account is not an SFTP login. Joining the shared group is what makes
    /// sshd chroot a user, so `useradd` must leave it to `provision_jail`: an
    /// account made with it would be one half-built login per PHP site.
    /// The shared group is made after the first sites already have accounts, so
    /// it must stay out of the 30000+ range the per-site gids are drawn from.
    #[test]
    fn the_shared_group_is_a_system_group() {
        assert_eq!(super::shared_group_args(), ["-r", "sftp_sites"]);
    }

    #[test]
    fn a_new_account_is_not_in_the_sftp_group() {
        let args = super::useradd_args(30001, "sftpg30001", "/var/dockpanel-sftp/example.com", "sftp30001");
        assert!(!args.iter().any(|a| a == "-G" || a == super::SFTP_GROUP), "{args:?}");
        // The home still names the jail, which is how a rename finds the account.
        assert!(args.windows(2).any(|w| w == ["-d", "/var/dockpanel-sftp/example.com"]), "{args:?}");
        assert_eq!(super::jail_domain("/var/dockpanel-sftp/example.com"), Some("example.com"));
    }
}
