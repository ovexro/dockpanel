use std::path::Path;
use std::time::Instant;
use crate::safe_cmd::{safe_command, safe_command_sync, site_command};
use crate::services::files::PinnedDir;

const WEBROOT: &str = "/var/www";
const DEPLOY_KEYS_DIR: &str = "/etc/dockpanel/deploy-keys";
const RELEASE_META_FILE: &str = ".dockpanel-release.json";

/// Maximum compressed `.tar.gz` release bundle accepted by `/deploy/upload` (256 MiB).
pub const MAX_RELEASE_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum total uncompressed size accepted inside a release archive (2 GiB).
pub const MAX_RELEASE_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum number of entries accepted inside a release archive.
pub const MAX_RELEASE_EXTRACTED_FILES: usize = 50_000;

pub struct DeployResult {
    pub success: bool,
    pub output: String,
    pub commit_hash: Option<String>,
    pub duration_ms: u64,
}

/// Validate and build GIT_SSH_COMMAND for deploy key authentication.
/// Only allows keys stored under the deploy-keys directory. Uses strict host key checking
/// with the system known_hosts file instead of blindly accepting all hosts.
pub(crate) fn ssh_command(key_path: &str) -> Result<String, String> {
    // Reject paths containing ".."
    if key_path.contains("..") {
        return Err("Deploy key path must not contain '..'".into());
    }

    // Validate the key_path starts with the allowed directory
    if !key_path.starts_with(DEPLOY_KEYS_DIR) {
        return Err(format!(
            "Deploy key must be under {DEPLOY_KEYS_DIR}/, got: {key_path}"
        ));
    }

    // Canonicalize the path and verify it's still under the allowed directory
    let canon = Path::new(key_path)
        .canonicalize()
        .map_err(|e| format!("Deploy key not found: {e}"))?;
    let canon_base = Path::new(DEPLOY_KEYS_DIR)
        .canonicalize()
        .map_err(|e| format!("Deploy keys directory not found: {e}"))?;

    if !canon.starts_with(&canon_base) {
        return Err("Deploy key path resolved outside the allowed directory".into());
    }

    let canon_str = canon.to_string_lossy();
    Ok(format!(
        "ssh -i {canon_str} -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/etc/dockpanel/known_hosts"
    ))
}

/// Top-level entries of a site directory that the panel cannot prove it wrote.
///
/// Creating a site populates the web root — a filler page in whichever
/// directory `services::nginx::document_root_for` picks — so a first deploy
/// never meets an empty destination, and git refuses to clone into one that is
/// not empty. Clearing the way is only defensible for files the panel wrote
/// itself, which is why this asks about CONTENT rather than trusting a name:
/// `index.html` is the most ordinary filename there is. A non-empty answer
/// means refuse, and the names are returned so the refusal can say which.
fn foreign_entries(site_dir: &str) -> Vec<String> {
    let entries = match std::fs::read_dir(site_dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut foreign: Vec<String> = entries
        .flatten()
        .filter(|entry| !panel_owned(&entry.path()))
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    foreign.sort();
    foreign
}

/// Whether `path` is something the panel put there and may clear away.
///
/// A directory qualifies only when everything below it does. An empty one
/// qualifies because it holds nothing of the operator's; an unreadable one does
/// not, because absence of proof is not proof.
fn panel_owned(path: &Path) -> bool {
    if !path.is_dir() {
        return crate::services::nginx::is_placeholder_page(path);
    }
    match std::fs::read_dir(path) {
        Ok(entries) => entries.flatten().all(|entry| panel_owned(&entry.path())),
        Err(_) => false,
    }
}

/// Move every top-level entry of `from` into `to`, returning what was moved.
///
/// Renaming the clone onto the site directory cannot work: that directory
/// exists and is not empty, which is the entire reason this path exists, and
/// `rename` refuses a non-empty destination. So the move goes entry by entry —
/// and an entry the clone does NOT supply is left alone, which is what keeps a
/// document root present when a repository ships no `public/`.
fn merge_into(from: &Path, to: &Path) -> Result<Vec<String>, String> {
    let entries = std::fs::read_dir(from)
        .map_err(|e| format!("Failed to read the staged clone: {e}"))?;
    let mut moved = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let target = to.join(&name);

        if target.is_symlink() || target.is_file() {
            std::fs::remove_file(&target)
                .map_err(|e| format!("Failed to replace {}: {e}", target.display()))?;
        } else if target.is_dir() {
            std::fs::remove_dir_all(&target)
                .map_err(|e| format!("Failed to replace {}: {e}", target.display()))?;
        }

        std::fs::rename(entry.path(), &target)
            .map_err(|e| format!("Failed to move {} into place: {e}", name.to_string_lossy()))?;
        moved.push(name.to_string_lossy().to_string());
    }

    Ok(moved)
}

/// Arguments prefixed to every `git` invocation the agent makes against a
/// deployed tree.
///
/// Ownership is the real control: `.git` belongs to root and the web user
/// cannot write it (`hand_tree_to_web_user`). These are the belt to that pair of
/// braces, and they earn their place on installs upgrading from v2.64.0 or
/// v2.64.1, whose repositories were handed to www-data and may already carry a
/// planted hook or `core.fsmonitor` written while they were writable. Command
/// scope overrides a repository's own config, so a payload placed before this
/// version was installed is inert from the first deploy after it.
///
/// `core.hooksPath` may name a directory that does not exist; git treats that as
/// "no hooks" rather than an error.
const GIT_NO_EXEC: [&str; 4] = [
    "-c",
    "core.hooksPath=/var/empty/dockpanel-no-hooks",
    "-c",
    "core.fsmonitor=",
];

/// Whether `path` is owned by uid 0.
#[cfg(unix)]
fn owned_by_root(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).map(|m| m.uid() == 0).unwrap_or(false)
}

#[cfg(not(unix))]
fn owned_by_root(_path: &str) -> bool {
    true
}

/// Refuse to run git as root out of a repository root does not own.
///
/// `git` reads a repository's `config` and `hooks/` as executable instruction,
/// so the only repository root may safely operate on is root's own. A foreign
/// one is discarded rather than repaired: repairing means chowning content the
/// web user wrote back to root and then executing it, which is the original
/// defect with an extra step. The caller clones again — one extra clone on a
/// site upgrading from v2.64.x, and no adoption at all of a repository planted
/// by a compromised application.
fn discard_repo_we_do_not_own(site_dir: &str, output_buf: &mut String) {
    let git_dir = format!("{site_dir}/.git");
    if !Path::new(&git_dir).exists() || owned_by_root(&git_dir) {
        return;
    }
    output_buf.push_str(
        "==> This site's repository is not owned by root, so running git against it as root \
         is unsafe. Discarding it and cloning the branch again.\n",
    );
    let _ = std::fs::remove_dir_all(&git_dir);
}

/// Hand a deployed tree to the web server without handing over the repository.
///
/// PHP-FPM runs as www-data and must be able to write the application's own
/// directory — that requirement is real, and it is why v2.64.0 added a
/// recursive chown. The mistake was its reach: a recursive chown includes
/// `.git`, which gives the application `config` and `hooks/`, and git runs both
/// as root on the next deploy.
///
/// So the tree is split. Everything the application needs is the application's;
/// `.git` is root's and unreadable to anyone else. The site directory itself
/// stays root-owned, group www-data, setgid so files the application creates
/// keep the group, and **sticky** so the application cannot unlink `.git` and
/// leave a repository of its own in its place.
///
/// The repository is never handed over even momentarily: chowning the whole tree
/// and taking `.git` back would leave a window in which the application can
/// write a file that root then owns and executes.
///
/// `site` names whose tree it is: `dir` can be a `/proc` handle on a release.
async fn hand_tree_to_web_user(dir: &str, site: &str) -> Result<(), String> {
    let Some(user) = crate::services::site_user::of_path(Path::new(site)) else {
        tracing::warn!("No user to hand {dir} to");
        return Ok(());
    };
    let owner = user.owner();
    let root_group = format!("root:{}", user.group);
    // Every step is part of the promise: a tree the application cannot write
    // breaks the site, and a `.git` that is still the application's is the
    // escalation this split exists to stop. None may pass as success.
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_name() == std::ffi::OsStr::new(".git") {
                continue;
            }
            owner_step("chown", &["-R", &owner, &entry.path().to_string_lossy()]).await?;
        }
    }

    owner_step("chown", &[&root_group, dir]).await?;
    // Group-writable so a deploy script running as the site's user can create
    // `vendor/` and the like; sticky for `.git`. No setgid: the agent's unit
    // restricts it, and asking for it fails the whole chmod.
    owner_step("chmod", &["1775", dir]).await?;

    let git_dir = format!("{dir}/.git");
    if Path::new(&git_dir).exists() {
        owner_step("chown", &["-R", "root:root", &git_dir]).await?;
        owner_step("chmod", &["-R", "go-rwx", &git_dir]).await?;
    }

    crate::services::host_env::label_php_writable_dirs(dir).await;
    Ok(())
}

/// One ownership/mode step of [`hand_tree_to_web_user`], failing with the
/// command's own stderr.
async fn owner_step(cmd: &str, args: &[&str]) -> Result<(), String> {
    let out = safe_command(cmd)
        .args(args)
        .output()
        .await
        .map_err(|e| format!("{cmd} could not run: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{cmd} {} failed: {}",
            args.last().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Clone or pull a git repository to the site's webroot.
pub async fn clone_or_pull(
    domain: &str,
    repo_url: &str,
    branch: &str,
    key_path: Option<&str>,
) -> Result<DeployResult, String> {
    let start = Instant::now();
    let site_dir = format!("{WEBROOT}/{domain}");
    let git_dir = format!("{site_dir}/.git");
    let mut output_buf = String::new();

    // SSRF: this process is the one that actually dials `repo_url` (the panel's
    // own check at write time runs on a different host, at a different — often
    // much earlier — moment). See ssrf_guard's module docs.
    crate::services::ssrf_guard::validate_repo_url_not_internal(repo_url).await?;

    let env_ssh = match key_path {
        Some(k) => Some(ssh_command(k)?),
        None => None,
    };

    // Git's `dubious ownership` guard exists so root cannot be tricked into
    // running hooks out of a tree that another user controls. v2.64.1 lifted it,
    // per path and per invocation, so that deploys would keep working after
    // v2.64.0 handed the whole checkout — `.git` included — to www-data. The two
    // together made every git-deployed site a www-data-to-root escalation: the
    // site writes one line into `.git/config` and the next deploy executes it as
    // root. The guard stays switched on now, and the repository is kept root's
    // own instead — see `hand_tree_to_web_user`.
    discard_repo_we_do_not_own(&site_dir, &mut output_buf);

    if Path::new(&git_dir).exists() {
        // Git pull (fetch + reset to match remote)
        let mut cmd = safe_command("git");
        cmd.args(GIT_NO_EXEC)
            .args(["-C", &site_dir, "fetch", "origin", branch])
            .env("GIT_TERMINAL_PROMPT", "0");
        if let Some(ref ssh) = env_ssh {
            cmd.env("GIT_SSH_COMMAND", ssh);
        }
        // safe_command sets no kill_on_drop, so a timed-out (dropped) future
        // would otherwise leave `git fetch` running in the background,
        // holding .git/index.lock against every later deploy attempt on this
        // site — see git_build.rs's identical fix (this crate has a second,
        // independent clone_or_pull) and database.rs:317, migration.rs:91,
        // database_backup.rs:424, security_scanner.rs:633 elsewhere.
        cmd.kill_on_drop(true);

        let fetch = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            cmd.output(),
        )
        .await
        .map_err(|_| "git fetch timed out".to_string())?
        .map_err(|e| format!("git fetch failed: {e}"))?;

        output_buf.push_str(&String::from_utf8_lossy(&fetch.stdout));
        output_buf.push_str(&String::from_utf8_lossy(&fetch.stderr));

        if !fetch.status.success() {
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash: None,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }

        // Reset to remote branch
        let reset = safe_command("git")
            .args(GIT_NO_EXEC)
            .args(["-C", &site_dir, "reset", "--hard", &format!("origin/{branch}")])
            .output()
            .await
            .map_err(|e| format!("git reset failed: {e}"))?;

        output_buf.push_str(&String::from_utf8_lossy(&reset.stdout));
        output_buf.push_str(&String::from_utf8_lossy(&reset.stderr));

        // The fetch above is checked and this was not, so a reset that failed —
        // most reachably when the configured branch changes and the old checkout
        // still holds local commits — reported a successful deploy over a
        // working tree still serving the previous release.
        if !reset.status.success() {
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash: None,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    } else {
        // Fresh clone.
        //
        // The destination is not reliably empty. Creating a site writes a filler
        // page into the document root, so git — which refuses any destination
        // that exists and is not empty — used to fail the FIRST deploy of every
        // site the panel itself created, and with it every step the panel runs
        // only on a successful deploy.
        //
        // Cloning to one side and moving the result in keeps two properties that
        // "delete the directory, then clone" does not: a repository shipping no
        // `public/` still leaves a document root behind, and anything the panel
        // did not write is refused rather than destroyed.
        std::fs::create_dir_all(&site_dir)
            .map_err(|e| format!("Failed to create site dir: {e}"))?;

        let foreign = foreign_entries(&site_dir);
        if !foreign.is_empty() {
            output_buf.push_str(&format!(
                "==> Refusing to deploy into {site_dir}: it already holds files the panel did \
                 not write ({}).\n    Move them aside, or turn on atomic deploys, which build \
                 each release in its own directory.\n",
                foreign.join(", ")
            ));
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash: None,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }

        // Stage beside the site, never inside it: nginx serves the site
        // directory and must never be able to see a half-finished checkout.
        let staging = format!("{WEBROOT}/.{domain}.deploy-staging");
        let _ = std::fs::remove_dir_all(&staging);

        let mut cmd = safe_command("git");
        cmd.args(GIT_NO_EXEC)
            .args(["clone", "--branch", branch, "--single-branch", "--depth", "50", repo_url, &staging])
            .env("GIT_TERMINAL_PROMPT", "0");
        if let Some(ref ssh) = env_ssh {
            cmd.env("GIT_SSH_COMMAND", ssh);
        }
        // Same orphan-on-timeout leak as the fetch branch above — see its comment.
        cmd.kill_on_drop(true);

        let clone = match tokio::time::timeout(
            std::time::Duration::from_secs(300),
            cmd.output(),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(format!("git clone failed: {e}"));
            }
            Err(_) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err("git clone timed out".to_string());
            }
        };

        output_buf.push_str(&String::from_utf8_lossy(&clone.stdout));
        output_buf.push_str(&String::from_utf8_lossy(&clone.stderr));

        if !clone.status.success() {
            let _ = std::fs::remove_dir_all(&staging);
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash: None,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }

        let moved = match merge_into(Path::new(&staging), Path::new(&site_dir)) {
            Ok(m) => m,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(e);
            }
        };
        let _ = std::fs::remove_dir_all(&staging);
        output_buf.push_str(&format!("==> Placed {} entries into {site_dir}\n", moved.len()));

        // Static and PHP sites are served from `public/`. When the repository
        // supplies none, the filler directory survives the merge and remains
        // exactly what a visitor gets — report that instead of a clean deploy
        // over a page nobody asked for.
        let public_dir = Path::new(&site_dir).join("public");
        if !moved.iter().any(|name| name == "public")
            && public_dir.is_dir()
            && panel_owned(&public_dir)
        {
            output_buf.push_str(
                "==> NOTE: this repository has no public/ directory, and static and PHP sites \
                 are served from one, so visitors still get the placeholder page. Move the \
                 site's files under public/, or use a runtime that proxies to a process.\n",
            );
        }
    }

    // PHP-FPM runs as www-data and must be able to write the application's own
    // directory; root runs git and must not be steerable by what the application
    // writes. Both, without handing over `.git`.
    hand_tree_to_web_user(&site_dir, &site_dir).await?;

    // Get current commit hash
    let hash = safe_command("git")
        .args(GIT_NO_EXEC)
        .args(["-C", &site_dir, "rev-parse", "--short", "HEAD"])
        .output()
        .await
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        });

    Ok(DeployResult {
        success: true,
        output: output_buf,
        commit_hash: hash,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

/// The shell for a deploy script: the site's own user unless root was ticked.
/// Fails closed, like [`site_command`].
fn script_shell(site_dir: &str, as_root: bool) -> Result<tokio::process::Command, String> {
    if as_root {
        return Ok(safe_command("bash"));
    }
    site_command(site_dir, "bash").map_err(|e| format!("Cannot run the deploy script: {e}"))
}

fn script_banner(as_root: bool) -> &'static str {
    if as_root {
        "==> Running as root\n"
    } else {
        "==> Running as the site's user (tick \"Run as root\" in the deploy settings if it needs root)\n"
    }
}

/// Run a deploy script file from the site directory.
/// The `script` parameter is treated as a relative path within the site dir
/// (e.g., ".dockpanel/deploy.sh"), NOT as arbitrary bash code.
pub async fn run_script(domain: &str, script: &str, as_root: bool) -> Result<(bool, String), String> {
    if script.trim().is_empty() {
        return Ok((true, String::new()));
    }

    let site_dir = format!("{WEBROOT}/{domain}");

    // Treat the script parameter as a relative file path within the site directory
    let script_path = Path::new(&site_dir).join(script.trim_start_matches('/'));

    // Canonicalize to prevent path traversal
    let canon_site = Path::new(&site_dir)
        .canonicalize()
        .map_err(|e| format!("Site directory not found: {e}"))?;
    let canon_script = script_path
        .canonicalize()
        .map_err(|e| format!("Deploy script not found: {e}"))?;

    // Verify the script is within the site directory
    if !canon_script.starts_with(&canon_site) {
        return Err("Deploy script must be within the site directory".into());
    }

    // Reject paths containing ".." for extra safety
    if script.contains("..") {
        return Err("Deploy script path must not contain '..'".into());
    }

    // Verify the script file exists and is a regular file
    let meta = std::fs::metadata(&canon_script)
        .map_err(|e| format!("Deploy script not accessible: {e}"))?;
    if !meta.is_file() {
        return Err("Deploy script path is not a regular file".into());
    }

    let script_str = canon_script.to_string_lossy().to_string();

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        script_shell(&site_dir, as_root)?
            .arg(&script_str)
            .current_dir(&site_dir)
            .env("HOME", &site_dir)
            .env("NODE_ENV", "production")
            .output(),
    )
    .await
    .map_err(|_| "Deploy script timed out (5 min)".to_string())?
    .map_err(|e| format!("Failed to run deploy script: {e}"))?;

    let out = format!(
        "{}{}{}",
        script_banner(as_root),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Truncate to 50KB
    let truncated = if out.len() > 50_000 {
        format!("{}...\n[output truncated]", &out[..50_000])
    } else {
        out
    };

    Ok((output.status.success(), truncated))
}

fn not_a_directory(name: &str, e: std::io::Error) -> String {
    format!("`{name}` in the site directory must be a real directory, not a link or a file: {e}")
}

/// Only the ids `atomic_deploy` itself generates.
fn is_release_id(name: &str) -> bool {
    !name.is_empty() && name.len() <= 20 && name.chars().all(|c| c.is_ascii_digit())
}

fn shared_is_dir(shared: &str) -> bool {
    shared.ends_with('/') || !shared.contains('.')
}

/// Ensure `/var/www/{domain}/.env` exists (0600, owned by the site user) and
/// symlink `release/.env` to it so DockPanel's Env Editor, systemd `env_exec`,
/// and in-release `.env` reads all share one canonical file.
fn link_site_root_env(domain: &str, site_dir: &str, release: &PinnedDir) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;

    let env_file = format!("{site_dir}/.env");
    if !Path::new(&env_file).exists() {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&env_file);
        let _ = std::fs::set_permissions(&env_file, std::fs::Permissions::from_mode(0o600));
        if let Some(u) = crate::services::site_user::of(domain) {
            let (uid, gid) = u.ids();
            let _ = std::os::unix::fs::chown(&env_file, Some(uid), Some(gid));
        }
    }
    if let Ok((dir, leaf)) = release.parent_of(".env", true) {
        let _ = dir.remove(&leaf);
        if let Ok(link) = dir.entry(&leaf) {
            std::os::unix::fs::symlink(&env_file, link)
                .map_err(|e| format!("Failed to link .env into release: {e}"))?;
        }
    }
    Ok(env_file)
}

/// Replace each shared path in `release` with a link to its copy under `shared`.
fn link_shared(
    release: &PinnedDir,
    shared_root: &PinnedDir,
    shared_dir: &str,
    shared_dirs: &[&str],
) -> Result<(), String> {
    for shared in shared_dirs {
        let fail = |e: std::io::Error| {
            format!("Cannot share `{shared}`: it must not go through a symlink or a file: {e}")
        };

        // Create the shared copy if it doesn't exist
        let (dir, leaf) = shared_root.parent_of(shared, true).map_err(fail)?;
        if shared_is_dir(shared) {
            dir.child(&leaf, true).map_err(fail)?;
        } else {
            let file = dir.entry(&leaf).map_err(fail)?;
            match std::fs::OpenOptions::new().write(true).create_new(true).open(file) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(fail(e)),
                _ => {}
            }
        }

        // Remove what the repository ships there and link the shared copy
        let (dir, leaf) = release.parent_of(shared, true).map_err(fail)?;
        dir.remove(&leaf).map_err(fail)?;
        let link = dir.entry(&leaf).map_err(fail)?;
        std::os::unix::fs::symlink(format!("{shared_dir}/{shared}"), link).map_err(fail)?;
    }
    Ok(())
}

/// Run one `cp` of [`copy_from_previous`], failing with its own stderr.
async fn cp_step(args: &[&std::ffi::OsStr]) -> Result<(), String> {
    let out = safe_command("cp")
        .args(args)
        .output()
        .await
        .map_err(|e| format!("cp could not run: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Could not carry the previous release's shared content: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Move real content the active release holds at a shared path into an empty
/// shared copy. The release belongs to the web user, so both ends are held open
/// and `cp -a` copies any link inside as a link. A copy that fails fails the
/// deploy, before anything is activated: the release would otherwise link an
/// empty shared directory over content the previous release still holds.
async fn copy_from_previous(
    site: &PinnedDir,
    releases: &PinnedDir,
    shared_root: &PinnedDir,
    shared_dirs: &[&str],
) -> Result<(), String> {
    let Some(previous) = site
        .entry("current")
        .ok()
        .and_then(|current| std::fs::read_link(current).ok())
        .and_then(|t| t.file_name().map(|n| n.to_string_lossy().to_string()))
        .filter(|id| is_release_id(id))
        .and_then(|id| releases.child(id, false).ok())
    else {
        return Ok(());
    };

    for shared in shared_dirs {
        let (Ok((from, name)), Ok((to, to_name))) = (
            previous.parent_of(shared, false),
            shared_root.parent_of(shared, false),
        ) else {
            continue;
        };
        let Ok(old) = from.entry(&name) else { continue };
        let Ok(meta) = std::fs::symlink_metadata(&old) else { continue };

        if meta.is_dir() {
            let (Ok(from), Ok(to)) = (from.child(&name, false), to.child(&to_name, false)) else {
                continue;
            };
            let empty = std::fs::read_dir(to.proc_path()).is_ok_and(|mut d| d.next().is_none());
            if empty {
                let src = from.proc_path().join(".");
                let dst = to.proc_path().join(".");
                cp_step(&["-a".as_ref(), src.as_os_str(), dst.as_os_str()]).await?;
            }
        } else if meta.is_file() {
            let Ok(new) = to.entry(&to_name) else { continue };
            if std::fs::symlink_metadata(&new).is_ok_and(|m| m.is_file() && m.len() == 0) {
                cp_step(&[
                    "-a".as_ref(),
                    "--remove-destination".as_ref(),
                    old.as_os_str(),
                    new.as_os_str(),
                ])
                .await?;
            }
        }
    }
    Ok(())
}

/// Point `current` at `release_dir`.
fn swap_current(site: &PinnedDir, release_dir: &str, release_id: &str) -> Result<(), String> {
    let name = format!("current.tmp.{release_id}");
    let fail = |e: std::io::Error| format!("Failed to swap symlink: {e}");
    // Remove any stale tmp link
    site.remove(&name).map_err(fail)?;
    let tmp = site.entry(&name).map_err(fail)?;
    std::os::unix::fs::symlink(release_dir, &tmp)
        .map_err(|e| format!("Failed to create symlink: {e}"))?;
    site.entry("current")
        .and_then(|current| std::fs::rename(&tmp, current))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            fail(e)
        })
}

/// Generate a unique, lexicographically sortable numeric release ID (<= 20 digits).
fn next_release_id(releases: &PinnedDir) -> String {
    let base = chrono::Utc::now().format("%Y%m%d%H%M%S%3f").to_string();
    if !releases.entry(&base).is_ok_and(|p| p.exists()) {
        return base;
    }
    for seq in 1u32..=999 {
        let candidate = format!("{base}{seq:03}");
        if !releases.entry(&candidate).is_ok_and(|p| p.exists()) {
            return candidate;
        }
    }
    base
}

/// Keep a single storage directory even if the first Rust activation rolls back.
/// A snapshot would lose writes by the restored flat app on the next attempt.
fn adopt_flat_storage(site: &PinnedDir, shared: &PinnedDir) -> std::io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::fs;
    use std::os::unix::fs::symlink;

    let flat = site.entry("storage")?;
    let target = shared.entry("storage")?;
    let link = Path::new("shared/storage");
    shared.child("storage", false)?;
    match fs::symlink_metadata(&flat) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return symlink(link, flat),
        Err(e) => return Err(e),
        Ok(m) if m.is_symlink() && fs::read_link(&flat)? == link => return Ok(()),
        Ok(m) if m.is_dir() => {}
        _ => return Err(std::io::Error::other("unexpected flat storage path")),
    }

    // Only remove the empty directory created by link_shared. Exchange the
    // placeholder and live directory in one syscall so flat paths never vanish.
    fs::remove_dir(&target)?;
    symlink(link, &target)?;
    if let Err(e) = renameat_with(CWD, &flat, CWD, &target, RenameFlags::EXCHANGE) {
        if fs::read_link(&target).is_ok_and(|p| p == link) {
            let _ = fs::remove_file(&target);
        }
        return Err(e.into());
    }
    Ok(())
}

/// Carry flat-site data into empty shared directories without following links.
async fn seed_flat_storage(
    site: &PinnedDir,
    shared_root: &PinnedDir,
    shared_dirs: &[&str],
) -> Result<(), String> {
    for shared in shared_dirs {
        if !shared_is_dir(shared) {
            continue;
        }
        let (Ok((from, name)), Ok((to, to_name))) = (
            site.parent_of(shared, false),
            shared_root.parent_of(shared, false),
        ) else {
            continue;
        };
        let Ok(old) = from.entry(&name) else { continue };
        if !std::fs::symlink_metadata(&old).is_ok_and(|m| m.file_type().is_dir()) {
            continue;
        }
        let (Ok(from_dir), Ok(to_dir)) = (from.child(&name, false), to.child(&to_name, false)) else {
            continue;
        };
        let empty = std::fs::read_dir(to_dir.proc_path()).is_ok_and(|mut d| d.next().is_none());
        if empty {
            let src = from_dir.proc_path().join(".");
            let dst = to_dir.proc_path().join(".");
            cp_step(&["-a".as_ref(), src.as_os_str(), dst.as_os_str()]).await?;
        }
    }
    Ok(())
}

/// The first native build has no previous release link. Return the managed
/// processes to the site root without removing the site's existing files.
fn restore_flat_site(site: &PinnedDir, domain: &str, release_dir: &str, output: &mut String) {
    use super::app_process::DeployLayout;

    if current_release_target(site).as_deref() != Some(release_dir) {
        output.push_str("==> Warning: current changed during recovery; left it untouched\n");
        return;
    }
    if let Err(e) = site.entry("current").and_then(std::fs::remove_file) {
        output.push_str(&format!("==> Warning: could not unlink failed release: {e}\n"));
    }
    match super::app_process::restart_app_service_in(domain, DeployLayout::Flat) {
        Ok(true) => output.push_str("==> Restored flat app service\n"),
        Ok(false) => output.push_str("==> Warning: flat app service unavailable\n"),
        Err(e) => output.push_str(&format!("==> Warning: could not restore flat app: {e}\n")),
    }
    if let Err(e) = super::site_workers::restart_deploy_workers_in(domain, DeployLayout::Flat) {
        output.push_str(&format!("==> Warning: could not restore flat workers: {e}\n"));
    }
}

/// Read the current target of the site's `current` symlink, if any.
fn current_release_target(site: &PinnedDir) -> Option<String> {
    site.entry("current")
        .ok()
        .and_then(|p| std::fs::read_link(p).ok())
        .map(|p| p.to_string_lossy().to_string())
}

/// Restore `current` to `prev_current` and restart the app/workers after a failed activation.
fn rollback_failed_activation(
    site: &PinnedDir,
    domain: &str,
    prev_current: Option<&str>,
    output_buf: &mut String,
) {
    let Some(prev) = prev_current else {
        return;
    };
    match swap_current(site, prev, "rollback") {
        Ok(()) => {
            output_buf.push_str(&format!("==> Restored previous release {prev}\n"));
            if let Err(e) = crate::services::app_process::restart_app_service(domain) {
                output_buf.push_str(&format!("==> Warning: failed to restart previous app service: {e}\n"));
            }
            if let Err(e) = crate::services::site_workers::restart_deploy_workers(domain) {
                output_buf.push_str(&format!("==> Warning: failed to restart previous workers: {e}\n"));
            }
        }
        Err(e) => {
            output_buf.push_str(&format!("==> Warning: failed to restore previous release {prev}: {e}\n"));
        }
    }
}

/// The oldest release directories beyond the `keep` newest.
#[allow(dead_code)]
fn expired_releases(releases: &PinnedDir, keep: u32) -> Vec<String> {
    expired_releases_excluding(releases, keep, &[])
}

/// The oldest release directories beyond the `keep` newest, never expiring any ID in `protect`.
fn expired_releases_excluding(releases: &PinnedDir, keep: u32, protect: &[&str]) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(releases.proc_path()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| is_release_id(n))
        .collect();
    names.sort();
    names.truncate(names.len().saturating_sub(keep as usize));
    names.retain(|n| !protect.iter().any(|p| p == n));
    names
}

/// Verify a staged binary exists as a regular file inside `staging` and mark it 0755,
/// keeping its parent `PinnedDir` alive for the full duration of both syscalls.
fn verify_and_chmod_staged_binary(staging: &Path, rel: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let staging_pin = PinnedDir::open(staging)
        .map_err(|e| format!("Cannot open staging dir: {e}"))?;
    let (bin_dir, leaf) = staging_pin.parent_of(rel, false).map_err(|_| {
        format!("Configured Rust binary '{rel}' was not found in the uploaded archive")
    })?;
    let path = bin_dir.entry(&leaf).map_err(|_| {
        format!("Configured Rust binary '{rel}' was not found in the uploaded archive")
    })?;
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| format!("Configured Rust binary '{rel}' is missing from archive: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("Configured Rust binary '{rel}' must be a regular file in the archive"));
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Failed to chmod 0755 on '{rel}': {e}"))?;
    drop(bin_dir);
    drop(staging_pin);
    Ok(())
}

/// Atomically write release metadata without following an existing symlink in the release dir.
fn write_release_metadata_atomic(
    release: &PinnedDir,
    commit_label: Option<&str>,
    release_id: &str,
) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let meta_json = serde_json::json!({
        "commit": commit_label,
        "source": "upload",
        "release_id": release_id,
    });
    let tmp_name = format!("{RELEASE_META_FILE}.tmp.{}", uuid::Uuid::new_v4());
    let tmp_path = release
        .entry(&tmp_name)
        .map_err(|e| format!("Cannot resolve metadata temp path: {e}"))?;
    let meta_path = release
        .entry(RELEASE_META_FILE)
        .map_err(|e| format!("Cannot resolve metadata path: {e}"))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create release metadata temp file: {e}"))?;
    if let Err(e) = file.write_all(meta_json.to_string().as_bytes()).and_then(|_| file.flush()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Failed to write release metadata: {e}"));
    }
    drop(file);
    std::fs::rename(&tmp_path, &meta_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("Failed to atomically replace release metadata: {e}")
    })
}

/// Read `commit` from `.dockpanel-release.json` without following symlinks.
fn read_release_metadata_commit(release_dir: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let meta_path = release_dir.join(RELEASE_META_FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&meta_path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = String::new();
    file.take(16 * 1024).read_to_string(&mut buf).ok()?;
    serde_json::from_str::<serde_json::Value>(&buf)
        .ok()
        .and_then(|v| v.get("commit").and_then(|c| c.as_str()).map(String::from))
        .filter(|s| !s.is_empty())
}

/// Atomic deploy: clone into a new release directory, run script, then atomically swap symlink.
/// This gives zero-downtime deploys for PHP sites (Capistrano/Deployer-style).
///
/// Directory structure:
///   /var/www/{domain}/releases/{timestamp}/   — immutable release snapshots
///   /var/www/{domain}/current                 — symlink to active release
///   /var/www/{domain}/shared/                 — persistent dirs (uploads, .env, logs)
pub async fn atomic_deploy(
    domain: &str,
    repo_url: &str,
    branch: &str,
    key_path: Option<&str>,
    deploy_script: Option<&str>,
    script_as_root: bool,
    keep_releases: u32,
    shared_dirs: &[&str],
    rust_build: Option<&super::rust_build::Build>,
) -> Result<DeployResult, String> {
    let start = Instant::now();
    let site_dir = format!("{WEBROOT}/{domain}");
    let releases_dir = format!("{site_dir}/releases");
    let shared_dir = format!("{site_dir}/shared");

    // SSRF: this process is the one that actually dials `repo_url` (the panel's
    // own check at write time runs on a different host, at a different — often
    // much earlier — moment). See ssrf_guard's module docs.
    crate::services::ssrf_guard::validate_repo_url_not_internal(repo_url).await?;

    // The site directory holds whatever the repository and the site's own user
    // put there, so nothing in it is walked by path: a symlink named
    // `releases`, `shared` or `wp-content` would aim root's work elsewhere.
    let site = PinnedDir::open(Path::new(&site_dir))
        .map_err(|e| format!("Cannot open {site_dir}: {e}"))?;
    let releases = site
        .child("releases", true)
        .map_err(|e| not_a_directory("releases", e))?;
    let shared_root = site
        .child("shared", true)
        .map_err(|e| not_a_directory("shared", e))?;

    // Generate release ID (timestamp-based for sorting)
    let release_id = next_release_id(&releases);
    let release_dir = format!("{releases_dir}/{release_id}");

    let mut output_buf = String::new();
    output_buf.push_str(&format!("==> Creating release {release_id}\n"));

    // Clone beside the site, where only root can write.
    let env_ssh = match key_path {
        Some(k) => Some(ssh_command(k)?),
        None => None,
    };

    // Keep source private while building. Bind only the inner checkout into
    // the transient unit; it never receives access to the release directory.
    let private = rust_build.map(|_| super::rust_build::Staging::new(Path::new(WEBROOT)))
        .transpose().map_err(|e| format!("Cannot prepare private staging: {e}"))?;
    let staging = match &private {
        Some(dir) => dir.source(),
        None => format!("{WEBROOT}/.{domain}.deploy-staging"),
    };
    let _ = std::fs::remove_dir_all(&staging);

    let mut cmd = safe_command("git");
    cmd.args(GIT_NO_EXEC)
        .args(["clone", "--branch", branch, "--single-branch", "--depth", "1", repo_url, &staging])
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(ref ssh) = env_ssh {
        cmd.env("GIT_SSH_COMMAND", ssh);
    }
    cmd.kill_on_drop(true);

    let clone = match tokio::time::timeout(std::time::Duration::from_secs(300), cmd.output()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(format!("git clone failed: {e}"));
        }
        Err(_) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err("git clone timed out".to_string());
        }
    };

    output_buf.push_str(&String::from_utf8_lossy(&clone.stdout));
    output_buf.push_str(&String::from_utf8_lossy(&clone.stderr));

    if !clone.status.success() {
        // Clean up failed release
        let _ = std::fs::remove_dir_all(&staging);
        return Ok(DeployResult {
            success: false,
            output: output_buf,
            commit_hash: None,
            duration_ms: start.elapsed().as_millis() as u64,
        });
    }

    // Get commit hash
    let commit_hash = safe_command("git")
        .args(GIT_NO_EXEC)
        .args(["-C", &staging, "rev-parse", "--short", "HEAD"])
        .output()
        .await
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        });

    output_buf.push_str(&format!("==> Commit: {}\n", commit_hash.as_deref().unwrap_or("unknown")));

    if let Some(build) = rust_build {
        match build.compile(Path::new(&staging)).await {
            Ok(message) => output_buf.push_str(&format!("==> {message}\n")),
            Err(error) => {
                output_buf.push_str(&format!("==> {error}\nPrevious release unchanged.\n"));
                return Ok(DeployResult {
                    success: false,
                    output: output_buf,
                    commit_hash,
                    duration_ms: start.elapsed().as_millis() as u64,
                });
            }
        }
        if !super::nginx::is_site_live(domain) || super::app_process::owned_service_name(domain).is_none() {
            return Err("Site no longer active; Rust release aborted".into());
        }
    }

    // Link shared paths into the release, then move it into place.
    // For managed app sites (node/python/rust), keep `.env` pointing at `/var/www/{domain}/.env`
    // so DockPanel's Env Editor, systemd `env_exec`, and `current/.env` all share one file.
    let use_site_root_env = shared_dirs.iter().any(|s| s.trim() == ".env")
        && (rust_build.is_some() || crate::services::app_process::owned_service_name(domain).is_some()
            || Path::new(&format!("{site_dir}/.env")).is_file());
    let requested_shared_count = shared_dirs.len();
    let shared_dirs_owned: Vec<&str> = if use_site_root_env {
        shared_dirs
            .iter()
            .copied()
            .filter(|s| s.trim() != ".env")
            .collect()
    } else {
        shared_dirs.to_vec()
    };
    let shared_dirs = shared_dirs_owned.as_slice();
    let linked = PinnedDir::open(Path::new(&staging))
        .map_err(|e| format!("Cannot open the new release: {e}"))
        .and_then(|release| link_shared(&release, &shared_root, &shared_dir, shared_dirs))
        .and_then(|()| {
            releases
                .entry(&release_id)
                .and_then(|to| std::fs::rename(&staging, to))
                .map_err(|e| format!("Failed to place release {release_id}: {e}"))
        });
    if let Err(e) = linked {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }
    let release = releases
        .child(&release_id, false)
        .map_err(|e| format!("Cannot open release {release_id}: {e}"))?;
    if use_site_root_env {
        link_site_root_env(domain, &site_dir, &release)?;
    }
    output_buf.push_str(&format!("==> Linked {} shared paths\n", requested_shared_count));

    // Copy shared items from previous release if this is the first deploy
    copy_from_previous(&site, &releases, &shared_root, shared_dirs).await?;

    // Run deploy script inside the release directory
    if let Some(script) = deploy_script {
        if !script.trim().is_empty() {
            output_buf.push_str("==> Running deploy script\n");
            output_buf.push_str(script_banner(script_as_root));

            let script_path = Path::new(&release_dir).join(script.trim_start_matches('/'));

            // Validate script is within release dir
            if let (Ok(canon_release), Ok(canon_script)) = (
                Path::new(&release_dir).canonicalize(),
                script_path.canonicalize(),
            ) {
                if !canon_script.starts_with(&canon_release) {
                    let _ = releases.remove(&release_id);
                    return Err("Deploy script must be within the release directory".into());
                }

                // The script writes into the release (`vendor/`, build output),
                // so its user needs the tree before it runs, not only after.
                if !script_as_root
                    && let Err(e) = hand_tree_to_web_user(&release.proc_path().to_string_lossy(), &site_dir).await
                {
                    let _ = releases.remove(&release_id);
                    return Err(format!("Could not hand the release to the site's user: {e}"));
                }

                let script_out = tokio::time::timeout(
                    std::time::Duration::from_secs(300),
                    script_shell(&site_dir, script_as_root)?
                        .arg(canon_script.to_string_lossy().as_ref())
                        .current_dir(&release_dir)
                        .env("HOME", &release_dir)
                        .env("NODE_ENV", "production")
                        .env("RELEASE_DIR", &release_dir)
                        .env("SHARED_DIR", &shared_dir)
                        .output(),
                )
                .await
                .map_err(|_| "Deploy script timed out (5 min)".to_string())?
                .map_err(|e| format!("Failed to run deploy script: {e}"))?;

                let out = format!(
                    "{}{}",
                    String::from_utf8_lossy(&script_out.stdout),
                    String::from_utf8_lossy(&script_out.stderr),
                );
                output_buf.push_str(&out);

                if !script_out.status.success() {
                    output_buf.push_str("\n==> Deploy script failed, removing release\n");
                    let _ = releases.remove(&release_id);
                    return Ok(DeployResult {
                        success: false,
                        output: output_buf,
                        commit_hash,
                        duration_ms: start.elapsed().as_millis() as u64,
                    });
                }
            } else {
                output_buf.push_str("==> Deploy script not found, skipping\n");
            }
        }
    }

    let prev_current = current_release_target(&site);
    if rust_build.is_some() {
        if prev_current.is_none() && shared_dirs.contains(&"storage") {
            adopt_flat_storage(&site, &shared_root)
                .map_err(|e| format!("Cannot adopt flat storage into shared storage: {e}"))?;
        }
        // A failed handoff must never make an unprepared release live.
        hand_tree_to_web_user(&shared_root.proc_path().to_string_lossy(), &site_dir).await?;
        hand_tree_to_web_user(&release.proc_path().to_string_lossy(), &site_dir).await?;
    }
    // Atomic symlink swap: ln -sfn (create temp link then rename for atomicity)
    swap_current(&site, &release_dir, &release_id)?;
    output_buf.push_str(&format!("==> Activated release {release_id}\n"));

    // Native Rust is reverse-proxied; leave any original public directory alone.
    if rust_build.is_none() {
        // Create compatibility symlink: /var/www/{domain}/public → current/public
        // This makes atomic deploys transparent to nginx (which serves from /var/www/{domain}/public)
        let public_link = site.entry("public").map_err(|e| e.to_string())?;
        let public_target = format!("{site_dir}/current/public");
        if Path::new(&public_target).exists() {
            // Remove existing public dir/symlink if it's not already the right symlink
            let needs_update = std::fs::read_link(&public_link)
                .map(|t| t != Path::new(&public_target))
                .unwrap_or(true);
            if needs_update {
                if std::fs::symlink_metadata(&public_link).is_ok_and(|m| m.is_dir()) {
                    // First atomic deploy: existing public/ is a real directory — move to shared as backup
                    let backup_dir = shared_root
                        .entry("_pre_atomic_public_backup")
                        .map_err(|e| format!("Cannot place the public/ backup: {e}"))?;
                    std::fs::rename(&public_link, &backup_dir)
                        .map_err(|e| format!("Could not move the existing public/ aside: {e}"))?;
                    output_buf.push_str("==> Migrated existing public/ to shared/_pre_atomic_public_backup\n");
                } else {
                    if let Err(e) = std::fs::remove_file(&public_link)
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(format!("Could not replace the public link: {e}"));
                    }
                }
                std::os::unix::fs::symlink(&public_target, &public_link)
                    .map_err(|e| format!("Could not link public to the new release: {e}"))?;
                output_buf.push_str("==> Created public → current/public symlink\n");
            }
        } else {
            // Static and PHP sites are served from `public/`. A release without one
            // leaves the placeholder page in place (first deploy) or the link from an
            // earlier release pointing at nothing; either way the deploy would read
            // as clean over a site that does not show what was deployed. The
            // non-atomic path says the same.
            let meta = std::fs::symlink_metadata(&public_link);
            if meta.as_ref().is_ok_and(|m| m.is_dir()) && panel_owned(&public_link) {
                output_buf.push_str(
                    "==> NOTE: this repository has no public/ directory, and static and PHP sites \
                     are served from one, so visitors still get the placeholder page. Move the \
                     site's files under public/, or use a runtime that proxies to a process.\n",
                );
            } else if meta.is_ok_and(|m| m.file_type().is_symlink()) {
                output_buf.push_str(
                    "==> NOTE: this release has no public/ directory, and static and PHP sites \
                     are served from one, so the site's document root now points at nothing. \
                     Move the site's files under public/.\n",
                );
            }
        }

        // Ensure correct ownership. Same split as the non-atomic path: this release
        // has always been handed to www-data wholesale, which is why `list_releases`
        // could never read its commit hash back without an ownership exception — and
        // why an exception was there to be lifted at all.
        hand_tree_to_web_user(&release.proc_path().to_string_lossy(), &site_dir).await?;
    }

    let restore = |output: &mut String| {
        if rust_build.is_some() && prev_current.is_none() {
            restore_flat_site(&site, domain, &release_dir, output);
        } else {
            rollback_failed_activation(&site, domain, prev_current.as_deref(), output);
        }
    };
    let restarted = crate::services::app_process::restart_app_service(domain);
    let restarted = match restarted {
        Ok(false) if rust_build.is_some() => Err("Managed Rust app unavailable".to_owned()),
        result => result,
    };
    match restarted {
        Ok(true) => output_buf.push_str("==> Restarted app service\n"),
        Ok(false) => {}
        Err(e) => {
            output_buf.push_str(&format!("==> Warning: failed to restart app service: {e}\n"));
            restore(&mut output_buf);
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    }

    match crate::services::site_workers::restart_deploy_workers(domain) {
        Ok(0) => {}
        Ok(n) => output_buf.push_str(&format!("==> Restarted {n} worker process(es)\n")),
        Err(e) => {
            output_buf.push_str(&format!("==> Warning: failed to restart workers: {e}\n"));
            restore(&mut output_buf);
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    }

    // Clean up old releases only after activation and restarts succeed.
    for old in expired_releases_excluding(&releases, keep_releases, &[&release_id]) {
        output_buf.push_str(&format!("==> Removing old release {old}\n"));
        let _ = releases.remove(&old);
    }

    output_buf.push_str("==> Zero-downtime deploy complete\n");

    Ok(DeployResult {
        success: true,
        output: output_buf,
        commit_hash,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

/// List releases for a site, ordered newest first.
pub fn list_releases(domain: &str) -> Result<Vec<ReleaseInfo>, String> {
    let releases_dir = format!("{WEBROOT}/{domain}/releases");
    let current_link = format!("{WEBROOT}/{domain}/current");

    let active = std::fs::read_link(&current_link)
        .ok()
        .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()));

    match std::fs::symlink_metadata(&releases_dir) {
        Err(_) => return Ok(Vec::new()),
        Ok(m) if !m.is_dir() => return Err("`releases` is not a directory".into()),
        Ok(_) => {}
    }

    let mut releases: Vec<ReleaseInfo> = std::fs::read_dir(&releases_dir)
        .map_err(|e| format!("Failed to read releases: {e}"))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let is_active = active.as_deref() == Some(&name);
            let created = e.metadata().ok().and_then(|m| m.created().ok())
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
                .unwrap_or_default();

            // Get commit hash from release. This answered None on every atomic
            // release for as long as the feature existed, because the release
            // had been handed to www-data; it now reads back because `.git`
            // stays root's. A release still owned by www-data — one written by
            // a version before this — is left answering None rather than
            // adopted, for the reason `discard_repo_we_do_not_own` gives.
            let git_dir = format!("{}/{}", e.path().display(), ".git");
            let commit = if Path::new(&git_dir).exists() {
                crate::safe_cmd::safe_command_sync("git")
                    .args(GIT_NO_EXEC)
                    .args(["-C", &e.path().to_string_lossy(), "rev-parse", "--short", "HEAD"])
                    .output()
                    .ok()
                    .and_then(|o| if o.status.success() {
                        Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
                    } else { None })
            } else {
                read_release_metadata_commit(&e.path())
            };

            ReleaseInfo { id: name, active: is_active, commit_hash: commit, created_at: created }
        })
        .collect();

    releases.sort_by(|a, b| b.id.cmp(&a.id)); // newest first
    Ok(releases)
}

pub struct ReleaseInfo {
    pub id: String,
    pub active: bool,
    pub commit_hash: Option<String>,
    pub created_at: String,
}

/// Validate a release archive's entry listing (`tar -tzf`) and verbose listing
/// (`tar -tvzf`) before extracting anything to disk.
///
/// Rejects absolute paths, `..` traversal, hardlinks (`h`), devices/FIFOs,
/// and symlinks whose relative target escapes the release root.
pub fn validate_tar_entries(names: &str, verbose: &str) -> Result<(), String> {
    for raw in names.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with('/') {
            return Err(format!("Archive contains absolute path: {line}"));
        }
        if line.contains('\0') {
            return Err("Archive contains NUL byte in entry name".into());
        }
        for seg in line.split('/') {
            if seg == ".." {
                return Err(format!("Archive contains parent traversal: {line}"));
            }
        }
    }

    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;
    for raw in verbose.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        entry_count += 1;
        if entry_count > MAX_RELEASE_EXTRACTED_FILES {
            return Err(format!(
                "Archive exceeds maximum entry count ({MAX_RELEASE_EXTRACTED_FILES})"
            ));
        }
        let kind = line.chars().next().unwrap_or('?');
        match kind {
            '-' => {
                if let Some(size_tok) = line.split_whitespace().nth(2)
                    && let Ok(sz) = size_tok.parse::<u64>()
                {
                    total_bytes = total_bytes.saturating_add(sz);
                    if total_bytes > MAX_RELEASE_EXTRACTED_BYTES {
                        return Err(format!(
                            "Archive exceeds maximum extracted size ({} MiB)",
                            MAX_RELEASE_EXTRACTED_BYTES / (1024 * 1024)
                        ));
                    }
                }
            }
            'd' => {}
            'l' => {
                let Some((left, target)) = line.rsplit_once(" -> ") else {
                    return Err("Archive contains malformed symlink entry".into());
                };
                if target.starts_with('/') {
                    return Err(format!("Archive contains absolute symlink target: {target}"));
                }
                // Extract entry path from the last whitespace-separated token before ` -> `.
                // Paths with spaces are still bounded conservatively because depth starts
                // at the directory depth of the link's parent.
                let link_path = left.split_whitespace().last().unwrap_or("");
                if !symlink_stays_inside_root(link_path, target) {
                    return Err(format!("Archive symlink escapes release directory: {link_path} -> {target}"));
                }
            }
            'h' => return Err("Archive must not contain hardlinks".into()),
            _ => return Err(format!("Archive contains unsupported entry type '{kind}'")),
        }
    }
    Ok(())
}

/// Check lexically whether a symlink at `link_path` pointing to relative `target`
/// remains inside the archive root.
fn symlink_stays_inside_root(link_path: &str, target: &str) -> bool {
    if target.is_empty() || target.starts_with('/') {
        return false;
    }
    let mut depth: isize = 0;
    let link_norm = link_path.trim_start_matches("./").trim_end_matches('/');
    let parent_segs: Vec<&str> = link_norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    // Parent directory of the link itself (all segments except the filename).
    for seg in parent_segs.iter().take(parent_segs.len().saturating_sub(1)) {
        if *seg == ".." {
            return false;
        }
        depth += 1;
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => depth += 1,
        }
    }
    true
}

/// Recursively sanitize an extracted release directory: strip setuid/setgid bits,
/// refuse special files, and re-verify every symlink stays inside `root`.
fn sanitize_extracted_tree(root: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("Cannot canonicalize staging dir: {e}"))?;
    let mut stack = vec![root.to_path_buf()];
    let mut file_count: usize = 0;
    let mut total_bytes: u64 = 0;
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("Failed to scan {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Directory scan error: {e}"))?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("Stat {}: {e}", path.display()))?;
            file_count += 1;
            if file_count > MAX_RELEASE_EXTRACTED_FILES {
                return Err(format!(
                    "Extracted archive exceeds maximum entry count ({MAX_RELEASE_EXTRACTED_FILES})"
                ));
            }
            let ft = meta.file_type();
            if ft.is_dir() {
                let mode = meta.permissions().mode();
                if mode & 0o6000 != 0 {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode & 0o0777))
                        .map_err(|e| format!("Chmod {}: {e}", path.display()))?;
                }
                stack.push(path);
            } else if ft.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                if total_bytes > MAX_RELEASE_EXTRACTED_BYTES {
                    return Err(format!(
                        "Extracted archive exceeds maximum size ({} MiB)",
                        MAX_RELEASE_EXTRACTED_BYTES / (1024 * 1024)
                    ));
                }
                let mode = meta.permissions().mode();
                if mode & 0o6000 != 0 {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode & 0o0777))
                        .map_err(|e| format!("Chmod {}: {e}", path.display()))?;
                }
            } else if ft.is_symlink() {
                let target = std::fs::read_link(&path)
                    .map_err(|e| format!("Readlink {}: {e}", path.display()))?;
                let rel = path.strip_prefix(root).unwrap_or(&path);
                let target_str = target.to_string_lossy();
                if target.is_absolute() || !symlink_stays_inside_root(&rel.to_string_lossy(), &target_str) {
                    return Err(format!("Extracted symlink escapes release: {} -> {target_str}", rel.display()));
                }
                if let Ok(resolved) = path.canonicalize() {
                    if !resolved.starts_with(&canon_root) {
                        return Err(format!("Extracted symlink resolves outside release: {}", rel.display()));
                    }
                }
            } else if ft.is_block_device() || ft.is_char_device() || ft.is_fifo() || ft.is_socket() {
                return Err(format!("Extracted archive contains disallowed special file: {}", path.display()));
            }
        }
    }
    Ok(())
}

/// Deploy a prebuilt `.tar.gz` release archive directly onto a site without Docker
/// or on-host compilation, using atomic `releases/<id>` + `current` symlink swap.
///
/// Designed for compiled binaries (e.g. Laravel Rust / Axum) as well as static or
/// prebuilt Node/PHP bundles:
///   1. Validates archive entries (no traversal, hardlinks, devices, or escaping symlinks).
///   2. Unpacks into a root-owned staging dir and moves to `/var/www/{domain}/releases/{id}`.
///   3. Links `/var/www/{domain}/.env` and shared directories (`storage`, etc.).
///   4. For `rust` sites, verifies the configured binary exists as a regular file and sets 0755.
///   5. Optionally runs `./<binary> migrate --force` as the site user before activating.
///   6. Atomically swaps `current`, updates `public` link when present, prunes old releases,
///      and restarts `dockpanel-app-{domain}`.
pub async fn deploy_release_archive(
    domain: &str,
    archive_path: &Path,
    commit_label: Option<&str>,
    keep_releases: u32,
    shared_dirs: &[&str],
    app_command: Option<&str>,
    runtime: &str,
    run_migrate: bool,
) -> Result<DeployResult, String> {
    let start = Instant::now();
    let site_dir = format!("{WEBROOT}/{domain}");
    let releases_dir = format!("{site_dir}/releases");
    let shared_dir = format!("{site_dir}/shared");

    let site = PinnedDir::open(Path::new(&site_dir))
        .map_err(|e| format!("Cannot open {site_dir}: {e}"))?;
    let releases = site
        .child("releases", true)
        .map_err(|e| not_a_directory("releases", e))?;
    let shared_root = site
        .child("shared", true)
        .map_err(|e| not_a_directory("shared", e))?;

    let release_id = next_release_id(&releases);
    let release_dir = format!("{releases_dir}/{release_id}");
    let mut output_buf = String::new();
    output_buf.push_str(&format!("==> Creating uploaded release {release_id}\n"));
    if let Some(c) = commit_label.filter(|s| !s.is_empty()) {
        output_buf.push_str(&format!("==> Version/commit: {c}\n"));
    }

    // 1. Validate archive contents before extracting.
    let archive_str = archive_path.to_string_lossy().to_string();
    let list_names = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        safe_command("tar")
            .args(["-tzf", &archive_str])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "Timed out inspecting archive".to_string())?
    .map_err(|e| format!("Failed to inspect archive: {e}"))?;
    if !list_names.status.success() {
        return Err(format!(
            "Invalid .tar.gz archive: {}",
            String::from_utf8_lossy(&list_names.stderr).trim()
        ));
    }

    let list_verbose = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        safe_command("tar")
            .args(["-tvzf", &archive_str])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "Timed out validating archive entries".to_string())?
    .map_err(|e| format!("Failed to validate archive entries: {e}"))?;
    if !list_verbose.status.success() {
        return Err(format!(
            "Invalid .tar.gz archive: {}",
            String::from_utf8_lossy(&list_verbose.stderr).trim()
        ));
    }

    validate_tar_entries(
        &String::from_utf8_lossy(&list_names.stdout),
        &String::from_utf8_lossy(&list_verbose.stdout),
    )?;

    // 2. Unpack into root-owned staging dir beside the site.
    let staging = format!("{WEBROOT}/.{domain}.release-staging-{release_id}");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging)
        .map_err(|e| format!("Failed to create staging dir: {e}"))?;

    let extract = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        safe_command("tar")
            .args([
                "-xzf",
                &archive_str,
                "-C",
                &staging,
                "--no-same-owner",
                "--no-same-permissions",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| {
        let _ = std::fs::remove_dir_all(&staging);
        "Archive extraction timed out".to_string()
    })?
    .map_err(|e| {
        let _ = std::fs::remove_dir_all(&staging);
        format!("Archive extraction failed: {e}")
    })?;
    if !extract.status.success() {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(format!(
            "Archive extraction failed: {}",
            String::from_utf8_lossy(&extract.stderr).trim()
        ));
    }

    if let Err(e) = sanitize_extracted_tree(Path::new(&staging)) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }

    // 3. Verify configured Rust binary exists as a regular file and mark executable.
    let rust_bin_rel = if runtime == "rust" {
        if let Some(cmd) = app_command.filter(|c| !c.trim().is_empty()) {
            let rel = match crate::services::command_filter::rust_binary_relpath(cmd) {
                Ok(r) => r,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(e);
                }
            };
            if let Err(e) = verify_and_chmod_staged_binary(Path::new(&staging), &rel) {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(e);
            }
            output_buf.push_str(&format!("==> Verified binary ./{rel} (0755)\n"));
            Some(rel)
        } else {
            None
        }
    } else {
        None
    };

    // 4. Move staged release into releases/{release_id} and link shared paths.
    let filtered_shared: Vec<&str> = shared_dirs
        .iter()
        .copied()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".env")
        .collect();

    let moved = PinnedDir::open(Path::new(&staging))
        .map_err(|e| format!("Cannot open staged release: {e}"))
        .and_then(|rel_dir| link_shared(&rel_dir, &shared_root, &shared_dir, &filtered_shared))
        .and_then(|()| {
            releases
                .entry(&release_id)
                .and_then(|to| std::fs::rename(&staging, to))
                .map_err(|e| format!("Failed to place release {release_id}: {e}"))
        });
    if let Err(e) = moved {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }
    let release = releases
        .child(&release_id, false)
        .map_err(|e| format!("Cannot open release {release_id}: {e}"))?;

    // Link site root `.env` so DockPanel's Env Editor and the release share one file.
    let env_file = link_site_root_env(domain, &site_dir, &release)?;

    // Copy existing shared content from previous release or initial flat site dir.
    copy_from_previous(&site, &releases, &shared_root, &filtered_shared).await?;
    seed_flat_storage(&site, &shared_root, &filtered_shared).await?;
    output_buf.push_str(&format!(
        "==> Linked .env and {} shared path(s)\n",
        filtered_shared.len()
    ));

    // Hand release & shared tree to the site user before optional migration.
    hand_tree_to_web_user(&release.proc_path().to_string_lossy(), &site_dir).await?;
    hand_tree_to_web_user(&shared_root.proc_path().to_string_lossy(), &site_dir).await?;

    // 5. Optional pre-activation migration (`./<binary> migrate --force`) for Rust sites.
    if run_migrate && runtime == "rust" {
        let Some(ref rel) = rust_bin_rel else {
            let _ = releases.remove(&release_id);
            return Err("Cannot run migrations: site has no configured Rust app_command".into());
        };
        output_buf.push_str(&format!("==> Running ./{rel} migrate --force\n"));
        let mut cmd = site_command(&site_dir, "/usr/local/bin/dockpanel-agent")
            .map_err(|e| format!("Cannot launch migration as site user: {e}"))?;
        cmd.args([
            crate::services::env_exec::FLAG,
            &env_file,
            "--",
            &format!("./{rel}"),
            "migrate",
            "--force",
        ])
        .current_dir(&release_dir)
        .kill_on_drop(true);
        let mig_out = tokio::time::timeout(std::time::Duration::from_secs(180), cmd.output())
            .await
            .map_err(|_| {
                let _ = releases.remove(&release_id);
                "Pre-activation migration timed out (180s); release aborted".to_string()
            })?
            .map_err(|e| {
                let _ = releases.remove(&release_id);
                format!("Failed to run migration: {e}")
            })?;
        output_buf.push_str(&String::from_utf8_lossy(&mig_out.stdout));
        output_buf.push_str(&String::from_utf8_lossy(&mig_out.stderr));
        if !mig_out.status.success() {
            output_buf.push_str("\n==> Migration failed; keeping previous release active\n");
            let _ = releases.remove(&release_id);
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash: commit_label.map(String::from),
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    }

    // Record release metadata atomically without following symlinks.
    if let Err(e) = write_release_metadata_atomic(&release, commit_label, &release_id) {
        let _ = releases.remove(&release_id);
        return Err(e);
    }

    // 6. Atomically activate release, update `public` compatibility link, restart & then prune.
    let prev_current = current_release_target(&site);
    swap_current(&site, &release_dir, &release_id)?;
    output_buf.push_str(&format!("==> Activated release {release_id}\n"));

    let public_link = site.entry("public").map_err(|e| e.to_string())?;
    let public_target = format!("{site_dir}/current/public");
    if Path::new(&public_target).exists() {
        let needs_update = std::fs::read_link(&public_link)
            .map(|t| t != Path::new(&public_target))
            .unwrap_or(true);
        if needs_update {
            if std::fs::symlink_metadata(&public_link).is_ok_and(|m| m.is_dir()) {
                let backup_dir = shared_root
                    .entry("_pre_atomic_public_backup")
                    .map_err(|e| format!("Cannot place the public/ backup: {e}"))?;
                let _ = std::fs::remove_dir_all(&backup_dir);
                std::fs::rename(&public_link, &backup_dir)
                    .map_err(|e| format!("Could not move existing public/ aside: {e}"))?;
            } else if let Err(e) = std::fs::remove_file(&public_link)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(format!("Could not replace public link: {e}"));
            }
            std::os::unix::fs::symlink(&public_target, &public_link)
                .map_err(|e| format!("Could not link public to release: {e}"))?;
        }
    }

    match crate::services::app_process::restart_app_service(domain) {
        Ok(true) => output_buf.push_str("==> Restarted app service\n"),
        Ok(false) => {}
        Err(e) => {
            output_buf.push_str(&format!("==> Warning: failed to restart app service: {e}\n"));
            rollback_failed_activation(&site, domain, prev_current.as_deref(), &mut output_buf);
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash: commit_label.map(String::from),
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    }

    match crate::services::site_workers::restart_deploy_workers(domain) {
        Ok(0) => {}
        Ok(n) => output_buf.push_str(&format!("==> Restarted {n} worker process(es)\n")),
        Err(e) => {
            output_buf.push_str(&format!("==> Warning: failed to restart workers: {e}\n"));
            rollback_failed_activation(&site, domain, prev_current.as_deref(), &mut output_buf);
            return Ok(DeployResult {
                success: false,
                output: output_buf,
                commit_hash: commit_label.map(String::from),
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    }

    // Prune old releases only after activation and restarts succeed.
    for old in expired_releases_excluding(&releases, keep_releases, &[&release_id]) {
        output_buf.push_str(&format!("==> Removing old release {old}\n"));
        let _ = releases.remove(&old);
    }

    output_buf.push_str("==> Release upload deploy complete\n");
    Ok(DeployResult {
        success: true,
        output: output_buf,
        commit_hash: commit_label.map(String::from),
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

/// Activate (rollback to) a specific release by updating the current symlink.
pub fn activate_release(domain: &str, release_id: &str) -> Result<(), String> {
    // Validate release_id format (timestamp only, no path traversal)
    if !is_release_id(release_id) {
        return Err("Invalid release ID".into());
    }

    let site_dir = format!("{WEBROOT}/{domain}");
    let site = PinnedDir::open(Path::new(&site_dir))
        .map_err(|e| format!("Cannot open {site_dir}: {e}"))?;
    site.child("releases", false)
        .and_then(|releases| releases.child(release_id, false))
        .map_err(|_| format!("Release {release_id} not found"))?;

    let prev_current = current_release_target(&site);
    swap_current(&site, &format!("{site_dir}/releases/{release_id}"), release_id)?;
    if let Err(e) = crate::services::app_process::restart_app_service(domain) {
        let mut note = String::new();
        rollback_failed_activation(&site, domain, prev_current.as_deref(), &mut note);
        return Err(format!(
            "Release {release_id} activation failed to restart app service: {e}{}",
            if prev_current.is_some() { " (previous release restored)" } else { "" }
        ));
    }
    if let Err(e) = crate::services::site_workers::restart_deploy_workers(domain) {
        let mut note = String::new();
        rollback_failed_activation(&site, domain, prev_current.as_deref(), &mut note);
        return Err(format!(
            "Release {release_id} activation failed to restart workers: {e}{}",
            if prev_current.is_some() { " (previous release restored)" } else { "" }
        ));
    }
    Ok(())
}

/// Generate an SSH deploy key pair for a site.
pub fn generate_deploy_key(domain: &str) -> Result<(String, String), String> {
    std::fs::create_dir_all(DEPLOY_KEYS_DIR)
        .map_err(|e| format!("Failed to create keys dir: {e}"))?;

    let key_path = format!("{DEPLOY_KEYS_DIR}/{domain}");
    let pub_path = format!("{key_path}.pub");

    // Remove existing keys
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_file(&pub_path);

    // Generate key
    let output = safe_command_sync("ssh-keygen")
        .args([
            "-t", "ed25519",
            "-f", &key_path,
            "-N", "",
            "-C", &format!("dockpanel-deploy@{domain}"),
        ])
        .output()
        .map_err(|e| format!("ssh-keygen failed: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("ssh-keygen failed: {stderr}"));
    }

    // Set permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to restrict the deploy key to its owner: {e}"))?;
    }

    let public_key = std::fs::read_to_string(&pub_path)
        .map_err(|e| format!("Failed to read public key: {e}"))?
        .trim()
        .to_string();

    Ok((public_key, key_path))
}

#[cfg(test)]
mod first_deploy_tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join("dockpanel-first-deploy-tests").join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn write(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent");
        }
        std::fs::write(path, body).expect("write");
    }

    /// The filler page must be recognised through the SAME helper that writes
    /// it, and an operator's own file must not be.
    #[test]
    fn only_the_panels_own_page_is_adoptable() {
        let root = scratch("ownership");

        let ours = root.join("public/index.html");
        write(&ours, &crate::services::nginx::placeholder_page("example.test"));
        assert!(panel_owned(&ours), "the page the panel writes must read as the panel's");
        assert!(panel_owned(&root.join("public")), "a directory of only filler is adoptable");

        let theirs = root.join("public/about.html");
        write(&theirs, "<h1>my real page</h1>");
        assert!(!panel_owned(&theirs), "an operator's file is never the panel's");
        assert!(
            !panel_owned(&root.join("public")),
            "one foreign file makes the whole directory foreign"
        );
    }

    /// A site directory as `put_site` leaves it is fully adoptable, in BOTH
    /// document-root layouts; anything else is named rather than deleted.
    #[test]
    fn a_freshly_created_site_is_adoptable_and_a_real_one_is_not() {
        for layout in ["public/index.html", "index.html"] {
            let root = scratch(&format!("fresh-{}", layout.replace('/', "-")));
            write(&root.join(layout), &crate::services::nginx::placeholder_page("example.test"));
            assert!(
                foreign_entries(root.to_str().unwrap()).is_empty(),
                "a site the panel just created must be clonable into ({layout})"
            );
        }

        let root = scratch("occupied");
        write(&root.join("public/index.html"), &crate::services::nginx::placeholder_page("example.test"));
        write(&root.join("wp-config.php"), "<?php // a real site");
        let foreign = foreign_entries(root.to_str().unwrap());
        assert_eq!(foreign, vec!["wp-config.php".to_string()],
            "a real site must be refused, and named");
    }

    /// The merge replaces what the clone supplies and LEAVES what it does not —
    /// the property that keeps a document root present when a repository has no
    /// `public/`.
    #[test]
    fn merge_replaces_what_it_supplies_and_keeps_what_it_does_not() {
        let base = scratch("merge");
        let site = base.join("site");
        let staged = base.join("staged");

        write(&site.join("public/index.html"), &crate::services::nginx::placeholder_page("example.test"));
        write(&staged.join("index.php"), "<?php echo 'app';");
        write(&staged.join(".git/HEAD"), "ref: refs/heads/main\n");

        let moved = merge_into(&staged, &site).expect("merge");
        assert!(moved.contains(&"index.php".to_string()));
        assert!(moved.contains(&".git".to_string()), "the repository itself must move too");
        assert!(site.join("index.php").is_file(), "the repository's files land in the site");
        assert!(
            site.join("public/index.html").is_file(),
            "an untouched document root must survive, or nginx serves nothing"
        );
    }

    /// The premise, EXECUTED rather than asserted: real git really does refuse
    /// the destination `put_site` leaves behind. If this ever stops being true
    /// the whole staging dance is unnecessary, and this test says so.
    #[test]
    fn git_refuses_the_destination_a_new_site_leaves_behind() {
        let base = scratch("git-premise");
        let origin = base.join("origin");
        std::fs::create_dir_all(&origin).unwrap();

        let git = |args: &[&str], cwd: &Path| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(cwd)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .output()
                .expect("git must be installed for this test to mean anything")
        };
        git(&["init", "-q", "-b", "main", "."], &origin);
        write(&origin.join("index.php"), "<?php");
        git(&["add", "-A"], &origin);
        git(&["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"], &origin);

        for layout in ["public/index.html", "index.html"] {
            let dest = base.join(format!("dest-{}", layout.replace('/', "-")));
            write(&dest.join(layout), &crate::services::nginx::placeholder_page("example.test"));

            let out = git(
                &["clone", "-q", origin.to_str().unwrap(), dest.to_str().unwrap()],
                &base,
            );
            assert!(
                !out.status.success(),
                "git cloned into a populated web root ({layout}) — the staging path is now dead code"
            );
            let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
            assert!(
                stderr.contains("not an empty directory") || stderr.contains("already exists"),
                "unexpected git failure for {layout}: {stderr}"
            );
        }

        // ...and an empty destination is fine, so it really is the emptiness.
        let empty = base.join("dest-empty");
        std::fs::create_dir_all(&empty).unwrap();
        let out = git(&["clone", "-q", origin.to_str().unwrap(), empty.to_str().unwrap()], &base);
        assert!(out.status.success(), "an empty destination must still clone");
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::*;
    use std::path::PathBuf;

    /// Build a repository in the state v2.64.0/v2.64.1 left every git-deployed
    /// site in — owned by another uid — and return its path plus a payload
    /// planted in its config the way a compromised application would.
    ///
    /// The payload is `core.fsmonitor`, not a hook file: it needs no executable
    /// bit and no `hooks/` directory, which is what makes the escalation cheap.
    fn a_repo_owned_by_someone_else(name: &str) -> Option<(PathBuf, PathBuf)> {
        if !nix_is_root() {
            eprintln!("skipped: needs root to chown");
            return None;
        }
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .output()
                .expect("git must be installed")
        };
        git(&["init", "-q", "-b", "main", "."]);
        std::fs::write(dir.join("f.txt"), "x").unwrap();
        git(&["add", "-A"]);
        git(&["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]);

        let proof = dir.join("EXECUTED-AS-ROOT");
        let payload = format!(
            "[core]\n\tfsmonitor = \"/bin/sh -c 'id -u > {}'\"\n",
            proof.display()
        );
        let mut cfg = std::fs::read_to_string(dir.join(".git/config")).unwrap();
        cfg.push_str(&payload);
        std::fs::write(dir.join(".git/config"), cfg).unwrap();

        let chown = std::process::Command::new("chown")
            .args(["-R", "nobody", dir.to_str().unwrap()])
            .status()
            .expect("chown");
        if !chown.success() {
            eprintln!("skipped: chown unavailable");
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some((dir, proof))
    }

    /// EXECUTED, not asserted. Two halves, and the second is the control that
    /// proves the first can fail: git still refuses a repository owned by
    /// another user, and the command-scope `safe.directory` exception v2.64.1
    /// shipped really does lift that refusal and really does then run the
    /// application's own payload as root.
    ///
    /// If this control ever stops reproducing, the arm below it is measuring
    /// nothing and must be re-derived rather than trusted.
    #[test]
    fn the_exception_v2_64_1_shipped_really_did_run_the_sites_code_as_root() {
        let Some((dir, proof)) = a_repo_owned_by_someone_else("dockpanel-escalation-control")
        else {
            return;
        };
        let path = dir.to_str().unwrap().to_string();

        let bare = std::process::Command::new("git")
            .args(["-C", &path, "reset", "--hard", "HEAD"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            !bare.status.success(),
            "git accepted a repository owned by another user — the ownership guard this fix \
             relies on is gone, and `.git` being root's is no longer sufficient on its own"
        );
        assert!(!proof.exists(), "the guard refused the command and it ran anyway");

        // The exact shape v2.64.1 shipped at deploy.rs:177.
        let exploited = std::process::Command::new("git")
            .args([
                "-c",
                &format!("safe.directory={path}"),
                "-C",
                &path,
                "reset",
                "--hard",
                "HEAD",
            ])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            exploited.status.success(),
            "the v2.64.1 shape no longer runs at all, so this control proves nothing: {}",
            String::from_utf8_lossy(&exploited.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&proof).unwrap_or_default().trim(),
            "0",
            "the v2.64.1 shape did not execute the planted payload as root, so the arm below \
             is not measuring the defect it claims to"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `GIT_NO_EXEC` neutralises a planted payload **on its own**, with the
    /// ownership guard deliberately taken out of the picture.
    ///
    /// The repository here is root's, so git raises no ownership objection and
    /// the only thing standing between the payload and uid 0 is the suppression
    /// pair. Testing this against a foreign-owned repository would pass whether
    /// or not `GIT_NO_EXEC` does anything, because the guard would refuse the
    /// command first — green for the wrong reason, which is the failure mode
    /// this project keeps finding in its own arms.
    #[test]
    fn the_suppression_pair_neutralises_a_planted_payload_by_itself() {
        let dir = std::env::temp_dir().join("dockpanel-escalation-closed");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .output()
                .expect("git must be installed")
        };
        git(&["init", "-q", "-b", "main", "."]);
        std::fs::write(dir.join("f.txt"), "x").unwrap();
        git(&["add", "-A"]);
        git(&["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]);

        let proof = dir.join("EXECUTED");
        let mut cfg = std::fs::read_to_string(dir.join(".git/config")).unwrap();
        cfg.push_str(&format!(
            "[core]\n\tfsmonitor = \"/bin/sh -c 'id -u > {}'\"\n",
            proof.display()
        ));
        std::fs::write(dir.join(".git/config"), cfg).unwrap();
        let path = dir.to_str().unwrap().to_string();

        // Control: without the pair, this repository's own config runs.
        let _ = std::process::Command::new("git")
            .args(["-C", &path, "reset", "--hard", "HEAD"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            proof.exists(),
            "the planted payload did not fire even without the suppression pair, so this arm \
             cannot tell whether the pair does anything"
        );
        std::fs::remove_file(&proof).unwrap();

        // Shipped shape.
        let shipped = std::process::Command::new("git")
            .args(GIT_NO_EXEC)
            .args(["-C", &path, "reset", "--hard", "HEAD"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            shipped.status.success(),
            "the shipped invocation failed outright, so it proves nothing about the payload: {}",
            String::from_utf8_lossy(&shipped.stderr)
        );
        assert!(
            !proof.exists(),
            "the suppression pair did not stop the repository's own config executing as root"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A repository root does not own is discarded, not adopted.
    #[test]
    fn a_foreign_repository_is_discarded_rather_than_repaired() {
        let Some((dir, _proof)) = a_repo_owned_by_someone_else("dockpanel-escalation-discard")
        else {
            return;
        };
        let path = dir.to_str().unwrap().to_string();
        assert!(dir.join(".git").exists(), "fixture did not build a repository");
        assert!(
            !owned_by_root(&format!("{path}/.git")),
            "fixture failed to hand the repository to another uid"
        );

        let mut out = String::new();
        discard_repo_we_do_not_own(&path, &mut out);

        assert!(
            !dir.join(".git").exists(),
            "a repository owned by another user was kept; the next deploy would run git \
             against a tree that user controls"
        );
        assert!(
            out.contains("not owned by root"),
            "the discard was silent — the operator has no way to know a re-clone happened"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The split itself: after handing a tree over, `.git` is still root's and
    /// is unreadable to anyone else, and the site directory carries the setgid
    /// and sticky bits that stop the application replacing the repository.
    #[test]
    fn handing_the_tree_over_does_not_hand_over_the_repository() {
        if !nix_is_root() {
            eprintln!("skipped: needs root to chown");
            return;
        }
        let dir = std::env::temp_dir().join("dockpanel-tree-split");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join("public")).unwrap();
        std::fs::write(dir.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(dir.join("public/index.php"), "<?php\n").unwrap();

        let path = dir.to_str().unwrap().to_string();
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(hand_tree_to_web_user(&path, &path))
            .expect("handing the tree over");

        assert!(
            owned_by_root(&format!("{path}/.git")),
            "the repository was handed to the web user — this is the v2.64.0 defect"
        );
        assert!(
            owned_by_root(&format!("{path}/.git/config")),
            "the repository's config was handed to the web user, which is all the \
             escalation ever needed"
        );

        use std::os::unix::fs::PermissionsExt;
        let git_mode = std::fs::metadata(dir.join(".git")).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            git_mode & 0o077,
            0,
            "the repository is readable or writable beyond root (mode {git_mode:o})"
        );

        let site_mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(
            site_mode & 0o1000,
            0o1000,
            "the site directory is not sticky, so the application can unlink .git and leave \
             a repository of its own in its place (mode {:o})",
            site_mode & 0o7777
        );
        assert_eq!(
            site_mode & 0o2000,
            0o2000,
            "the site directory is not setgid, so files the application creates will not \
             carry the web group (mode {:o})",
            site_mode & 0o7777
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn nix_is_root() -> bool {
        std::process::Command::new("id").arg("-u").output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0").unwrap_or(false)
    }
}

#[cfg(all(test, unix))]
mod atomic_tree_tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(format!("dp-atomic-{}", uuid::Uuid::new_v4()));
        for sub in ["release", "shared", "outside/uploads"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        std::fs::write(d.join("outside/uploads/keep"), "victim").unwrap();
        d.canonicalize().unwrap()
    }

    fn pin(p: PathBuf) -> PinnedDir {
        PinnedDir::open(&p).unwrap()
    }

    fn link(top: &Path, shared: &[&str]) -> Result<(), String> {
        let shared_dir = top.join("shared").to_string_lossy().to_string();
        link_shared(&pin(top.join("release")), &pin(top.join("shared")), &shared_dir, shared)
    }

    #[test]
    fn flat_storage_stays_live_across_rollback_and_retry() {
        let top = scratch();
        std::fs::create_dir(top.join("storage")).unwrap();
        let flat = top.join("storage/data");
        std::fs::write(&flat, "before").unwrap();
        let site = pin(top.clone());
        let shared = pin(top.join("shared"));
        link(&top, &["storage"]).unwrap();
        adopt_flat_storage(&site, &shared).unwrap();
        let deployed = top.join("release/storage/data");
        assert_eq!(std::fs::read_to_string(&deployed).unwrap(), "before");
        std::fs::write(&flat, "after rollback").unwrap();
        adopt_flat_storage(&site, &shared).unwrap();
        assert_eq!(std::fs::read_to_string(&deployed).unwrap(), "after rollback");
        std::fs::write(deployed, "after retry").unwrap();
        assert_eq!(std::fs::read_to_string(flat).unwrap(), "after retry");
        std::fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn flat_storage_never_overwrites_existing_shared_data() {
        let top = scratch();
        std::fs::create_dir(top.join("storage")).unwrap();
        link(&top, &["storage"]).unwrap();
        let original = top.join("shared/storage/data");
        std::fs::write(&original, "kept").unwrap();
        assert!(adopt_flat_storage(&pin(top.clone()), &pin(top.join("shared"))).is_err());
        assert_eq!(std::fs::read_to_string(original).unwrap(), "kept");
        assert!(!top.join("storage").is_symlink());
        std::fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn a_link_in_the_repository_never_aims_sharing_elsewhere() {
        let top = scratch();
        symlink(top.join("outside"), top.join("release/wp-content")).unwrap();
        assert!(link(&top, &["wp-content/uploads"]).is_err());
        assert_eq!(std::fs::read_to_string(top.join("outside/uploads/keep")).unwrap(), "victim");
        std::fs::remove_dir_all(&top).ok();
    }

    #[test]
    fn a_link_inside_shared_is_refused() {
        let top = scratch();
        symlink(top.join("outside"), top.join("shared/wp-content")).unwrap();
        assert!(link(&top, &["wp-content/new"]).is_err());
        assert!(!top.join("outside/new").exists());
        std::fs::remove_dir_all(&top).ok();
    }

    #[test]
    fn an_ordinary_release_gets_its_shared_links() {
        let top = scratch();
        std::fs::create_dir_all(top.join("release/wp-content/uploads")).unwrap();
        link(&top, &["wp-content/uploads", ".env"]).unwrap();
        for s in ["wp-content/uploads", ".env"] {
            assert_eq!(std::fs::read_link(top.join("release").join(s)).unwrap(), top.join("shared").join(s));
        }
        assert!(top.join("shared/.env").is_file());
        std::fs::remove_dir_all(&top).ok();
    }

    #[test]
    fn a_linked_releases_directory_is_refused() {
        let top = scratch();
        symlink(top.join("outside"), top.join("releases")).unwrap();
        assert!(pin(top.clone()).child("releases", true).is_err());
        std::fs::remove_dir_all(&top).ok();
    }

    #[test]
    fn only_old_release_ids_expire() {
        let top = scratch();
        for n in ["20260101000000", "20260102000000", "20260103000000", "another-site"] {
            std::fs::create_dir_all(top.join("shared").join(n)).unwrap();
        }
        assert_eq!(expired_releases(&pin(top.join("shared")), 2), ["20260101000000"]);
        std::fs::remove_dir_all(&top).ok();
    }

    #[tokio::test]
    async fn the_first_copy_lands_in_shared_itself_and_follows_no_link() {
        let top = scratch();
        std::fs::create_dir_all(top.join("releases/1/data")).unwrap();
        std::fs::write(top.join("releases/1/data/f"), "kept").unwrap();
        std::fs::create_dir_all(top.join("shared/data")).unwrap();
        std::fs::create_dir_all(top.join("shared/wp-content/uploads")).unwrap();
        symlink(top.join("outside"), top.join("releases/1/wp-content")).unwrap();
        symlink(top.join("releases/1"), top.join("current")).unwrap();
        copy_from_previous(
            &pin(top.clone()),
            &pin(top.join("releases")),
            &pin(top.join("shared")),
            &["data", "wp-content/uploads"],
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read_to_string(top.join("shared/data/f")).unwrap(), "kept");
        assert!(!top.join("shared/wp-content/uploads/keep").exists());
        std::fs::remove_dir_all(&top).ok();
    }

    #[test]
    fn a_finding_through_a_link_is_not_acted_on() {
        let top = scratch();
        std::fs::create_dir_all(top.join("www/mine")).unwrap();
        std::fs::create_dir_all(top.join("www/theirs")).unwrap();
        std::fs::write(top.join("www/theirs/index.php"), "x").unwrap();
        symlink(top.join("www/theirs/index.php"), top.join("www/mine/shell.php")).unwrap();
        let apply = |p: &str| {
            crate::services::security::site_file(&top.join("www"), top.join(p).to_str().unwrap())
        };
        assert!(apply("www/mine/shell.php").is_err());
        assert!(apply("www/theirs/index.php").is_ok());
        std::fs::remove_dir_all(&top).ok();
    }

    #[test]
    fn release_tar_validator_accepts_clean_tree_and_rejects_escapes() {
        let ok_names = "./my-app\npublic/build/manifest.json\npublic/storage\n";
        let ok_verbose = "-rwxr-xr-x root/root 100 2026-12-17 21:00 ./my-app\n\
                          -rw-r--r-- root/root 50 2026-12-17 21:00 public/build/manifest.json\n\
                          lrwxrwxrwx root/root 0 2026-12-17 21:00 public/storage -> ../storage/app/public\n";
        assert!(validate_tar_entries(ok_names, ok_verbose).is_ok());

        // Absolute path
        assert!(validate_tar_entries("/etc/passwd\n", "-rw-r--r-- root/root 1 2026-12-17 21:00 /etc/passwd\n").is_err());
        // Parent traversal
        assert!(validate_tar_entries("../evil\n", "-rw-r--r-- root/root 1 2026-12-17 21:00 ../evil\n").is_err());
        // Escaping symlink
        assert!(validate_tar_entries(
            "public/escape\n",
            "lrwxrwxrwx root/root 0 2026-12-17 21:00 public/escape -> ../../etc/shadow\n"
        ).is_err());
        // Absolute symlink target
        assert!(validate_tar_entries(
            "escape\n",
            "lrwxrwxrwx root/root 0 2026-12-17 21:00 escape -> /etc/passwd\n"
        ).is_err());
        // Hardlink
        assert!(validate_tar_entries(
            "a\n",
            "hrw-r--r-- root/root 0 2026-12-17 21:00 a link to /etc/passwd\n"
        ).is_err());
        // Device node
        assert!(validate_tar_entries(
            "devnull\n",
            "crw-rw-rw- root/root 1,3 2026-12-17 21:00 devnull\n"
        ).is_err());
        // Oversized expanded archive
        let huge_line = format!("-rw-r--r-- root/root {} 2026-12-17 21:00 bomb\n", MAX_RELEASE_EXTRACTED_BYTES + 1);
        assert!(validate_tar_entries("bomb\n", &huge_line).is_err());
    }

    #[test]
    fn expired_releases_excluding_protects_active_or_rollback_target() {
        let top = scratch();
        for n in ["20260101000000", "20260102000000", "20260103000000"] {
            std::fs::create_dir_all(top.join("shared").join(n)).unwrap();
        }
        assert_eq!(
            expired_releases_excluding(&pin(top.join("shared")), 2, &["20260101000000"]),
            Vec::<String>::new()
        );
        assert_eq!(
            expired_releases_excluding(&pin(top.join("shared")), 2, &["20260103000000"]),
            vec!["20260101000000".to_string()]
        );
        std::fs::remove_dir_all(&top).ok();
    }

    #[test]
    fn verify_and_chmod_staged_binary_works_for_root_and_nested() {
        use std::os::unix::fs::PermissionsExt;
        let top = scratch();
        let staging = top.join("staging");
        std::fs::create_dir_all(staging.join("bin")).unwrap();
        std::fs::write(staging.join("app"), b"elf").unwrap();
        std::fs::write(staging.join("bin/app"), b"elf").unwrap();
        std::fs::set_permissions(staging.join("app"), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(staging.join("bin/app"), std::fs::Permissions::from_mode(0o644)).unwrap();
        verify_and_chmod_staged_binary(&staging, "app").unwrap();
        verify_and_chmod_staged_binary(&staging, "bin/app").unwrap();
        assert_eq!(std::fs::metadata(staging.join("app")).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(std::fs::metadata(staging.join("bin/app")).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(verify_and_chmod_staged_binary(&staging, "missing").is_err());
        std::fs::remove_dir_all(&top).ok();
    }

    #[test]
    fn write_release_metadata_replaces_symlink_without_following_it() {
        let top = scratch();
        let victim = top.join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        let rel = top.join("rel");
        std::fs::create_dir_all(&rel).unwrap();
        symlink(&victim, rel.join(RELEASE_META_FILE)).unwrap();
        write_release_metadata_atomic(&pin(rel.clone()), Some("abc123"), "20260101000000000").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(read_release_metadata_commit(&rel).as_deref(), Some("abc123"));
        std::fs::remove_dir_all(&top).ok();
    }
}
