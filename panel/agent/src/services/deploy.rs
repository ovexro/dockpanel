use std::path::Path;
use std::time::Instant;
use crate::safe_cmd::{safe_command, safe_command_sync, site_command};
use crate::services::files::PinnedDir;

const WEBROOT: &str = "/var/www";
const DEPLOY_KEYS_DIR: &str = "/etc/dockpanel/deploy-keys";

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

/// git on a site's repository: the repository from the store, the checkout in
/// the site folder.
fn repo_git(repo: &Path, site_dir: &str) -> tokio::process::Command {
    let mut cmd = safe_command("git");
    cmd.args(GIT_NO_EXEC)
        .arg(format!("--git-dir={}", repo.display()))
        .arg(format!("--work-tree={site_dir}"));
    // safe_command sets no kill_on_drop, so a timed-out (dropped) future would
    // otherwise leave `git fetch` running in the background, holding
    // index.lock against every later deploy attempt on this site.
    cmd.kill_on_drop(true);
    cmd
}

/// Run one git step, appending what it said. `Ok(false)` is git refusing.
async fn git_step(
    mut cmd: tokio::process::Command,
    what: &str,
    seconds: u64,
    output_buf: &mut String,
) -> Result<bool, String> {
    let out = tokio::time::timeout(std::time::Duration::from_secs(seconds), cmd.output())
        .await
        .map_err(|_| format!("git {what} timed out"))?
        .map_err(|e| format!("git {what} failed: {e}"))?;
    output_buf.push_str(&String::from_utf8_lossy(&out.stdout));
    output_buf.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok(out.status.success())
}

/// Hand a checkout to the site's user. The repository is elsewhere, so unlike a
/// release ([`hand_tree_to_web_user`]) nothing in the folder stays root's: an
/// account site is closed like any other, a shared one is an ordinary folder.
async fn hand_checkout(domain: &str, site_dir: &str) -> Result<(), String> {
    let _held = crate::services::site_user::hold(domain).await;
    let Some(user) = crate::services::site_user::of_path(Path::new(site_dir)) else {
        tracing::warn!("No user to hand {site_dir} to");
        return Ok(());
    };
    let owner = user.owner();
    let entries = std::fs::read_dir(site_dir).map_err(|e| format!("{site_dir}: {e}"))?;
    for entry in entries.flatten() {
        owner_step("chown", &["-R", &owner, &entry.path().to_string_lossy()]).await?;
    }
    if user.dedicated {
        crate::services::sftp_accounts::close_existing_account(domain).await?;
    } else {
        owner_step("chown", &[&owner, site_dir]).await?;
        owner_step("chmod", &["0755", site_dir]).await?;
    }
    crate::services::host_env::label_php_writable_dirs(site_dir).await;
    Ok(())
}

/// Clone or pull a git repository to the site's webroot.
///
/// `redeploy` says the panel has deployed this site successfully before. It is
/// what lets a checkout with no repository (a backup restored on another server)
/// be taken up again, where any other folder with files in it is refused.
pub async fn clone_or_pull(
    domain: &str,
    repo_url: &str,
    branch: &str,
    key_path: Option<&str>,
    redeploy: bool,
) -> Result<DeployResult, String> {
    let start = Instant::now();
    let site_dir = format!("{WEBROOT}/{domain}");
    let mut output_buf = String::new();
    let failed = |output: String, start: Instant| DeployResult {
        success: false,
        output,
        commit_hash: None,
        duration_ms: start.elapsed().as_millis() as u64,
    };

    // SSRF: this process is the one that actually dials `repo_url` (the panel's
    // own check at write time runs on a different host, at a different — often
    // much earlier — moment). See ssrf_guard's module docs.
    crate::services::ssrf_guard::validate_repo_url_not_internal(repo_url).await?;

    let env_ssh = match key_path {
        Some(k) => Some(ssh_command(k)?),
        None => None,
    };

    std::fs::create_dir_all(&site_dir).map_err(|e| format!("Failed to create site dir: {e}"))?;
    crate::services::site_repo::take_in(domain).await?;
    let repo = crate::services::site_repo::path(domain);
    let foreign = foreign_entries(&site_dir);
    // A folder holding only the panel's own page is a site nothing was deployed
    // to, whatever the store still has under its name.
    let clone_needed = foreign.is_empty() || !repo.join("HEAD").exists();
    let mut placed = false;

    if clone_needed {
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
        if !foreign.is_empty() && !redeploy {
            output_buf.push_str(&format!(
                "==> Refusing to deploy into {site_dir}: it already holds files the panel did \
                 not write ({}).\n    Move them aside, or turn on atomic deploys, which build \
                 each release in its own directory.\n",
                foreign.join(", ")
            ));
            return Ok(failed(output_buf, start));
        }

        // Stage beside the site, never inside it: nginx serves the site
        // directory and must never be able to see a half-finished checkout.
        let staging = format!("{WEBROOT}/.{domain}.deploy-staging");
        let _ = std::fs::remove_dir_all(&staging);
        crate::services::site_repo::ensure_store()?;
        let cloning = repo.with_extension("cloning");
        crate::services::site_repo::replace_dir(&cloning)
            .map_err(|e| format!("Could not clear {}: {e}", cloning.display()))?;

        let mut cmd = safe_command("git");
        cmd.args(GIT_NO_EXEC)
            .args(["clone", "--branch", branch, "--single-branch", "--depth", "50"])
            .arg(format!("--separate-git-dir={}", cloning.display()))
            .args([repo_url, &staging])
            .env("GIT_TERMINAL_PROMPT", "0");
        if let Some(ref ssh) = env_ssh {
            cmd.env("GIT_SSH_COMMAND", ssh);
        }
        cmd.kill_on_drop(true);
        let cloned = git_step(cmd, "clone", 300, &mut output_buf).await;
        if !matches!(cloned, Ok(true)) {
            let _ = std::fs::remove_dir_all(&staging);
            let _ = std::fs::remove_dir_all(&cloning);
            cloned?;
            return Ok(failed(output_buf, start));
        }

        // The clone left a `.git` file pointing at the repository.
        let ready = std::fs::remove_file(format!("{staging}/.git"))
            .and_then(|()| crate::services::site_repo::replace_dir(&repo))
            .and_then(|()| std::fs::rename(&cloning, &repo));
        if let Err(e) = ready {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(format!("Could not keep the repository: {e}"));
        }

        if foreign.is_empty() {
            let moved = match merge_into(Path::new(&staging), Path::new(&site_dir)) {
                Ok(m) => m,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(e);
                }
            };
            placed = true;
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
                    "==> NOTE: this repository has no public/ directory, and static and PHP \
                     sites are served from one, so visitors still get the placeholder page. \
                     Move the site's files under public/, or use a runtime that proxies to a \
                     process.\n",
                );
            }
        }
        let _ = std::fs::remove_dir_all(&staging);
    }

    if !placed {
        // The repository outlives a change of the configured URL, so follow it.
        let mut cmd = repo_git(&repo, &site_dir);
        cmd.args(["remote", "set-url", "origin", repo_url]);
        if !git_step(cmd, "remote", 30, &mut output_buf).await? {
            return Ok(failed(output_buf, start));
        }

        // A clone of one branch tracks only that one, so name where to put this
        // one: the configured branch may have changed since the clone.
        let tracking = format!("+refs/heads/{branch}:refs/remotes/origin/{branch}");
        let mut cmd = repo_git(&repo, &site_dir);
        cmd.args(["fetch", "origin", &tracking]).env("GIT_TERMINAL_PROMPT", "0");
        if let Some(ref ssh) = env_ssh {
            cmd.env("GIT_SSH_COMMAND", ssh);
        }
        if !git_step(cmd, "fetch", 120, &mut output_buf).await? {
            return Ok(failed(output_buf, start));
        }

        // Reset to the remote branch. A reset that fails must not report a
        // successful deploy over a tree still serving the previous release.
        let mut cmd = repo_git(&repo, &site_dir);
        cmd.args(["reset", "--hard", &format!("origin/{branch}")]);
        if !git_step(cmd, "reset", 300, &mut output_buf).await? {
            return Ok(failed(output_buf, start));
        }
    }

    hand_checkout(domain, &site_dir).await?;

    // Get current commit hash
    let hash = repo_git(&repo, &site_dir)
        .args(["rev-parse", "--short", "HEAD"])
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

/// The deploy script inside a freshly placed release. A configured script that
/// cannot be run is an error, never a step to skip: the release would go live
/// without its build.
fn release_script(release_dir: &Path, script: &str) -> Result<std::path::PathBuf, String> {
    let release = release_dir
        .canonicalize()
        .map_err(|e| format!("Cannot open the new release: {e}"))?;
    let found = release_dir
        .join(script.trim_start_matches('/'))
        .canonicalize()
        .map_err(|e| format!("Deploy script {script} not found in the release: {e}"))?;
    if !found.starts_with(&release) {
        return Err("Deploy script must be within the release directory".into());
    }
    if !found.is_file() {
        return Err(format!("Deploy script {script} is not a regular file"));
    }
    Ok(found)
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
            .env("DOCKPANEL_GIT_DIR", crate::services::site_repo::path(domain))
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
        format!("{}...\n[output truncated]", crate::services::clip(&out, 50_000))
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

/// Make `public` a link to `target` that already belongs to the site's user when
/// it appears: built under a temporary name, owned, then renamed into place.
fn link_public(
    site: &PinnedDir,
    target: &str,
    owner: Option<(u32, u32)>,
    release_id: &str,
) -> std::io::Result<()> {
    let name = format!("public.tmp.{release_id}");
    site.remove(&name)?;
    let tmp = site.entry(&name)?;
    std::os::unix::fs::symlink(target, &tmp)?;
    let placed = match owner {
        Some((uid, gid)) => std::os::unix::fs::lchown(&tmp, Some(uid), Some(gid)),
        None => Ok(()),
    }
    .and_then(|()| site.entry("public"))
    .and_then(|public| std::fs::rename(&tmp, public));
    if placed.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    placed
}

/// Give the links an atomic deploy serves through, and what they point at, to
/// the site's user. Every site vhost refuses a link whose owner is not its
/// target's (`disable_symlinks if_not_owner`), and root makes both `public` and
/// the copies under `shared/`.
///
/// The link goes to the SITE's user, never to whoever owns what it resolves to:
/// a repository can ship `public` as a link into another site.
async fn align_link_owners(
    site: &PinnedDir,
    site_dir: &str,
    user: &crate::services::site_user::SiteUser,
) -> Result<(), String> {
    if let Ok(shared) = site.child("shared", false) {
        let path = shared.proc_path().join(".");
        owner_step("chown", &["-R", "--from=root", &user.owner(), &path.to_string_lossy()]).await?;
    }
    let public = site.entry("public").map_err(|e| e.to_string())?;
    let ours = format!("{site_dir}/current/public");
    if std::fs::read_link(&public).is_ok_and(|to| to == Path::new(&ours)) {
        std::os::unix::fs::lchown(&public, Some(user.uid), Some(user.gid))
            .map_err(|e| format!("Could not give the public link to {}: {e}", user.name))?;
    }
    Ok(())
}

/// Run at agent start, before the vhosts on disk learn to refuse a link owned by
/// someone else: atomic deploys made by earlier versions left root's links.
pub async fn heal_link_owners() {
    let Ok(sites) = std::fs::read_dir(WEBROOT) else {
        return;
    };
    for entry in sites.flatten() {
        let dir = entry.path();
        // Only the atomic layout: elsewhere a folder called `shared` is the
        // site's own business.
        if !std::fs::symlink_metadata(dir.join("current")).is_ok_and(|m| m.is_symlink())
            || !dir.join("releases").is_dir()
        {
            continue;
        }
        let site_dir = dir.to_string_lossy().into_owned();
        let _held = crate::services::site_user::hold_path(&dir).await;
        let Some(user) = crate::services::site_user::of_path(&dir) else {
            continue;
        };
        let healed = match PinnedDir::open(&dir) {
            Ok(site) => align_link_owners(&site, &site_dir, &user).await,
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = healed {
            tracing::warn!("Could not give the deploy links of {site_dir} to {}: {e}", user.name);
        }
    }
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

/// The oldest release directories beyond the `keep` newest.
fn expired_releases(releases: &PinnedDir, keep: u32) -> Vec<String> {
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
    names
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
) -> Result<DeployResult, String> {
    let start = Instant::now();
    let site_dir = format!("{WEBROOT}/{domain}");
    let releases_dir = format!("{site_dir}/releases");
    let shared_dir = format!("{site_dir}/shared");

    // SSRF: this process is the one that actually dials `repo_url` (the panel's
    // own check at write time runs on a different host, at a different — often
    // much earlier — moment). See ssrf_guard's module docs.
    crate::services::ssrf_guard::validate_repo_url_not_internal(repo_url).await?;

    // A site switched from the plain deploy still has that repository inside.
    crate::services::site_repo::take_in(domain).await?;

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
    let release_id = chrono::Utc::now().format("%Y%m%d%H%M%S").to_string();
    let release_dir = format!("{releases_dir}/{release_id}");

    let mut output_buf = String::new();
    output_buf.push_str(&format!("==> Creating release {release_id}\n"));

    // Clone beside the site, where only root can write.
    let env_ssh = match key_path {
        Some(k) => Some(ssh_command(k)?),
        None => None,
    };

    let staging = format!("{WEBROOT}/.{domain}.deploy-staging");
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

    // Link shared paths into the release, then move it into place.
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
    output_buf.push_str(&format!("==> Linked {} shared paths\n", shared_dirs.len()));

    // Copy shared items from previous release if this is the first deploy
    copy_from_previous(&site, &releases, &shared_root, shared_dirs).await?;

    // Run deploy script inside the release directory
    if let Some(script) = deploy_script {
        if !script.trim().is_empty() {
            output_buf.push_str("==> Running deploy script\n");
            output_buf.push_str(script_banner(script_as_root));

            let canon_script = match release_script(Path::new(&release_dir), script) {
                Ok(found) => found,
                Err(why) => {
                    output_buf.push_str(&format!("==> {why}\n==> Removing release\n"));
                    let _ = releases.remove(&release_id);
                    return Ok(DeployResult {
                        success: false,
                        output: output_buf,
                        commit_hash,
                        duration_ms: start.elapsed().as_millis() as u64,
                    });
                }
            };

            // The script writes into the release (`vendor/`, build output),
            // so its user needs the tree before it runs, not only after.
            if !script_as_root
                && let Err(e) = {
                    let _held = crate::services::site_user::hold(domain).await;
                    hand_tree_to_web_user(&release.proc_path().to_string_lossy(), &site_dir).await
                }
            {
                let _ = releases.remove(&release_id);
                return Err(format!("Could not hand the release to the site's user: {e}"));
            }

            // A script that cannot run or does not finish is a failed deploy like
            // one that exits non-zero: same log, and the release goes.
            let ran = match script_shell(&site_dir, script_as_root) {
                Ok(mut shell) => tokio::time::timeout(
                    std::time::Duration::from_secs(300),
                    shell
                        .arg(canon_script.to_string_lossy().as_ref())
                        .current_dir(&release_dir)
                        .env("HOME", &release_dir)
                        .env("NODE_ENV", "production")
                        .env("RELEASE_DIR", &release_dir)
                        .env("SHARED_DIR", &shared_dir)
                        .output(),
                )
                .await
                .map_err(|_| "Deploy script timed out (5 min)".to_string())
                .and_then(|out| out.map_err(|e| format!("Failed to run deploy script: {e}"))),
                Err(why) => Err(why),
            };
            let script_ok = match ran {
                Ok(script_out) => {
                    output_buf.push_str(&String::from_utf8_lossy(&script_out.stdout));
                    output_buf.push_str(&String::from_utf8_lossy(&script_out.stderr));
                    script_out.status.success()
                }
                Err(why) => {
                    output_buf.push_str(&format!("==> {why}\n"));
                    false
                }
            };

            if !script_ok {
                output_buf.push_str("\n==> Deploy script failed, removing release\n");
                let _ = releases.remove(&release_id);
                return Ok(DeployResult {
                    success: false,
                    output: output_buf,
                    commit_hash,
                    duration_ms: start.elapsed().as_millis() as u64,
                });
            }
        }
    }

    // Everything the new release serves changes hands BEFORE it goes live: the
    // vhost refuses a link whose owner is not its target's, so a release handed
    // over after the swap answers 403 until the hand-over ends. Same split as the
    // non-atomic path: `.git` stays root's, which is how `list_releases` reads the
    // commit hash back.
    //
    // Held to the end: the links made below are given to the user read here.
    let _held = crate::services::site_user::hold(domain).await;
    hand_tree_to_web_user(&release.proc_path().to_string_lossy(), &site_dir).await?;
    let user = crate::services::site_user::of_path(Path::new(&site_dir));
    if let Some(user) = &user {
        align_link_owners(&site, &site_dir, user).await?;
    }

    // Atomic symlink swap: ln -sfn (create temp link then rename for atomicity)
    swap_current(&site, &release_dir, &release_id)?;
    output_buf.push_str(&format!("==> Activated release {release_id}\n"));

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
            }
            link_public(&site, &public_target, user.as_ref().map(|u| u.ids()), &release_id)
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

    // Clean up old releases (keep N most recent)
    for old in expired_releases(&releases, keep_releases) {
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
            // a version before this — is left answering None: git refuses a
            // repository another user can write, and it is not made to.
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
            } else { None };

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

    swap_current(&site, &format!("{site_dir}/releases/{release_id}"), release_id)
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

    fn owned_by_root(path: &str) -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).map(|m| m.uid() == 0).unwrap_or(false)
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
    fn a_deploy_script_that_cannot_run_is_an_error() {
        let top = scratch();
        std::fs::create_dir_all(top.join("release/scripts")).unwrap();
        std::fs::write(top.join("release/scripts/build.sh"), "true").unwrap();
        std::fs::write(top.join("outside.sh"), "true").unwrap();
        symlink(top.join("outside.sh"), top.join("release/out.sh")).unwrap();
        let find = |script: &str| release_script(&top.join("release"), script);
        assert_eq!(find("/scripts/build.sh").unwrap(), top.join("release/scripts/build.sh"));
        assert!(find("missing.sh").unwrap_err().contains("missing.sh not found"));
        assert!(find("scripts").unwrap_err().contains("not a regular file"));
        assert!(find("out.sh").unwrap_err().contains("within the release"));
        std::fs::remove_dir_all(&top).ok();
    }
}
