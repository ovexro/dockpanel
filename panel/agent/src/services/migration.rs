use serde::Serialize;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio_stream::StreamExt;
use crate::safe_cmd::{safe_command, DockerEnvFile};

const MIGRATION_DIR: &str = "/tmp/dockpanel-migration";

/// Where a URL-fetched archive is staged before analysis — inside the ONE
/// subtree systemd actually grants this unit write access to
/// (`ReadWritePaths=... /var/backups/dockpanel ...`, not the bare
/// `/var/backups/` an operator-copied archive can live under). Landing a new
/// path outside a granted `ReadWritePaths` entry is the exact EROFS class the
/// per-site SFTP jail hit (`/var/dockpanel-sftp` didn't exist yet either).
pub const FETCH_DIR: &str = "/var/backups/dockpanel/migration-fetch";

/// Hard ceiling on a fetched archive's size. Generous for a real cPanel/Plesk/
/// HestiaCP backup, bounded so a misconfigured or hostile URL cannot fill the
/// disk via a response that never ends.
const MAX_FETCH_BYTES: u64 = 20 * 1024 * 1024 * 1024; // 20 GiB

/// How long a fetch may run before this process gives up on it. Matches
/// `EXTRACT_TIMEOUT_SECS` below — the same "bound the thing that will never
/// finish, not the one that will" reasoning applies to a slow remote host.
const FETCH_TIMEOUT_SECS: u64 = 1800;

/// Download a backup archive from `url` into `dest` (the caller has already
/// validated `dest` sits inside [`FETCH_DIR`] and `url` is not an internal
/// address). Streams to disk with a hard size cap instead of buffering the
/// whole response — a real archive can be many gigabytes — and writes to a
/// `.part` sibling first, renaming into place only once the full response has
/// landed, so a crash or a cap trip never leaves something `analyze()` could
/// mistake for a complete archive.
pub async fn fetch_archive(url: &str, dest: &str) -> Result<u64, String> {
    if let Some(parent) = Path::new(dest).parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("Could not create {}: {e}", parent.display()))?;
    }

    let resp = reqwest::Client::new()
        .get(url)
        .timeout(std::time::Duration::from_secs(FETCH_TIMEOUT_SECS))
        .send()
        .await
        .map_err(|e| format!("Fetch failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Fetch failed: HTTP {}", resp.status()));
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_FETCH_BYTES {
            return Err(format!(
                "Archive is {} bytes, over the {} GiB fetch limit",
                len,
                MAX_FETCH_BYTES / (1024 * 1024 * 1024)
            ));
        }
    }

    let part_path = format!("{dest}.part");
    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|e| format!("Could not create {part_path}: {e}"))?;

    let mut stream = resp.bytes_stream();
    let mut written: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("Fetch failed mid-download: {e}"))?;
        written += chunk.len() as u64;
        if written > MAX_FETCH_BYTES {
            drop(file);
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(format!(
                "Archive exceeded the {} GiB fetch limit and was discarded",
                MAX_FETCH_BYTES / (1024 * 1024 * 1024)
            ));
        }
        file.write_all(&chunk)
            .await
            .map_err(|e| format!("Write failed: {e}"))?;
    }
    file.flush().await.map_err(|e| format!("Write failed: {e}"))?;
    drop(file);

    tokio::fs::rename(&part_path, dest)
        .await
        .map_err(|e| format!("Could not finalize {dest}: {e}"))?;

    Ok(written)
}

/// Ceiling on unpacking one backup archive — for the WHOLE attempt, not per `tar`.
///
/// Extraction can run twice: gzip first, then plain tar for an archive that is
/// not gzipped. Giving each its own fresh budget would make the real worst case
/// double this, and the panel's budget — set just above this number on the
/// strength of the name — would then be the one to fire, replacing the sentence
/// below with a contentless "the agent request timed out". So the second attempt
/// gets what is LEFT, and this stays the true ceiling on the call.
///
/// Generous on purpose: since #91 the panel no longer holds an HTTP request open
/// across this, so the only cost of a long extraction is a progress indicator
/// that keeps turning. The number exists to catch the archive that will never
/// finish, not to hurry the one that will.
const EXTRACT_TIMEOUT_SECS: u64 = 1800;

/// Validate migration ID format (UUID: alphanumeric + hyphens, max 36 chars).
fn is_valid_migration_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 36 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

#[derive(Serialize, Clone)]
pub struct MigrationInventory {
    pub id: String,
    pub source: String,
    pub sites: Vec<MigrationSite>,
    pub databases: Vec<MigrationDatabase>,
    pub mail_accounts: Vec<MigrationMailAccount>,
    pub warnings: Vec<String>,
}

#[derive(Serialize, Clone)]
pub struct MigrationSite {
    pub domain: String,
    pub doc_root: String,
    pub size_bytes: u64,
    pub runtime: String,
    pub file_count: u64,
}

#[derive(Serialize, Clone)]
pub struct MigrationDatabase {
    pub name: String,
    pub file: String,
    pub size_bytes: u64,
    pub engine: String,
}

#[derive(Serialize, Clone)]
pub struct MigrationMailAccount {
    pub email: String,
    pub domain: String,
}

/// Extract and analyze a backup file.
pub async fn analyze(backup_path: &str, source: &str) -> Result<MigrationInventory, String> {
    let id = uuid::Uuid::new_v4().to_string();
    let extract_dir = format!("{MIGRATION_DIR}-{id}");

    // Create extraction directory
    std::fs::create_dir_all(&extract_dir).map_err(|e| format!("Failed to create dir: {e}"))?;

    // Extract the backup.
    //
    // Bounded, and bounded HERE rather than only at the caller. Unpacking a
    // control-panel archive is the one step with no natural ceiling — a corrupt
    // member or a disk that has stopped answering leaves `tar` waiting forever —
    // and until #91 nothing on either side of the socket had a limit on it, so
    // the operation could only ever end by a gateway hanging up on the browser.
    // Owning the budget here is what lets the panel report *why* it stopped
    // instead of merely that it did.
    //
    // `safe_command` sets no `kill_on_drop`, so a timed-out `tar` would otherwise
    // keep unpacking into a directory nothing will ever read again.
    tracing::info!("Extracting backup {backup_path} to {extract_dir}");
    let extract = |gzip: bool| {
        let mut cmd = safe_command("tar");
        cmd.args([
            if gzip { "xzf" } else { "xf" },
            backup_path,
            "-C",
            &extract_dir,
            "--no-same-owner",
            "--no-same-permissions",
        ]);
        cmd.kill_on_drop(true);
        cmd
    };

    // One deadline for both attempts, so the budget the constant names is the
    // budget the call actually has.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(EXTRACT_TIMEOUT_SECS);
    let remaining = |dir: &str| -> Result<std::time::Duration, String> {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            let _ = std::fs::remove_dir_all(dir);
            return Err(format!(
                "Extracting {backup_path} exceeded {EXTRACT_TIMEOUT_SECS}s and was stopped. \
                 The archive is either much larger than this server can unpack in that \
                 window, or damaged — check it with `tar tzf` (or `tar tf`) and confirm \
                 there is free space under /tmp."
            ));
        }
        Ok(left)
    };

    let output = match tokio::time::timeout(remaining(&extract_dir)?, extract(true).output()).await {
        Ok(r) => r.map_err(|e| format!("Failed to extract: {e}"))?,
        Err(_) => {
            let _ = std::fs::remove_dir_all(&extract_dir);
            return Err(format!(
                "Extracting {backup_path} exceeded {EXTRACT_TIMEOUT_SECS}s and was stopped. \
                 The archive is either much larger than this server can unpack in that \
                 window, or damaged — check it with `tar tzf` and confirm there is \
                 free space under /tmp."
            ));
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Try without gzip (plain tar), inside what is left of the same budget.
        let output2 =
            match tokio::time::timeout(remaining(&extract_dir)?, extract(false).output()).await {
                Ok(r) => r.map_err(|e| format!("Extraction failed: {e}"))?,
                Err(_) => {
                    let _ = std::fs::remove_dir_all(&extract_dir);
                    return Err(format!(
                        "Extracting {backup_path} exceeded {EXTRACT_TIMEOUT_SECS}s and was \
                         stopped. The archive is either much larger than this server can unpack \
                         in that window, or damaged — check it with `tar tf` and confirm there \
                         is free space under /tmp."
                    ));
                }
            };
        if !output2.status.success() {
            let _ = std::fs::remove_dir_all(&extract_dir);
            return Err(format!("Failed to extract backup: {stderr}"));
        }
    }

    // Find the actual root directory (backups often have a subdirectory)
    let root = find_backup_root(&extract_dir).await;

    let inventory = match source {
        "cpanel" => parse_cpanel(&id, &root).await,
        "plesk" => parse_plesk(&id, &root).await,
        "hestiacp" => parse_hestiacp(&id, &root).await,
        _ => Err(format!("Unknown source: {source}")),
    };

    match inventory {
        Ok(inv) => Ok(inv),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&extract_dir);
            Err(e)
        }
    }
}

/// Find the actual root of the extracted backup (skip single top-level dir)
/// Express `path` relative to `root`, for the paths that travel to the importer.
///
/// Everything in a `MigrationInventory` is joined onto the archive root on the
/// import side, and `import_site_files` rejects any source that starts with `/`,
/// so an absolute path here is not merely untidy — it cannot be imported at all.
/// Returns `None` when `path` is not inside `root`, which the caller should
/// report rather than pass on.
fn relative_to(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let rel = rel.to_string_lossy().to_string();
    if rel.is_empty() {
        return None;
    }
    Some(rel)
}

async fn find_backup_root(extract_dir: &str) -> String {
    let entries: Vec<_> = std::fs::read_dir(extract_dir)
        .ok()
        .map(|rd| rd.filter_map(|e| e.ok()).collect())
        .unwrap_or_default();

    // If there's exactly one subdirectory, use it as root
    if entries.len() == 1 {
        let entry = &entries[0];
        if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            return entry.path().to_string_lossy().to_string();
        }
    }
    extract_dir.to_string()
}

/// Parse a cPanel backup structure
async fn parse_cpanel(id: &str, root: &str) -> Result<MigrationInventory, String> {
    let root = Path::new(root);
    let mut sites = Vec::new();
    let mut databases = Vec::new();
    let mut mail_accounts = Vec::new();
    let mut warnings = Vec::new();

    // 1. Find sites from homedir/
    let homedir = root.join("homedir");
    if homedir.exists() {
        // Main domain: public_html/
        let public_html = homedir.join("public_html");
        if public_html.exists() {
            let (size, count) = dir_stats(&public_html).await;
            let runtime = detect_runtime(&public_html);
            // Try to get the main domain from cp/ config
            let domain = find_cpanel_main_domain(root).unwrap_or_else(|| "main-domain.com".to_string());
            sites.push(MigrationSite {
                domain,
                doc_root: "homedir/public_html".to_string(),
                size_bytes: size,
                runtime,
                file_count: count,
            });
        }

        // Additional domains from addon_domains or subdomains in homedir/
        for entry in std::fs::read_dir(&homedir).ok().into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "public_html" || name.starts_with('.') || name == "mail" || name == "etc" || name == "tmp" || name == "logs" || name == "ssl" {
                continue;
            }
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                let dir_path = entry.path();
                let (size, count) = dir_stats(&dir_path).await;
                if count > 0 {
                    let runtime = detect_runtime(&dir_path);
                    sites.push(MigrationSite {
                        domain: name.clone(),
                        doc_root: format!("homedir/{name}"),
                        size_bytes: size,
                        runtime,
                        file_count: count,
                    });
                }
            }
        }
    } else {
        warnings.push("No homedir/ found in backup".to_string());
    }

    // 2. Find databases from mysql/
    let mysql_dir = root.join("mysql");
    if mysql_dir.exists() {
        for entry in std::fs::read_dir(&mysql_dir).ok().into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".sql") || name.ends_with(".sql.gz") {
                let db_name = name.trim_end_matches(".gz").trim_end_matches(".sql").to_string();
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                databases.push(MigrationDatabase {
                    name: db_name,
                    file: format!("mysql/{name}"),
                    size_bytes: size,
                    engine: "mysql".to_string(),
                });
            }
        }
    }

    // Also check for mysql.sql (grants/users dump — skip it, just note)
    if root.join("mysql.sql").exists() {
        warnings.push("mysql.sql (user grants) found but not imported — create DB users manually".to_string());
    }

    // 3. Find mail accounts from etc/
    let etc_dir = root.join("etc");
    if etc_dir.exists() {
        // cPanel stores email accounts in etc/{domain}/shadow or etc/{domain}/passwd
        for domain_entry in std::fs::read_dir(&etc_dir).ok().into_iter().flatten().flatten() {
            if domain_entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                let domain = domain_entry.file_name().to_string_lossy().to_string();
                let shadow = domain_entry.path().join("shadow");
                let passwd = domain_entry.path().join("passwd");
                let accounts_file = if shadow.exists() { shadow } else if passwd.exists() { passwd } else { continue };

                if let Ok(content) = std::fs::read_to_string(&accounts_file) {
                    for line in content.lines() {
                        let user = line.split(':').next().unwrap_or("").trim();
                        if !user.is_empty() && user != "root" {
                            mail_accounts.push(MigrationMailAccount {
                                email: format!("{user}@{domain}"),
                                domain: domain.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    if sites.is_empty() && databases.is_empty() {
        warnings.push("No sites or databases found — backup may be empty or in an unexpected format".to_string());
    }

    Ok(MigrationInventory {
        id: id.to_string(),
        source: "cpanel".to_string(),
        sites,
        databases,
        mail_accounts,
        warnings,
    })
}

/// Parse Plesk backup (stub)
async fn parse_plesk(id: &str, root: &str) -> Result<MigrationInventory, String> {
    let root = Path::new(root);
    let mut sites = Vec::new();
    let mut databases = Vec::new();
    let mut warnings = vec!["Plesk import is in beta — some items may not be detected".to_string()];

    // Plesk: look for domains/ directory
    let domains_dir = root.join("domains");
    if domains_dir.exists() {
        for entry in std::fs::read_dir(&domains_dir).ok().into_iter().flatten().flatten() {
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                let domain = entry.file_name().to_string_lossy().to_string();
                let httpdocs = entry.path().join("httpdocs");
                let doc_root = if httpdocs.exists() { httpdocs } else { entry.path() };
                let (size, count) = dir_stats(&doc_root).await;
                let runtime = detect_runtime(&doc_root);
                // Relative to the archive root, like the cPanel parser. Emitting
                // the absolute path put this straight into `import_site_files`'
                // own traversal guard, which rejects anything starting with `/`
                // — so every Plesk site failed at import with "Invalid source
                // directory path".
                let Some(rel_doc_root) = relative_to(&doc_root, root) else {
                    warnings.push(format!("Skipped {domain}: document root is outside the archive"));
                    continue;
                };
                sites.push(MigrationSite {
                    domain,
                    doc_root: rel_doc_root,
                    size_bytes: size,
                    runtime,
                    file_count: count,
                });
            }
        }
    }

    // Plesk: look for databases/ directory
    let db_dir = root.join("databases");
    if db_dir.exists() {
        for entry in std::fs::read_dir(&db_dir).ok().into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".sql") || name.ends_with(".sql.gz") {
                let db_name = name.trim_end_matches(".gz").trim_end_matches(".sql").to_string();
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                // Carry the directory. `import_database` joins this onto the
                // archive root, so a bare filename resolved one level too high
                // and every Plesk database failed with "SQL file not found".
                databases.push(MigrationDatabase { name: db_name, file: format!("databases/{name}"), size_bytes: size, engine: "mysql".to_string() });
            }
        }
    }

    if sites.is_empty() && databases.is_empty() {
        warnings.push("No data found — check that this is a valid Plesk backup".to_string());
    }

    Ok(MigrationInventory { id: id.to_string(), source: "plesk".to_string(), sites, databases, mail_accounts: vec![], warnings })
}

/// Parse HestiaCP backup (stub)
async fn parse_hestiacp(id: &str, root: &str) -> Result<MigrationInventory, String> {
    let root = Path::new(root);
    let mut sites = Vec::new();
    let mut databases = Vec::new();
    let mut warnings = vec!["HestiaCP import is in beta — some items may not be detected".to_string()];

    // HestiaCP: web/ directory
    let web_dir = root.join("web");
    if web_dir.exists() {
        for entry in std::fs::read_dir(&web_dir).ok().into_iter().flatten().flatten() {
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                let domain = entry.file_name().to_string_lossy().to_string();
                let public = entry.path().join("public_html");
                let doc_root = if public.exists() { public } else { entry.path() };
                let (size, count) = dir_stats(&doc_root).await;
                let runtime = detect_runtime(&doc_root);
                // Relative to the archive root — see the note in `parse_plesk`.
                let Some(rel_doc_root) = relative_to(&doc_root, root) else {
                    warnings.push(format!("Skipped {domain}: document root is outside the archive"));
                    continue;
                };
                sites.push(MigrationSite { domain, doc_root: rel_doc_root, size_bytes: size, runtime, file_count: count });
            }
        }
    }

    // HestiaCP: db/ directory
    let db_dir = root.join("db");
    if db_dir.exists() {
        for entry in std::fs::read_dir(&db_dir).ok().into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".sql") || name.ends_with(".sql.gz") {
                let db_name = name.trim_end_matches(".gz").trim_end_matches(".sql").to_string();
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                // Carry the directory — see the note in `parse_plesk`.
                databases.push(MigrationDatabase { name: db_name, file: format!("db/{name}"), size_bytes: size, engine: "mysql".to_string() });
            }
        }
    }

    if sites.is_empty() && databases.is_empty() {
        warnings.push("No data found — check that this is a valid HestiaCP backup".to_string());
    }

    Ok(MigrationInventory { id: id.to_string(), source: "hestiacp".to_string(), sites, databases, mail_accounts: vec![], warnings })
}

/// Try to find the main domain from cPanel config files
fn find_cpanel_main_domain(root: &Path) -> Option<String> {
    // Check cp/ directory for user config
    let cp_dir = root.join("cp");
    if cp_dir.exists() {
        for entry in std::fs::read_dir(&cp_dir).ok()?.flatten() {
            if let Ok(content) = std::fs::read_to_string(entry.path()) {
                for line in content.lines() {
                    if line.starts_with("DNS=") || line.starts_with("DOMAIN=") {
                        let domain = line.split('=').nth(1)?.trim().to_string();
                        if !domain.is_empty() { return Some(domain); }
                    }
                }
            }
        }
    }
    // Check userdata/main
    let userdata = root.join("userdata").join("main");
    if userdata.exists() {
        if let Ok(content) = std::fs::read_to_string(&userdata) {
            for line in content.lines() {
                if line.starts_with("main_domain:") {
                    return Some(line.split(':').nth(1)?.trim().to_string());
                }
            }
        }
    }
    None
}

/// Detect runtime from file contents (PHP, static, node, python)
fn detect_runtime(dir: &Path) -> String {
    if dir.join("wp-config.php").exists() || dir.join("index.php").exists() || dir.join("artisan").exists() {
        return "php".to_string();
    }
    if dir.join("package.json").exists() { return "node".to_string(); }
    if dir.join("requirements.txt").exists() || dir.join("manage.py").exists() { return "python".to_string(); }
    "static".to_string()
}

/// Get total size and file count of a directory
async fn dir_stats(dir: &Path) -> (u64, u64) {
    let output = safe_command("du")
        .args(["-sb", &dir.to_string_lossy()])
        .output()
        .await
        .ok();
    let size = output.as_ref()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().next().map(|s| s.parse::<u64>().unwrap_or(0)))
        .unwrap_or(0);

    let count_output = safe_command("find")
        .args([&dir.to_string_lossy().to_string(), "-type", "f"])
        .output()
        .await
        .ok();
    let count = count_output.as_ref()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().count() as u64)
        .unwrap_or(0);

    (size, count)
}

/// Import site files from extracted backup to /var/www/{domain}/
pub async fn import_site_files(
    migration_id: &str,
    domain: &str,
    source_dir: &str,
    runtime: &str,
) -> Result<String, String> {
    // Validate migration_id format
    if !is_valid_migration_id(migration_id) {
        return Err("Invalid migration ID format".into());
    }

    // Validate no path traversal in source_dir
    if source_dir.contains("..") || source_dir.starts_with('/') {
        return Err("Invalid source directory path".into());
    }

    // Validate domain
    if domain.contains("..") || domain.contains('/') || domain.is_empty() {
        return Err("Invalid domain name".into());
    }

    // Resolve the archive root exactly the way `analyze` did.
    //
    // The parsers emit their paths relative to `find_backup_root`, which steps
    // into the single top-level directory a control-panel archive normally
    // nests everything under. This side used to rebuild the base as the
    // extraction directory alone, so the two halves disagreed by exactly that
    // one component and every nested archive — which is the shape a cPanel full
    // backup and a `cpmove` archive both have — failed with "Source directory
    // not found". Calling the same function is what keeps them from drifting
    // again.
    let extract_root = find_backup_root(&format!("{MIGRATION_DIR}-{migration_id}")).await;
    let source = format!("{extract_root}/{source_dir}");
    // Write where nginx will actually look, which for a static or PHP site is
    // the `public` subdirectory, not the site directory.
    let dest = crate::services::nginx::document_root_for(&format!("/var/www/{domain}"), runtime);

    // Ensure source exists
    if !Path::new(&source).exists() {
        return Err(format!("Source directory not found: {source}"));
    }

    // Create destination
    std::fs::create_dir_all(&dest).map_err(|e| format!("Failed to create {dest}: {e}"))?;

    // The contents only: the archive's folder carries its own owner and mode
    // (a cPanel `public_html` is 0750), which would shut the web server out.
    if let Err(rsync_error) = crate::services::staging::mirror_contents(&source, &dest).await {
        // Fall back to cp -a (a host without rsync).
        let entries = crate::services::staging::remove_extra_entries(
            Path::new(&source),
            Path::new(&dest),
        )?;
        if !entries.is_empty() {
            let output = safe_command("cp")
                .args(["-a", "--"])
                .args(&entries)
                .arg(&dest)
                .output()
                .await
                .map_err(|e| format!("cp failed: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "File copy failed: {rsync_error}; {}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
        }
    }

    // Fix ownership — everything except `.git`, which stays root's. For
    // node/proxy/python, `dest` IS the site root — the same directory
    // `deploy.rs::clone_or_pull` clones `.git` into, so handing it over here
    // gives the app `config`/`hooks/` that deploy runs as root next. For
    // php/static, `dest` nests under `{site_dir}/public`, one level below any
    // `.git` — this check is then a no-op, applied uniformly for simplicity and
    // because a stray nested `.git` shouldn't be silently handed over either.
    crate::services::host_env::hand_tree_except_git_async(&dest).await;

    Ok(format!("Copied files to {dest}"))
}

/// Import a SQL dump into a database container
pub async fn import_database(migration_id: &str, sql_file: &str, container_name: &str, db_name: &str, engine: &str, user: &str, password: &str) -> Result<String, String> {
    // Validate migration_id format
    if !is_valid_migration_id(migration_id) {
        return Err("Invalid migration ID format".into());
    }

    // Validate container name — only allow DockPanel-managed DB containers
    if !container_name.starts_with("dockpanel-") || container_name.contains('/') || container_name.contains('\0')
        || container_name.len() > 128
        || !container_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("Invalid container name — only DockPanel-managed containers are allowed".into());
    }

    // Validate no path traversal in sql_file
    if sql_file.contains("..") || sql_file.starts_with('/') {
        return Err("Invalid SQL file path".into());
    }

    // Same archive-root resolution as `import_site_files` — see the note there.
    let extract_root = find_backup_root(&format!("{MIGRATION_DIR}-{migration_id}")).await;
    let sql_path = format!("{extract_root}/{sql_file}");

    if !Path::new(&sql_path).exists() {
        return Err(format!("SQL file not found: {sql_path}"));
    }

    // Decompress if .gz
    let actual_path = if sql_path.ends_with(".gz") {
        let decompressed = sql_path.trim_end_matches(".gz").to_string();
        let output = safe_command("gunzip")
            .args(["-k", &sql_path])
            .output()
            .await
            .map_err(|e| format!("gunzip failed: {e}"))?;
        if !output.status.success() {
            return Err(format!("Failed to decompress: {}", String::from_utf8_lossy(&output.stderr)));
        }
        decompressed
    } else {
        sql_path.clone()
    };

    // Import into container — use safe argument passing (no shell interpolation)
    let file = std::fs::File::open(&actual_path)
        .map_err(|e| format!("Failed to open SQL file: {e}"))?;

    // The password travels in an env file, never in argv (visible to every local
    // user through /proc and `ps`), as every other database door of the agent does.
    let env_file = if engine == "mysql" || engine == "mariadb" {
        DockerEnvFile::new(&[("MYSQL_PWD", password)])
    } else {
        DockerEnvFile::new(&[("PGPASSWORD", password)])
    }
    .map_err(|e| format!("Failed to prepare credentials: {e}"))?;
    let mut cmd = safe_command("docker");
    cmd.arg("exec").arg("-i").arg("--env-file").arg(env_file.path()).arg(container_name);

    if engine == "mysql" || engine == "mariadb" {
        cmd.args(["mariadb", "-u", user, db_name]);
    } else {
        // psql continues past a failed statement and exits 0 unless told otherwise:
        // without these a half-imported database reported success.
        cmd.args(["psql", "-v", "ON_ERROR_STOP=1", "--single-transaction", "-U", user, "-d", db_name]);
    }

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(600),
        cmd.stdin(std::process::Stdio::from(file)).output(),
    )
    .await
    .map_err(|_| "Database import timed out (600s)".to_string())?
    .map_err(|e| format!("Import command failed: {e}"))?;

    // Any non-zero exit is a failed import. This used to accept it unless stderr
    // happened to contain "ERROR": a client that could not start (the runtime's
    // sentence is on stdout), or psql's lower-case "psql: error: ...", imported
    // nothing and still answered "Imported".
    if !output.status.success() {
        let said = crate::services::database_backup::client_failure_text(&output);
        return Err(if said.is_empty() {
            format!("Database import failed: the client exited with {}", output.status)
        } else {
            format!("Database import error: {said}")
        });
    }

    Ok(format!("Imported {db_name} from {sql_file}"))
}

/// Clean up a migration's temp directory
pub async fn cleanup(migration_id: &str) -> Result<(), String> {
    // Validate migration_id format
    if !is_valid_migration_id(migration_id) {
        return Err("Invalid migration ID format".into());
    }

    let dir = format!("{MIGRATION_DIR}-{migration_id}");
    if Path::new(&dir).exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("Cleanup failed: {e}"))?;
        tracing::info!("Cleaned up migration directory: {dir}");
    }
    Ok(())
}

#[cfg(test)]
mod import_tests {
    use super::*;

    // Needs docker and a running postgres container `dockpanel-test-pg` (user
    // dockpanel, password pw, database probe): run by hand with --ignored.
    #[tokio::test]
    #[ignore]
    async fn a_bad_statement_fails_the_import_and_a_good_dump_succeeds() {
        let dir = "/tmp/dockpanel-migration-testimp";
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(format!("{dir}/bad.sql"), "CREATE TABLE bt(a int);\nSELECT * FROM nope;\n").unwrap();
        std::fs::write(format!("{dir}/good.sql"), "CREATE TABLE IF NOT EXISTS g(a int);\n").unwrap();
        let bad = import_database("testimp", "bad.sql", "dockpanel-test-pg", "probe", "postgres", "dockpanel", "pw").await;
        let good = import_database("testimp", "good.sql", "dockpanel-test-pg", "probe", "postgres", "dockpanel", "pw").await;
        std::fs::remove_dir_all(dir).ok();
        let e = bad.unwrap_err();
        assert!(e.contains("nope"), "the bad dump must fail with psql sentence: {e}");
        assert!(good.is_ok(), "{good:?}");
    }
}
