use axum::{
    extract::Path,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use crate::safe_cmd::{safe_command, safe_command_unsandboxed};

use super::AppState;

/// Allowed PHP versions (distro repos, deb.sury.org, or ondrej/php PPA).
const ALLOWED_VERSIONS: &[&str] = &["8.1", "8.2", "8.3", "8.4", "8.5"];

/// PHP extensions to install with each version — each is installed only if
/// this apt source actually has a candidate for it. Newer PHP releases build
/// some of these in (8.5 absorbed opcache), so a fixed all-or-nothing list
/// would fail the entire transaction over one obsolete package name.
const COMMON_EXTENSIONS: &[&str] = &[
    "mysql", "pgsql", "sqlite3", "curl", "gd", "mbstring",
    "xml", "zip", "bcmath", "intl", "readline", "opcache", "redis", "imagick",
];

#[derive(Serialize)]
struct PhpVersion {
    version: String,
    installed: bool,
    fpm_running: bool,
    socket: String,
    /// When installing this version requires configuring a third-party
    /// repository that is not yet present on the server (e.g. Remi + EPEL/CRB
    /// for non-native RPM versions), names that repository so the PHP picker
    /// can disclose it before the admin clicks Install.
    #[serde(skip_serializing_if = "Option::is_none")]
    third_party_repo: Option<String>,
}

#[derive(Serialize)]
struct PhpListResponse {
    versions: Vec<PhpVersion>,
}

#[derive(Deserialize)]
struct InstallRequest {
    version: String,
}

#[derive(Serialize)]
struct InstallResponse {
    success: bool,
    message: String,
    version: String,
}

/// Check if a PHP-FPM version is installed (Debian per-version package, Remi
/// SCL parallel package on RPM, or system RPM `php-fpm` matching `version`).
async fn is_installed(version: &str) -> bool {
    if crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm {
        if crate::services::pkg::is_remi_php_installed(version).await {
            return true;
        }
        return crate::services::pkg::installed_php_version()
            .await
            .as_deref()
            == Some(version);
    }
    crate::services::pkg::is_installed(&format!("php{version}-fpm")).await
}

/// Check if a PHP-FPM socket file exists for THIS version.
///
/// Delegates to [`crate::services::pkg::resolve_php_fpm_socket`], the shared
/// resolver that also backs `nginx.rs::put_site()` — so this route and site
/// creation can never again disagree about which family's socket is real.
async fn socket_exists(version: &str) -> bool {
    crate::services::pkg::resolve_php_fpm_socket(version).await.is_some()
}

/// Check if PHP-FPM service is active.
async fn is_fpm_running(version: &str) -> bool {
    let unit = crate::services::pkg::php_fpm_unit_for(version).await;
    safe_command("systemctl")
        .args(["is-active", "--quiet", &unit])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Pure decision: does installing `version` on an RPM host require configuring
/// Remi SCL rather than using the distro's own repositories?
///
/// Returns `false` (native distro install, never touches Remi) when no system
/// `php-fpm` is installed yet and the distro natively offers `version` (via an
/// EL9 module stream or EL10/Fedora AppStream). Returns `true` otherwise.
fn rpm_install_requires_remi(
    version: &str,
    system_php: Option<&str>,
    streams: &[String],
    available_native: Option<&str>,
) -> bool {
    if system_php.is_some() {
        return true;
    }
    if !streams.is_empty() {
        return !streams.iter().any(|s| s == version);
    }
    available_native != Some(version)
}

/// GET /php/versions — List all PHP versions with install/running status.
async fn list_versions() -> Json<PhpListResponse> {
    use crate::services::pkg;

    let is_rpm = pkg::manager().await == pkg::PkgMgr::Rpm;
    let (rpm_system_php, rpm_streams, rpm_avail_native, rpm_remi_installed, rpm_remi_notice) =
        if is_rpm {
            let sys = pkg::installed_php_version().await;
            let streams = pkg::php_streams().await;
            let avail = if sys.is_none() && streams.is_empty() {
                pkg::available_rpm_php_version().await
            } else {
                None
            };
            let remi_installed = pkg::remi_repo_installed().await;
            let notice = if remi_installed {
                None
            } else {
                pkg::remi_repo_notice().await
            };
            (sys, streams, avail, remi_installed, notice)
        } else {
            (None, Vec::new(), None, false, None)
        };

    let mut versions = Vec::new();

    for &v in ALLOWED_VERSIONS {
        let installed = is_installed(v).await;
        let real_socket = if installed {
            pkg::resolve_php_fpm_socket(v).await
        } else {
            None
        };
        let fpm_running = installed && (is_fpm_running(v).await || real_socket.is_some());
        let third_party_repo = if is_rpm
            && !installed
            && !rpm_remi_installed
            && rpm_install_requires_remi(
                v,
                rpm_system_php.as_deref(),
                &rpm_streams,
                rpm_avail_native.as_deref(),
            ) {
            rpm_remi_notice.clone()
        } else {
            None
        };

        versions.push(PhpVersion {
            version: v.to_string(),
            installed,
            fpm_running,
            // Falls back to the Debian-shaped guess when nothing real was found yet
            // (not installed, or FPM hasn't opened its socket) — same as before.
            socket: real_socket.unwrap_or_else(|| format!("/run/php/php{v}-fpm.sock")),
            third_party_repo,
        });
    }

    Json(PhpListResponse { versions })
}

/// Write `99-dockpanel-security.ini` (`expose_php = Off`) across every real PHP
/// configuration directory present on this host (Debian `/etc/php/*`, system
/// RPM `/etc/php.d`, and Remi SCL `/etc/opt/remi/php*/php.d`).
///
/// Runs through `safe_command_unsandboxed` so writing `/etc/php.d` or
/// `/etc/opt/remi/...` works under `ProtectSystem=strict` without widening
/// `ReadWritePaths`. Each family is gated on its `php.ini` existing so empty
/// pre-created directories are never written.
pub(crate) async fn write_php_security_ini() {
    let dirs = discover_php_ini_dirs_from(std::path::Path::new("/"));
    if dirs.is_empty() {
        return;
    }
    let script = r#"for p in "$@"; do printf '; Managed by DockPanel — suppress X-Powered-By PHP version header
expose_php = Off
' > "$p.tmp" && chmod 0644 "$p.tmp" && mv -f "$p.tmp" "$p"; done"#;
    let mut argv = Vec::with_capacity(dirs.len() + 3);
    argv.push("-c".to_string());
    argv.push(script.to_string());
    argv.push("_".to_string());
    for dir in &dirs {
        argv.push(dir.join("99-dockpanel-security.ini").to_string_lossy().into_owned());
    }
    match safe_command_unsandboxed("bash", &[]).args(&argv).output().await {
        Ok(o) if o.status.success() => {
            tracing::info!("Wrote 99-dockpanel-security.ini to {} PHP config director(ies)", dirs.len());
        }
        Ok(o) => {
            tracing::warn!(
                "Failed to write 99-dockpanel-security.ini: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Err(e) => {
            tracing::warn!("Failed to run 99-dockpanel-security.ini writer: {e}");
        }
    }
}

fn discover_php_ini_dirs_from(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    let deb_root = root.join("etc/php");
    if let Ok(entries) = std::fs::read_dir(&deb_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            for sapi in ["fpm", "cli"] {
                let sapi_dir = path.join(sapi);
                if sapi_dir.join("php.ini").is_file() && sapi_dir.join("conf.d").is_dir() {
                    dirs.push(sapi_dir.join("conf.d"));
                }
            }
        }
    }
    if root.join("etc/php.ini").is_file() && root.join("etc/php.d").is_dir() {
        dirs.push(root.join("etc/php.d"));
    }
    let remi_root = root.join("etc/opt/remi");
    if let Ok(entries) = std::fs::read_dir(&remi_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || !entry.file_name().to_string_lossy().starts_with("php") {
                continue;
            }
            if path.join("php.ini").is_file() && path.join("php.d").is_dir() {
                dirs.push(path.join("php.d"));
            }
        }
    }
    dirs.sort();
    dirs.dedup();
    dirs
}

/// Install a PHP version from the distro's own RPM repositories (selecting a
/// module stream on EL9, or installing directly on non-modular EL10/Fedora).
async fn install_version_rpm(
    version: &str,
    use_module_stream: bool,
) -> Result<Json<InstallResponse>, (StatusCode, Json<InstallResponse>)> {
    use crate::services::pkg;

    let fail = |msg: String| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(InstallResponse { success: false, message: msg, version: version.to_string() }),
        )
    };

    if use_module_stream {
        tracing::info!("Installing PHP {version} from its module stream");
        pkg::enable_php_stream(version)
            .await
            .map_err(|e| fail(format!("Could not select PHP {version}: {e}")))?;
    } else {
        tracing::info!("Installing PHP {version} from distro repositories (non-modular RPM)");
    }

    let core = [
        format!("php{version}-fpm"),
        format!("php{version}-cli"),
    ];
    let core_refs: Vec<&str> = core.iter().map(String::as_str).collect();
    pkg::install(&core_refs)
        .await
        .map_err(|e| fail(format!("PHP {version} install failed: {e}")))?;

    let exts: Vec<String> = COMMON_EXTENSIONS
        .iter()
        .map(|e| format!("php{version}-{e}"))
        .collect();
    let ext_refs: Vec<&str> = exts.iter().map(String::as_str).collect();
    let skipped = pkg::install_available(&ext_refs)
        .await
        .map_err(|e| fail(format!("PHP {version} extension install failed: {e}")))?;
    if !skipped.is_empty() {
        tracing::info!("PHP {version}: no candidate for {}", skipped.join(" "));
    }

    write_php_security_ini().await;

    let unit = pkg::php_fpm_unit_for(version).await;
    let _ = safe_command("systemctl").args(["enable", &unit]).output().await;
    let _ = safe_command("systemctl").args(["restart", &unit]).output().await;

    Ok(Json(settle(version, "was installed").await))
}

/// Install a parallel PHP version on RPM distributions (EL9, EL10, Fedora) via
/// Remi's SCL packages (`php81-php-fpm`..`php85-php-fpm`), giving each version
/// its own systemd unit and Unix socket without disturbing any other installed
/// PHP version.
async fn install_version_remi(
    version: &str,
) -> Result<Json<InstallResponse>, (StatusCode, Json<InstallResponse>)> {
    use crate::services::pkg;

    let fail = |msg: String| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(InstallResponse {
                success: false,
                message: msg,
                version: version.to_string(),
            }),
        )
    };

    let prefix = pkg::remi_php_prefix(version)
        .ok_or_else(|| fail(format!("Invalid PHP version: {version}")))?;
    let unit = pkg::remi_php_fpm_unit(version)
        .ok_or_else(|| fail(format!("Invalid PHP version: {version}")))?;

    let added_remi = !pkg::remi_repo_installed().await;
    if added_remi {
        tracing::info!("Configuring Remi repository for parallel PHP {version}...");
        pkg::add_repo(pkg::Repo::Remi).await.map_err(|e| {
            fail(format!(
                "Failed to configure Remi repository for PHP {version}: {e}"
            ))
        })?;
    }

    tracing::info!("Installing PHP {version} via Remi SCL ({prefix}-php-fpm)...");
    let fpm_pkg = format!("{prefix}-php-fpm");
    let cli_pkg = format!("{prefix}-php-cli");
    if let Err(e) = pkg::install(&[fpm_pkg.as_str(), cli_pkg.as_str()]).await {
        if added_remi {
            pkg::remove_repo(pkg::Repo::Remi).await;
        }
        return Err(fail(format!("PHP {version} (Remi SCL) install failed: {e}")));
    }

    let exts: Vec<String> = COMMON_EXTENSIONS
        .iter()
        .filter_map(|e| pkg::remi_php_pkg_name(version, e))
        .collect();
    let ext_refs: Vec<&str> = exts.iter().map(String::as_str).collect();
    let skipped = pkg::install_available(&ext_refs)
        .await
        .map_err(|e| fail(format!("PHP {version} extension install failed: {e}")))?;
    if !skipped.is_empty() {
        tracing::info!(
            "PHP {version} (Remi SCL): no candidate for {}",
            skipped.join(" ")
        );
    }

    // Remi SCL's default www.conf sets `listen.acl_users = apache`, which leaves
    // nginx unable to connect to `/var/opt/remi/php{XY}/run/php-fpm/www.sock`
    // (502 Permission denied). Grant nginx socket ACL access when the nginx user
    // exists before starting the pool.
    let acl_cmd = format!(
        "set -e; if id nginx >/dev/null 2>&1 && [ -f /etc/opt/remi/{prefix}/php-fpm.d/www.conf ]; then \
           sed -i -E 's/^(listen\\.acl_users[[:space:]]*=[[:space:]]*apache)[[:space:]]*$/\\1,nginx/' \
             /etc/opt/remi/{prefix}/php-fpm.d/www.conf; \
         fi"
    );
    let acl_out = safe_command_unsandboxed("bash", &[])
        .args(["-c", &acl_cmd])
        .output_with_timeout(std::time::Duration::from_secs(30))
        .await
        .map_err(|e| {
            fail(format!(
                "Failed to configure nginx socket ACL for PHP {version}: {e}"
            ))
        })?;
    if !acl_out.status.success() {
        let stderr = String::from_utf8_lossy(&acl_out.stderr);
        return Err(fail(format!(
            "Failed to configure nginx socket ACL for PHP {version}: {}",
            stderr.trim()
        )));
    }

    write_php_security_ini().await;

    let _ = safe_command("systemctl")
        .args(["enable", &unit])
        .output()
        .await;
    let _ = safe_command("systemctl")
        .args(["restart", &unit])
        .output()
        .await;

    Ok(Json(settle(version, "was installed").await))
}

/// Enable and start this version's FPM unit, under whichever name the family uses.
async fn start_fpm(version: &str) {
    let unit = crate::services::pkg::php_fpm_unit_for(version).await;
    let _ = safe_command("systemctl")
        .args(["enable", "--now", &unit])
        .output()
        .await;
}

/// Report on what an install actually achieved, judged by the thing that matters.
///
/// Every caller of this route wants a PHP site to work afterwards, and the only
/// fact that decides that is whether the FPM socket exists — packages installed
/// and units enabled are means, not the end. So the verdict waits briefly for
/// the socket and then says what it found. The window is short because
/// `systemctl enable --now` has already returned by this point; it covers FPM
/// finishing its own startup, not the install.
///
/// Answering `success: false` here is deliberate even though the packages may be
/// perfectly installed: a caller that is told "installed" and then cannot create
/// a PHP site has been told the wrong thing, and that exact sequence is what
/// this route was reported for.
async fn settle(version: &str, what_happened: &str) -> InstallResponse {
    for _ in 0..25 {
        if socket_exists(version).await {
            return InstallResponse {
                success: true,
                message: format!("PHP {version} {what_happened} and PHP-FPM is running"),
                version: version.to_string(),
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    let unit = crate::services::pkg::php_fpm_unit_for(version).await;
    InstallResponse {
        success: false,
        message: format!(
            "PHP {version} {what_happened}, but PHP-FPM did not open its socket, so PHP sites \
             on this version will not work yet. Check `systemctl status {unit}` and \
             `journalctl -u {unit}` on the server."
        ),
        version: version.to_string(),
    }
}

/// Held for the whole of a PHP install or removal. The installer first reads
/// which PHP the host has and then picks system package or Remi: two requests
/// reading "none" both claim the system module stream and one fails. The
/// package lock in `safe_cmd` covers single commands, not that decision.
pub(crate) static PHP_CHANGE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// POST /php/install — Install a PHP version with common extensions.
async fn install_version(
    Json(body): Json<InstallRequest>,
) -> Result<Json<InstallResponse>, (StatusCode, Json<InstallResponse>)> {
    let _php = PHP_CHANGE.lock().await;
    let version = body.version.trim();

    if !ALLOWED_VERSIONS.contains(&version) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(InstallResponse {
                success: false,
                message: format!("Invalid version. Allowed: {}", ALLOWED_VERSIONS.join(", ")),
                version: version.to_string(),
            }),
        ));
    }

    // Already installed — but that is not the question anyone is asking.
    //
    // `is_installed` reads the PACKAGE database, while everything downstream of
    // an install cares about the SOCKET: `nginx.rs` refuses to write a PHP vhost
    // when `/run/php/php{v}-fpm.sock` is missing, and that guard is what sends
    // people here in the first place. A box whose php8.3-fpm unit is installed
    // and stopped satisfied this branch, so the install reported success and the
    // very next action — the switch that prompted it — failed again with the
    // same message. Start the unit and let the socket answer.
    if is_installed(version).await {
        start_fpm(version).await;
        return Ok(Json(settle(version, "was already installed").await));
    }

    // On RPM distributions (EL9, EL10, Fedora):
    // - If no system `php-fpm` is installed yet and the distro's own repos offer
    //   the requested version (EL9 module stream or EL10/Fedora non-modular
    //   AppStream), install it natively without adding a third-party repo.
    // - Otherwise (either the version isn't in distro repos, e.g. PHP 8.4/8.5 on
    //   EL10, OR a different system PHP version is already installed and we need
    //   this version in parallel), install via Remi SCL (`php{XY}-php-fpm`).
    if crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm {
        let streams = crate::services::pkg::php_streams().await;
        let system_php = crate::services::pkg::installed_php_version().await;
        let available_native = if system_php.is_none() && streams.is_empty() {
            crate::services::pkg::available_rpm_php_version().await
        } else {
            None
        };
        if !rpm_install_requires_remi(
            version,
            system_php.as_deref(),
            &streams,
            available_native.as_deref(),
        ) {
            return install_version_rpm(version, !streams.is_empty()).await;
        }
        return install_version_remi(version).await;
    }

    // Ensure php{version}-fpm is available from some apt source. On Debian 13
    // and Ubuntu 24.04 the requested version may already be in the default
    // repo. If not, configure a 3rd-party repo: deb.sury.org for Debian,
    // ppa:ondrej/php for Ubuntu. (Pre-v2.8.16 used Ondrej PPA for both,
    // which doesn't work on Debian — packages aren't built for trixie.)
    let pkg_available = safe_command("bash")
        .args(["-c", &format!("apt-cache show php{version}-fpm 2>/dev/null | grep -q '^Package:'")])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !pkg_available {
        let osr = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let parse = |key: &str| -> String {
            osr.lines()
                .find_map(|l| l.strip_prefix(&format!("{key}=")))
                .map(|v| v.trim_matches('"').to_string())
                .unwrap_or_default()
        };
        let os_id = parse("ID");
        let codename = parse("VERSION_CODENAME");

        // Each repo script: (1) pre-checks that the 3rd-party repo actually
        // publishes for this release — brand-new distro releases lag behind
        // (ppa:ondrej/php had no Ubuntu 26.04 builds at that release's
        // launch); (2) verifies the requested version exists after adding.
        // Failing either way exits non-zero, and the failure branch below
        // REMOVES the added source — a dead source left behind breaks every
        // later `apt-get update` on the box with a 404.
        let repo_cmd = if os_id == "debian" && !codename.is_empty() {
            tracing::info!("Adding deb.sury.org repo for Debian ({codename})...");
            format!(
                "curl -sfI --max-time 15 https://packages.sury.org/php/dists/{codename}/Release > /dev/null || \
                     {{ echo 'deb.sury.org publishes no PHP packages for Debian {codename} yet' >&2; exit 42; }}; \
                 apt-get update -qq && apt-get install -y -qq apt-transport-https lsb-release ca-certificates curl gnupg && \
                 curl -sSLo /usr/share/keyrings/deb.sury.org-php.gpg https://packages.sury.org/php/apt.gpg && \
                 echo 'deb [signed-by=/usr/share/keyrings/deb.sury.org-php.gpg] https://packages.sury.org/php/ {codename} main' > /etc/apt/sources.list.d/sury-php.list && \
                 apt-get update -qq && \
                 {{ apt-cache policy php{version}-fpm 2>/dev/null | grep -q 'Candidate: [0-9]' || \
                     {{ echo 'php{version}-fpm is still unavailable after adding deb.sury.org' >&2; exit 43; }}; }}"
            )
        } else if os_id == "ubuntu" && !codename.is_empty() {
            tracing::info!("Adding ppa:ondrej/php for Ubuntu ({codename})...");
            format!(
                "curl -sfI --max-time 15 https://ppa.launchpadcontent.net/ondrej/php/ubuntu/dists/{codename}/Release > /dev/null || \
                     {{ echo 'ppa:ondrej/php publishes no packages for Ubuntu {codename} yet' >&2; exit 42; }}; \
                 apt-get update -qq && apt-get install -y -qq software-properties-common && \
                 add-apt-repository -y ppa:ondrej/php && apt-get update -qq && \
                 {{ apt-cache policy php{version}-fpm 2>/dev/null | grep -q 'Candidate: [0-9]' || \
                     {{ echo 'php{version}-fpm is still unavailable after adding ppa:ondrej/php' >&2; exit 43; }}; }}"
            )
        } else {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(InstallResponse {
                    success: false,
                    message: format!("Unsupported distro for PHP install: ID='{os_id}'. Install PHP {version} manually."),
                    version: version.to_string(),
                }),
            ));
        };

        let repo_result = safe_command_unsandboxed("bash", &[])
            .args(["-c", &repo_cmd])
            .output()
            .await;

        match repo_result {
            Ok(o) if !o.status.success() => {
                // Roll the source back so a failed attempt can't poison apt.
                let _ = safe_command_unsandboxed("bash", &[])
                    .args(["-c",
                        "rm -f /etc/apt/sources.list.d/sury-php.list \
                               /etc/apt/sources.list.d/ondrej-ubuntu-php-*.sources \
                               /etc/apt/sources.list.d/ondrej-ubuntu-php-*.list; \
                         apt-get update -qq || true"])
                    .output()
                    .await;
                let err = String::from_utf8_lossy(&o.stderr);
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(InstallResponse {
                        success: false,
                        message: format!("Failed to configure PHP repo: {err}"),
                        version: version.to_string(),
                    }),
                ));
            }
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(InstallResponse {
                        success: false,
                        message: format!("Failed to configure PHP repo: {e}"),
                        version: version.to_string(),
                    }),
                ));
            }
            Ok(_) => {}
        }
    }

    // Core first (must succeed), then every extension this apt source has a
    // real candidate for. `apt-cache show` is not enough — a package can
    // keep a stanza while its Candidate is "(none)" (php-opcache on Ubuntu
    // 26.04, where OPcache became built-in) and one dead name fails the
    // whole apt transaction.
    let ext_names = COMMON_EXTENSIONS.join(" ");
    let install_cmd = format!(
        "set -e; export DEBIAN_FRONTEND=noninteractive; \
         apt-get install -y -qq php{version}-fpm php{version}-cli php{version}-common; \
         avail=''; \
         for e in {ext_names}; do \
             p=\"php{version}-$e\"; \
             c=$(apt-cache policy \"$p\" 2>/dev/null | sed -n 's/^  Candidate: //p'); \
             if [ -n \"$c\" ] && [ \"$c\" != '(none)' ]; then avail=\"$avail $p\"; fi; \
         done; \
         if [ -n \"$avail\" ]; then apt-get install -y -qq $avail; fi"
    );

    tracing::info!("Installing PHP {version} (core + available extensions)");

    // `output_with_timeout` (not a caller-side `tokio::time::timeout` around
    // plain `.output()`) is load-bearing here: on expiry it also stops the
    // transient systemd unit the privileged apt transaction actually runs
    // in, which a caller-side timeout alone cannot reach (see safe_cmd.rs's
    // own doc comment) — the exact orphaned-transaction class v2.213.0
    // fixed for every pkg.rs call site, extended here.
    let output = safe_command_unsandboxed("bash", &[])
        .args(["-c", &install_cmd])
        .output_with_timeout(std::time::Duration::from_secs(300))
        .await;

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(InstallResponse {
                    success: false,
                    message: e,
                    version: version.to_string(),
                }),
            ));
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(InstallResponse {
                success: false,
                message: format!("apt install failed:\n{stdout}\n{stderr}"),
                version: version.to_string(),
            }),
        ));
    }

    write_php_security_ini().await;

    // Enable and start FPM service
    start_fpm(version).await;

    tracing::info!("PHP {version} installed and started");

    Ok(Json(
        settle(version, "was installed with FPM and all available extensions").await,
    ))
}

// ──────────────────────────────────────────────────────────────
// PHP Extensions Manager
// ──────────────────────────────────────────────────────────────

type PhpApiErr = (StatusCode, Json<serde_json::Value>);

fn php_api_err(status: StatusCode, msg: &str) -> PhpApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

/// Parse one line of `dnf list --available` or `apt-cache search` output into a
/// logical PHP extension name, excluding base/debug/devel packages.
fn parse_available_extension(line: &str, prefix: &str, rpm: bool) -> Option<String> {
    let pkg = line.split_whitespace().next()?;
    // dnf prints `php-gd.x86_64` / `php85-php-pecl-imagick.x86_64`;
    // apt-cache prints bare `php8.3-gd` whose dot belongs to the version, so
    // only strip `.arch` on RPM.
    let pkg = if rpm {
        pkg.rsplit_once('.').map(|(n, _)| n).unwrap_or(pkg)
    } else {
        pkg
    };
    let ext = pkg.strip_prefix(prefix)?;
    if ext.is_empty()
        || [
            "common",
            "cli",
            "fpm",
            "dev",
            "dbg",
            "devel",
            "phpdbg",
            "embedded",
            "litespeed",
        ]
        .contains(&ext)
        || ext.ends_with("-devel")
        || ext.ends_with("-debuginfo")
        || ext.ends_with("-debugsource")
    {
        return None;
    }
    Some(ext.to_string())
}

/// GET /php/extensions/{version} — List installed PHP extensions.
async fn list_extensions(Path(version): Path<String>) -> Result<Json<serde_json::Value>, PhpApiErr> {
    if !ALLOWED_VERSIONS.contains(&version.as_str()) {
        return Err(php_api_err(StatusCode::BAD_REQUEST, &format!("Invalid PHP version. Allowed: {}", ALLOWED_VERSIONS.join(", "))));
    }

    let is_remi = crate::services::pkg::is_remi_php_installed(&version).await;
    let php_bin = if is_remi {
        crate::services::pkg::remi_php_cli_bin(&version).unwrap_or_else(|| "php".to_string())
    } else {
        let versioned = format!("/usr/bin/php{version}");
        if std::path::Path::new(&versioned).exists() {
            versioned
        } else {
            "php".to_string()
        }
    };

    // List all installed extensions
    let output = safe_command(&php_bin)
        .args(["-d", "error_reporting=0", "-m"])
        .env("PATH", "/usr/bin:/usr/sbin:/bin")
        .output().await
        .map_err(|e| php_api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let extensions: Vec<String> = stdout.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('['))
        .map(|l| l.trim().to_lowercase())
        .collect();

    // List available (installable) extensions. The query differs per family and
    // so does the prefix to strip: Debian's packages are `php8.3-gd`, Remi SCL's
    // are `php84-php-gd`, and system RHEL packages are `php-gd`.
    let rpm = crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm;
    let query_timeout = std::time::Duration::from_secs(60);
    let (prefix, avail_output) = if rpm {
        let pfx = if is_remi {
            format!(
                "{}-php-",
                crate::services::pkg::remi_php_prefix(&version).unwrap_or_default()
            )
        } else {
            "php-".to_string()
        };
        let glob = format!("{pfx}*");
        (
            pfx,
            crate::services::pkg::dnf_query(
                "dnf",
                &["--setopt=skip_if_unavailable=True", "-q", "list", "--available", &glob],
            )
            .await,
        )
    } else {
        (
            format!("php{version}-"),
            match tokio::time::timeout(
                query_timeout,
                safe_command("apt-cache")
                    .args(["search", &format!("php{version}-")])
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(_) => Err("apt-cache search timed out after 60s".to_string()),
            },
        )
    };

    let avail_stdout = match avail_output {
        Ok(o) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => {
            tracing::warn!(
                status = ?o.status.code(),
                stderr = %String::from_utf8_lossy(&o.stderr).trim(),
                "Available PHP extension query exited with non-zero status"
            );
            None
        }
        Err(e) => {
            tracing::warn!("Available PHP extension query failed: {e}");
            None
        }
    };

    let mut available: Vec<String> = avail_stdout
        .map(|out| {
            out.lines()
                .filter_map(|l| parse_available_extension(l, prefix.as_str(), rpm))
                .collect()
        })
        .unwrap_or_default();
    available.sort();
    available.dedup();

    Ok(Json(serde_json::json!({ "installed": extensions, "available": available, "version": version })))
}

/// POST /php/extensions/install — Install a PHP extension.
async fn install_extension(Json(body): Json<serde_json::Value>) -> Result<Json<serde_json::Value>, PhpApiErr> {
    let version = body.get("version").and_then(|v| v.as_str()).unwrap_or("8.3");
    let extension = body.get("extension").and_then(|v| v.as_str()).unwrap_or("");

    if !ALLOWED_VERSIONS.contains(&version) {
        return Err(php_api_err(StatusCode::BAD_REQUEST, &format!("Invalid PHP version. Allowed: {}", ALLOWED_VERSIONS.join(", "))));
    }

    if extension.is_empty() || !extension.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(php_api_err(StatusCode::BAD_REQUEST, "Invalid extension name"));
    }

    let package = if crate::services::pkg::is_remi_php_installed(version).await {
        crate::services::pkg::remi_php_pkg_name(version, extension)
            .unwrap_or_else(|| format!("php{version}-{extension}"))
    } else if crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm {
        format!("php-{extension}")
    } else {
        format!("php{version}-{extension}")
    };
    tracing::info!("Installing PHP extension: {package}");

    crate::services::pkg::install(&[&package])
        .await
        .map_err(|e| php_api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Install failed: {e}")))?;

    // Restart PHP-FPM under whichever unit name this family uses.
    let unit = crate::services::pkg::php_fpm_unit_for(version).await;
    let _ = safe_command("systemctl").args(["restart", &unit]).output().await;

    tracing::info!("PHP extension installed: {package}");
    Ok(Json(serde_json::json!({ "ok": true, "package": package })))
}

/// POST /php/uninstall — Remove a PHP version and all its extensions.
async fn uninstall_version(
    Json(body): Json<InstallRequest>,
) -> Result<Json<InstallResponse>, (StatusCode, Json<InstallResponse>)> {
    let _php = PHP_CHANGE.lock().await;
    let version = body.version.trim();

    if !ALLOWED_VERSIONS.contains(&version) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(InstallResponse {
                success: false,
                message: format!("Invalid version. Allowed: {}", ALLOWED_VERSIONS.join(", ")),
                version: version.to_string(),
            }),
        ));
    }

    // Check if installed
    if !is_installed(version).await {
        return Ok(Json(InstallResponse {
            success: true,
            message: format!("PHP {version} is not installed"),
            version: version.to_string(),
        }));
    }

    let is_remi = crate::services::pkg::is_remi_php_installed(version).await;

    // 1. Stop and disable FPM service
    let unit = crate::services::pkg::php_fpm_unit_for(version).await;
    let _ = safe_command("systemctl").args(["stop", &unit]).output().await;
    let _ = safe_command("systemctl").args(["disable", &unit]).output().await;

    // 2. Purge all PHP packages for this version. Remi SCL installs are scoped
    // per version (`php84-php-*`) so removing one never touches system PHP or
    // other parallel Remi versions.
    tracing::info!("Uninstalling PHP {version}...");
    let purge_cmd = if crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm {
        if is_remi {
            let prefix = crate::services::pkg::remi_php_prefix(version).unwrap_or_default();
            format!("dnf remove -y '{prefix}-php-*' 2>&1")
        } else {
            "dnf remove -y 'php-*' 2>&1".to_string()
        }
    } else {
        format!("apt-get purge -y php{version}-* 2>&1")
    };
    // See install_version above: output_with_timeout also stops the
    // transient unit the purge actually runs in, which a caller-side
    // timeout cannot reach.
    let output = safe_command_unsandboxed("bash", &[])
        .args(["-c", &purge_cmd])
        .output_with_timeout(std::time::Duration::from_secs(300))
        .await;

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(InstallResponse {
                    success: false,
                    message: e,
                    version: version.to_string(),
                }),
            ));
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(InstallResponse {
                success: false,
                message: format!("PHP package removal failed:\n{stdout}\n{stderr}"),
                version: version.to_string(),
            }),
        ));
    }

    // 3. Autoremove. apt leaves orphans behind after a purge; dnf's `remove`
    // already takes unused dependencies with it, so there is nothing to call.
    if crate::services::pkg::manager().await != crate::services::pkg::PkgMgr::Rpm {
        let _ = safe_command_unsandboxed("bash", &[])
            .args(["-c", "apt-get autoremove -y 2>&1"])
            .output_with_timeout(std::time::Duration::from_secs(300))
            .await;
    }

    tracing::info!("PHP {version} uninstalled");

    Ok(Json(InstallResponse {
        success: true,
        message: format!("PHP {version} has been uninstalled"),
        version: version.to_string(),
    }))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/php/versions", get(list_versions))
        .route("/php/install", post(install_version))
        .route("/php/uninstall", post(uninstall_version))
        // PHP Extensions
        .route("/php/extensions/{version}", get(list_extensions))
        .route("/php/extensions/install", post(install_extension))
}

#[cfg(test)]
mod tests {
    #[test]
    fn discover_php_ini_dirs_ignores_bare_dirs_without_php_ini() {
        let root = std::env::temp_dir().join(format!(
            "dockpanel-php-sec-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(root.join("etc/php.d")).unwrap();
        std::fs::create_dir_all(root.join("etc/php/8.3/fpm/conf.d")).unwrap();
        std::fs::create_dir_all(root.join("etc/opt/remi/php84/php.d")).unwrap();
        assert!(super::discover_php_ini_dirs_from(&root).is_empty());

        std::fs::write(root.join("etc/php.ini"), "; rpm").unwrap();
        std::fs::write(root.join("etc/php/8.3/fpm/php.ini"), "; deb").unwrap();
        std::fs::write(root.join("etc/opt/remi/php84/php.ini"), "; remi").unwrap();

        let found = super::discover_php_ini_dirs_from(&root);
        assert_eq!(found.len(), 3);
        let _ = std::fs::remove_dir_all(&root);
    }

    use super::{parse_available_extension, rpm_install_requires_remi};

    #[test]
    fn native_rpm_php_never_requires_remi_while_non_native_or_parallel_does() {
        let el9_streams = vec!["8.1".to_string(), "8.2".to_string(), "8.3".to_string()];
        // EL9 native streams with no system PHP -> native install, never Remi.
        assert!(!rpm_install_requires_remi("8.3", None, &el9_streams, None));
        assert!(!rpm_install_requires_remi("8.2", None, &el9_streams, None));
        // EL9 non-native version -> Remi.
        assert!(rpm_install_requires_remi("8.4", None, &el9_streams, None));
        assert!(rpm_install_requires_remi("8.5", None, &el9_streams, None));
        // EL9 second parallel version when system PHP 8.2 is already installed -> Remi.
        assert!(rpm_install_requires_remi("8.3", Some("8.2"), &el9_streams, None));

        // EL10 / Fedora non-modular AppStream -> native 8.3 never requires Remi.
        assert!(!rpm_install_requires_remi("8.3", None, &[], Some("8.3")));
        // EL10 non-native 8.4/8.5 -> Remi.
        assert!(rpm_install_requires_remi("8.4", None, &[], Some("8.3")));
        assert!(rpm_install_requires_remi("8.5", None, &[], Some("8.3")));
        // Parallel version when system PHP 8.3 is already installed -> Remi.
        assert!(rpm_install_requires_remi("8.4", Some("8.3"), &[], Some("8.3")));
    }

    #[test]
    fn parse_debian_extension_keeps_dotted_version_prefix() {
        assert_eq!(
            parse_available_extension("php8.3-gd - GD module for PHP", "php8.3-", false),
            Some("gd".to_string())
        );
        assert_eq!(
            parse_available_extension(
                "php8.3-fpm - server-side, HTML-embedded scripting language",
                "php8.3-",
                false
            ),
            None
        );
        assert_eq!(
            parse_available_extension("php8.3-phpdbg - interactive debugger", "php8.3-", false),
            None
        );
    }

    #[test]
    fn parse_rpm_and_remi_extensions_strip_arch_and_filter_non_extensions() {
        assert_eq!(
            parse_available_extension(
                "php85-php-pecl-imagick.x86_64    3.7.0-1.el10.remi    remi-safe",
                "php85-php-",
                true
            ),
            Some("pecl-imagick".to_string())
        );
        assert_eq!(
            parse_available_extension(
                "php85-php-phpdbg.x86_64    8.5.0-1.el10.remi    remi-safe",
                "php85-php-",
                true
            ),
            None
        );
        assert_eq!(
            parse_available_extension(
                "php-soap.x86_64    8.3.19-1.el10    appstream",
                "php-",
                true
            ),
            Some("soap".to_string())
        );
        assert_eq!(
            parse_available_extension(
                "php85-php-pecl-imagick-devel.x86_64    3.7.0-1.el10.remi    remi-safe",
                "php85-php-",
                true
            ),
            None
        );
        assert_eq!(
            parse_available_extension(
                "php-gd-debuginfo.x86_64    8.3.19-1.el10    appstream-debuginfo",
                "php-",
                true
            ),
            None
        );
        assert_eq!(
            parse_available_extension(
                "php-gd-debugsource.x86_64    8.3.19-1.el10    appstream-debuginfo",
                "php-",
                true
            ),
            None
        );
        assert_eq!(
            parse_available_extension(
                "php85-php-embedded.x86_64    8.5.0-1.el10.remi    remi-safe",
                "php85-php-",
                true
            ),
            None
        );
        assert_eq!(
            parse_available_extension(
                "php85-php-litespeed.x86_64    8.5.0-1.el10.remi    remi-safe",
                "php85-php-",
                true
            ),
            None
        );
    }
}
