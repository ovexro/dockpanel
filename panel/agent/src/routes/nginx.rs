use crate::safe_cmd::{safe_command, safe_command_sync};

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};

use super::{is_valid_domain, AppState};
use crate::services;
use crate::services::nginx::{restore_note, restore_or_remove};
use crate::services::ssl;

#[derive(Deserialize)]
pub struct SiteConfig {
    /// Site runtime: "static", "php", "proxy"
    pub runtime: String,
    /// Document root (for static/PHP) relative to site dir
    pub root: Option<String>,
    /// Upstream port (for proxy/Docker sites)
    pub proxy_port: Option<u16>,
    /// PHP-FPM socket path (for PHP sites)
    pub php_socket: Option<String>,
    /// Whether SSL is enabled
    pub ssl: Option<bool>,
    /// SSL certificate path
    pub ssl_cert: Option<String>,
    /// SSL key path
    pub ssl_key: Option<String>,
    /// Rate limit: requests per second per IP (None = no limit)
    pub rate_limit: Option<u32>,
    /// Max upload body size in MB
    pub max_upload_mb: Option<u32>,
    /// PHP memory_limit in MB (for PHP-FPM pool config)
    pub php_memory_mb: Option<u32>,
    /// PHP-FPM pm.max_children
    pub php_max_workers: Option<u32>,
    /// Custom nginx directives injected into server block
    pub custom_nginx: Option<String>,
    /// PHP framework preset: "laravel", "wordpress", "drupal", "joomla", "symfony", "codeigniter", "magento", "generic"
    pub php_preset: Option<String>,
    /// App start command (for node/python runtimes)
    #[serde(default)]
    pub app_command: Option<String>,
    /// Enable FastCGI cache for PHP sites
    #[serde(default)]
    pub fastcgi_cache: Option<bool>,
    /// Enable Redis object cache for PHP sites
    #[serde(default)]
    pub redis_cache: Option<bool>,
    /// Redis DB number (0-15) for per-site isolation
    #[serde(default)]
    pub redis_db: Option<i32>,
    /// Enable WAF (ModSecurity) for this site
    #[serde(default)]
    pub waf_enabled: Option<bool>,
    /// WAF mode: "detection" (log only) or "prevention" (block)
    #[serde(default)]
    pub waf_mode: Option<String>,
    /// Content-Security-Policy header value
    #[serde(default)]
    pub csp_policy: Option<String>,
    /// Permissions-Policy header value
    #[serde(default)]
    pub permissions_policy: Option<String>,
    /// Bot protection mode: "off", "rate-limit", "challenge", "block"
    #[serde(default)]
    pub bot_protection: Option<String>,
    /// X-Frame-Options mode: "SAMEORIGIN" (default), "DENY", or "off" (defer to upstream).
    #[serde(default)]
    pub x_frame_options: Option<String>,
    /// Managed app MemoryMax limit in MB (64..=16384, default 512).
    #[serde(default)]
    pub app_memory_mb: Option<u32>,
    /// Managed app CPUQuota percentage (10..=800, default 100).
    #[serde(default)]
    pub app_cpu_quota: Option<u32>,
    /// PHP-FPM pool user (SFTP-enabled sites only — see `services::sftp_accounts`).
    /// `None` keeps the shared `www-data` identity every other site uses.
    #[serde(default)]
    pub pool_user: Option<String>,
    #[serde(default)]
    pub pool_group: Option<String>,
}

#[derive(Serialize)]
struct NginxResponse {
    success: bool,
    message: String,
}

#[derive(Serialize)]
struct NginxTestResponse {
    success: bool,
    output: String,
}

#[derive(Serialize)]
struct SiteStatusResponse {
    domain: String,
    config_exists: bool,
    ssl_enabled: bool,
    ssl_cert_path: Option<String>,
    ssl_expiry: Option<String>,
}

/// A caller-supplied document root must be a path strictly under `/var/www/`.
fn document_root_is_allowed(root: &str) -> bool {
    root.starts_with("/var/www/") && !root.contains("..")
}

#[derive(Deserialize)]
struct PutSiteQuery {
    /// The panel sets this when it creates a site. The domain has no owner at that
    /// point, so nothing kept on disk under its name belongs to the new one.
    #[serde(default)]
    new_site: bool,
}

/// PUT /nginx/sites/:domain — Create or update site nginx config.
async fn put_site(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    axum::extract::Query(query): axum::extract::Query<PutSiteQuery>,
    Json(mut config): Json<SiteConfig>,
) -> Result<Json<NginxResponse>, (StatusCode, Json<NginxResponse>)> {
    // Validate domain format
    if !is_valid_domain(&domain) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(NginxResponse {
                success: false,
                message: "Invalid domain format".into(),
            }),
        ));
    }

    // Validate the document root BEFORE anything is written. This check used to
    // sit after the vhost had been renamed into service, so a refused root still
    // left a vhost (and, for node/python, a systemd unit) behind a 400.
    if let Some(ref root) = config.root
        && !document_root_is_allowed(root)
    {
        return Err((StatusCode::BAD_REQUEST, Json(NginxResponse {
            success: false,
            message: "Document root must be under /var/www/".into(),
        })));
    }

    let _site_guard = crate::site_lock::try_lock_site(&domain).ok_or_else(|| {
        (StatusCode::CONFLICT, Json(NginxResponse {
            success: false, message: "Site is busy; retry after deployment".into(),
        }))
    })?;

    // Create app service for node/python/rust runtimes
    if matches!(config.runtime.as_str(), "node" | "python" | "rust") {
        if let (Some(cmd), Some(port)) = (&config.app_command, config.proxy_port) {
            let memory_mb = config.app_memory_mb.unwrap_or(512);
            let cpu_quota = config.app_cpu_quota.unwrap_or(100);
            if let Err(e) = services::app_process::create_app_service(
                &domain,
                cmd,
                port,
                &config.runtime,
                memory_mb,
                cpu_quota,
            ) {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(NginxResponse {
                        success: false,
                        message: format!("Failed to create app service: {e}"),
                    }),
                ));
            }
        }
    }

    // Validate php_socket path
    if let Some(ref socket) = config.php_socket {
        let socket_path = socket.strip_prefix("unix:").unwrap_or(socket);
        if !socket_path.starts_with("/run/php/") || socket_path.contains("..") {
            return Err((StatusCode::BAD_REQUEST, Json(NginxResponse {
                success: false,
                message: "PHP socket must be under /run/php/".into(),
            })));
        }
    }

    // A caller that names no PHP version gets the template's default socket,
    // which only Debian has. Name the RPM family's own one instead.
    if config.runtime == "php"
        && config.php_socket.is_none()
        && let Some(version) = services::pkg::installed_php_version().await
    {
        // The panel's wire form: resolved to the real path just below.
        config.php_socket = Some(format!("unix:/run/php/php{version}-fpm.sock"));
    }

    // The version the panel asked for. Read before the wire form is replaced by
    // the real socket below, which on the RPM family no longer names it.
    let php_version = config
        .php_socket
        .as_deref()
        .and_then(services::nginx::wire_php_version)
        .map(String::from);

    // Check PHP-FPM socket exists before creating a PHP site
    if config.runtime == "php" {
        if let Some(ref socket) = config.php_socket {
            // Extract socket path (e.g., "unix:/run/php/php8.4-fpm.sock" → "/run/php/php8.4-fpm.sock")
            let socket_path = socket.strip_prefix("unix:").unwrap_or(socket);
            // Extract version to resolve against, not to check literally: the panel
            // always sends the Debian-shaped path above as the wire format, but the
            // REAL socket on a RHEL-family host is a different, unversioned path
            // (`/run/php-fpm/www.sock`) that this literal `Path::exists()` could
            // never see — every PHP site creation on RHEL was rejected as "not
            // installed" even with PHP-FPM correctly installed and running.
            // `resolve_php_fpm_socket` is the same resolver `php.rs::settle()`
            // already uses, so the two routes can't disagree on what's real.
            let version = socket_path
                .strip_prefix("/run/php/php")
                .and_then(|s| s.strip_suffix("-fpm.sock"))
                .unwrap_or("unknown");
            match crate::services::pkg::resolve_php_fpm_socket(version).await {
                Some(real_socket) => config.php_socket = Some(format!("unix:{real_socket}")),
                None => {
                    // Where this used to send people was a dead end. Settings →
                    // Services has one PHP tile with no version on it, and it
                    // reports installed if ANY version is — so on a box with 8.4
                    // the operator was told to go and install 8.3 on a screen
                    // showing "Installed / Uninstall" and no install button at all.
                    // The PHP Version control is the one place that can do this,
                    // and since v2.49.0 it offers the install itself.
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(NginxResponse {
                            success: false,
                            message: format!(
                                "PHP {version} is not installed, or its PHP-FPM service is not \
                                 running. Install it from the PHP Version control on the site — \
                                 it offers any version this server does not have yet."
                            ),
                        }),
                    ));
                }
            }
        }

        // Write PHP-FPM pool config if PHP site with resource limits
        let mut per_site_socket: Option<String> = None;
        if let Some(ref ver) = php_version {
            let memory = config.php_memory_mb.unwrap_or(256);
            let workers = config.php_max_workers.unwrap_or(5);
            let pool_owner = match (config.pool_user.as_deref(), config.pool_group.as_deref()) {
                (Some(u), Some(g)) => Some((u, g)),
                _ => None,
            };
            match services::nginx::write_php_pool_config(&domain, ver, memory, workers, pool_owner).await {
                Err(e) => tracing::warn!("Failed to write PHP pool config for {domain}: {e}"),
                Ok(None) => {}
                Ok(Some(candidate)) => {
                    // Reload PHP-FPM so the new per-site pool is actually picked up.
                    // Non-fatal: reload_php_fpm already swallows reload failures.
                    let _ = services::nginx::reload_php_fpm(ver).await;

                    // ...and then actually POINT the vhost at that pool. Writing the
                    // pool was never enough on its own: the rendered config kept the
                    // SHARED php{ver}-fpm.sock, so every request bypassed the per-site
                    // pool and the "PHP Memory" / "PHP Workers" limits the UI
                    // advertises did nothing — the pool just idled beside the site.
                    // (v2.28.0 fixed the sandbox so the pool gets WRITTEN; the fresh-box
                    // verification then showed nginx still on the shared socket.)
                    //
                    // Fail-safe: only switch once the socket really exists. A reload can
                    // fail or the pool can be rejected, and pointing nginx at a missing
                    // socket would 502 the entire site. If it never appears we keep the
                    // shared socket — degraded exactly as before, rather than broken.
                    for _ in 0..15 {
                        if std::path::Path::new(&candidate).exists() {
                            per_site_socket = Some(format!("unix:{candidate}"));
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    if per_site_socket.is_none() {
                        tracing::warn!(
                            "Per-site PHP-FPM socket {candidate} did not appear after reload; \
                             {domain} stays on the shared pool (per-site PHP limits inactive)"
                        );
                    }
                }
            }
        }
        if let Some(sock) = per_site_socket {
            tracing::info!("{domain} now uses its own PHP-FPM pool ({sock})");
            config.php_socket = Some(sock);
        }
    }

    // Create FastCGI cache directory if enabled.
    // Must succeed: nginx -t calls mkdir() on this path at config-test time and
    // fails the whole reload if the parent doesn't exist. Returning here
    // prevents writing a config we know nginx can't validate (#54-B, v2.8.14).
    if config.fastcgi_cache.unwrap_or(false) && config.runtime == "php" {
        let cache_dir = format!(
            "/var/cache/nginx/fastcgi/{}",
            domain.replace('.', "_")
        );
        if let Err(e) = std::fs::create_dir_all(&cache_dir) {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(NginxResponse {
                    success: false,
                    message: format!(
                        "Failed to create FastCGI cache dir {cache_dir}: {e}. \
                         Ensure /var/cache/nginx is in the agent's ReadWritePaths."
                    ),
                }),
            ));
        }
        // Ensure nginx can write to it
        if let Err(msg) = chown_cache_dir(&cache_dir) {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(NginxResponse { success: false, message: msg }),
            ));
        }
    }

    // Before the render, which reads the body it replaces: a parked file left by an
    // earlier site of this name would take the write and leave the new one offline.
    if query.new_site
        && let Err(e) = services::nginx::remove_domain_leftovers(&domain)
    {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(NginxResponse {
                success: false,
                message: format!("Could not clear what an earlier site of this name left behind: {e}"),
            }),
        ));
    }

    // Render nginx config from template
    let rendered = match services::nginx::render_site_config(&state.templates, &domain, &config) {
        Ok(c) => c,
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(NginxResponse {
                    success: false,
                    message: format!("Template render error: {e}"),
                }),
            ));
        }
    };

    // Write config file atomically (write to .tmp, then rename).
    //
    // `rename` REPLACES whatever is already at this path, and `nginx -t` below is
    // a whole-server check — an unrelated broken vhost anywhere on the box fails
    // it. So the error paths must be able to put back exactly what was here: for
    // four years they deleted instead, under a comment promising a restore, which
    // meant an ordinary settings toggle (PHP version, WAF, headers) on a healthy
    // site could remove that site's config while some *other* vhost was broken.
    // Nothing reloads nginx on that path, so the box kept serving from memory and
    // the loss only surfaced at the next reload.
    //
    // Where it lands is not a constant: a site the operator took offline keeps a
    // stub in service and its real body parked beside it, and writing the render
    // into service would put that site back on the internet. See
    // `services::nginx::vhost_target_between`.
    let target = services::nginx::vhost_target(&domain);
    let config_path = target.path().to_string();
    let previous = services::nginx::capture_previous(&config_path, &domain, &rendered);
    let tmp_path = format!("{config_path}.tmp");
    let write_result = std::fs::write(&tmp_path, &rendered)
        .and_then(|_| std::fs::rename(&tmp_path, &config_path));
    if let Err(e) = write_result {
        std::fs::remove_file(&tmp_path).ok();
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(NginxResponse {
                success: false,
                message: format!("Failed to write config: {e}"),
            }),
        ));
    }
    let prev_proxy_routes = match services::nginx::refresh_proxy_route_security_headers(&domain, &rendered) {
        Ok(prev) => prev,
        Err(e) => {
            tracing::warn!("Failed to refresh proxy route security headers for {domain}: {e}");
            None
        }
    };

    // Create document root with default index.html
    // Nginx templates use: root {{ root }}/{{ domain }}/public (for static/PHP)
    // So we need to create the /public subdirectory for non-proxy runtimes
    let default_root = format!("/var/www/{domain}");
    let doc_root = config.root.as_deref().unwrap_or(&default_root);
    let actual_root =
        crate::services::nginx::document_root_for(doc_root, &config.runtime);
    if let Err(e) = std::fs::create_dir_all(&actual_root) {
        tracing::warn!("Failed to create document root {actual_root}: {e}");
    } else {
        let index_path = format!("{actual_root}/index.html");
        if !std::path::Path::new(&index_path).exists() {
            let _ = std::fs::write(
                &index_path,
                crate::services::nginx::placeholder_page(&domain),
            );
        }
        if config.runtime == "php" {
            if let Err(e) = services::host_env::hand_docroot_to_php(&actual_root) {
                tracing::warn!("Could not hand {actual_root} to the PHP user: {e}");
            }
            services::host_env::label_php_writable_dirs(doc_root).await;
        }
    }

    // A parked body is not in service, so there is nothing for `nginx -t` to read
    // and nothing to reload. Returning the ordinary "configured and nginx
    // reloaded" here would be the sentence that kept this invisible: the panel
    // would report success for a change the operator cannot see, on a site it
    // simultaneously displays as disabled.
    if !target.is_live() {
        tracing::info!("Site {domain} is disabled: saved its configuration to {config_path} and left the maintenance response in service");
        return Ok(Json(NginxResponse {
            success: true,
            message: format!(
                "Site {domain} is disabled — its configuration was saved and takes effect \
                 when the site is enabled. Nginx was not reloaded."
            ),
        }));
    }

    // Test nginx config
    match services::nginx::test_config().await {
        Ok(output) if output.success => {
            // Reload nginx
            if let Err(e) = services::nginx::reload().await {
                if let Some((ref pr_path, ref pr_prev)) = prev_proxy_routes {
                    let _ = restore_or_remove(pr_path, Some(pr_prev));
                }
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(NginxResponse {
                        success: false,
                        message: format!("Config valid but reload failed: {e}"),
                    }),
                ));
            }
            // Auto-configure Fail2Ban jail for this site's access log
            let jail_name = format!("nginx-{}", domain.replace('.', "-"));
            let jail_config = format!(
                "[{jail_name}]\n\
                 enabled = true\n\
                 port = http,https\n\
                 filter = nginx-http-auth\n\
                 logpath = /var/log/nginx/{domain}.access.log\n\
                 maxretry = 10\n\
                 findtime = 300\n\
                 bantime = 3600\n"
            );

            // `jail_name` collapses '.' to '-', which is not injective over the
            // domains `is_valid_domain` accepts, so `a.b.com` and `a-b.com` share
            // one jail file. Writing it unconditionally repointed the existing
            // jail's `logpath` at the other tenant's access log — leaving the
            // first site unprotected while its jail appeared to still exist.
            let jail_path = format!("/etc/fail2ban/jail.d/{jail_name}.conf");
            let jail_is_someone_elses = std::path::Path::new(&jail_path).exists()
                && services::ownership::fail2ban_jail(&jail_path, &domain)
                    == services::ownership::Owner::Theirs;
            if jail_is_someone_elses {
                tracing::warn!(
                    "Not writing {jail_path} for {domain}: it already watches another \
                     domain's access log. Jail names collapse '.' to '-', so these two \
                     domains share one jail file and only the first keeps protection."
                );
            } else if let Ok(()) = std::fs::write(&jail_path, &jail_config) {
                // Reload fail2ban (best-effort)
                let _ = safe_command_sync("systemctl")
                    .args(["reload", "fail2ban"])
                    .output();
                tracing::info!("Auto-configured Fail2Ban jail for {domain}");
            }

            Ok(Json(NginxResponse {
                success: true,
                message: format!("Site {domain} configured and nginx reloaded"),
            }))
        }
        Ok(output) => {
            // Invalid config — put back exactly what was here before.
            let restored = restore_or_remove(&config_path, previous.as_deref());
            if let Some((ref pr_path, ref pr_prev)) = prev_proxy_routes {
                let _ = restore_or_remove(pr_path, Some(pr_prev));
            }
            Err((
                StatusCode::BAD_REQUEST,
                Json(NginxResponse {
                    success: false,
                    message: format!(
                        "Nginx config test failed: {}{}",
                        output.stderr,
                        restore_note(restored)
                    ),
                }),
            ))
        }
        Err(e) => {
            // `nginx -t` did not answer (timeout, missing binary). The rendered
            // config is unproven, so it does not stay — but neither does the
            // previous owner's config get destroyed by our inability to test.
            let restored = restore_or_remove(&config_path, previous.as_deref());
            if let Some((ref pr_path, ref pr_prev)) = prev_proxy_routes {
                let _ = restore_or_remove(pr_path, Some(pr_prev));
            }
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(NginxResponse {
                    success: false,
                    message: format!("Failed to test config: {e}{}", restore_note(restored)),
                }),
            ))
        }
    }
}

#[derive(Deserialize)]
struct AppStatusQuery {
    port: u16,
    /// Right after a start: wait for the app to answer or to die.
    #[serde(default)]
    wait: bool,
}

/// GET /nginx/sites/:domain/app — is a node/python/rust site's app up, and what did it say.
async fn app_status(
    Path(domain): Path<String>,
    axum::extract::Query(query): axum::extract::Query<AppStatusQuery>,
) -> Result<Json<services::app_process::AppStatus>, (StatusCode, String)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, "Invalid domain".into()));
    }
    Ok(Json(services::app_process::app_status(&domain, query.port, query.wait).await))
}

/// POST /nginx/sites/:domain/app/restart — restart a managed app service.
async fn restart_app(
    Path(domain): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_domain(&domain) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid domain" })),
        ));
    }
    match services::app_process::restart_app_service(&domain) {
        Ok(restarted) => Ok(Json(serde_json::json!({
            "ok": true,
            "restarted": restarted,
        }))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Failed to restart app service: {e}") })),
        )),
    }
}

/// DELETE /nginx/sites/:domain — Remove site and all associated resources.
async fn delete_site(
    Path(domain): Path<String>,
) -> Result<Json<NginxResponse>, (StatusCode, Json<NginxResponse>)> {
    if !is_valid_domain(&domain) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(NginxResponse {
                success: false,
                message: "Invalid domain format".into(),
            }),
        ));
    }

    let _site_guard = crate::site_lock::try_lock_site(&domain).ok_or_else(|| {
        (StatusCode::CONFLICT, Json(NginxResponse {
            success: false, message: "Site is busy; retry after deployment".into(),
        }))
    })?;

    let config_path = format!("{}/{domain}.conf", services::nginx::sites_dir());

    // A site can have a parked body and nothing in service (#227: it was written
    // into one an earlier delete had left), or files and no vhost at all (an
    // imported node or python site). Both still have to be deletable.
    let in_service = std::path::Path::new(&config_path).exists();
    let (_, parked) = services::nginx::vhost_paths(&domain);
    let site_dir = format!("/var/www/{domain}");
    if !in_service
        && !std::path::Path::new(&parked).exists()
        && !std::path::Path::new(&site_dir).exists()
    {
        // Not an error: a site row can outlive everything on disk, and the panel
        // must still be able to drop it. Nothing is touched, so a mistyped name
        // cannot take a certificate that belongs to something else.
        return Ok(Json(NginxResponse {
            success: false,
            message: format!("Nothing to remove for {domain}"),
        }));
    }

    if in_service && let Err(e) = std::fs::remove_file(&config_path) {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(NginxResponse {
                success: false,
                message: format!("Failed to remove config: {e}"),
            }),
        ));
    }

    // Reload nginx. With nothing in service there is nothing to reload, and
    // another site's broken config must not keep this one from being deleted.
    if in_service && let Err(e) = services::nginx::reload().await {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(NginxResponse {
                success: false,
                message: format!("Config removed but reload failed: {e}"),
            }),
        ));
    }

    // Clean up all associated resources (best-effort, don't fail the delete)
    // The parked body of a disabled site, the redirect rules and the password
    // files. The next site on this name would otherwise inherit them.
    if let Err(e) = services::nginx::remove_domain_leftovers(&domain) {
        tracing::warn!("Failed to remove leftover files for {domain}: {e}");
    }

    // FastCGI cache directory
    let cache_dir = format!(
        "/var/cache/nginx/fastcgi/{}",
        domain.replace('.', "_")
    );
    if std::path::Path::new(&cache_dir).exists() {
        std::fs::remove_dir_all(&cache_dir).ok();
        tracing::info!("Removed FastCGI cache: {cache_dir}");
    }

    // SSL certificates. A DNS-01 wildcard is provisioned ONCE under the zone
    // apex and every site in the zone points `ssl_certificate` at that one
    // directory, so deleting the apex site used to take the certificate out from
    // under its siblings. That does not fail now — nginx is already serving from
    // memory — it fails at the next `nginx -t` anyone triggers, and leaves nginx
    // down box-wide at the next full restart.
    let ssl_dir = format!("/etc/dockpanel/ssl/{domain}");
    if std::path::Path::new(&ssl_dir).exists() {
        if services::ownership::cert_dir_in_use_elsewhere(&domain) {
            tracing::warn!(
                "Leaving {ssl_dir} in place: another vhost still points at it \
                 (a wildcard shared across the zone)."
            );
        } else if let Err(e) = std::fs::remove_dir_all(&ssl_dir) {
            tracing::warn!("Failed to remove SSL certs for {domain}: {e}");
        } else {
            tracing::info!("Removed SSL certs: {ssl_dir}");
        }
    }

    // PHP-FPM pool configs (all versions)
    for layout in services::fpm_pools::layouts().await {
        let pool_path = layout.config_path(&domain);
        if std::path::Path::new(&pool_path).exists() {
            match services::fpm_pools::remove(&pool_path).await {
                Ok(()) => tracing::info!("Removed PHP pool: {pool_path}"),
                Err(e) => tracing::warn!("{e}"),
            }
            let _ = services::nginx::reload_php_fpm(&layout.version).await;
        }
    }

    // Site files
    if std::path::Path::new(&site_dir).exists() {
        if let Err(e) = std::fs::remove_dir_all(&site_dir) {
            tracing::warn!("Failed to remove site files for {domain}: {e}");
        } else {
            tracing::info!("Removed site files: {site_dir}");
        }
    }

    // Nginx logs
    for suffix in &["access.log", "error.log"] {
        let log_path = format!("/var/log/nginx/{domain}.{suffix}");
        std::fs::remove_file(&log_path).ok();
    }

    // App process service (Node.js/Python/Rust) and background workers
    if let Err(e) = services::app_process::remove_app_service(&domain) {
        tracing::warn!("Failed to remove app service for {domain}: {e}");
    }
    if let Err(e) = services::site_workers::remove_all_workers(&domain) {
        tracing::warn!("Failed to remove background workers for {domain}: {e}");
    }

    // WordPress auto-update cron
    if crate::services::wordpress::is_auto_update_enabled(&domain) {
        crate::services::wordpress::set_auto_update(&domain, false).await.ok();
        tracing::info!("Removed WordPress auto-update cron for {domain}");
    }

    // Fail2Ban jail — same non-injective name as the create side above, so the
    // file at this path may be another domain's brute-force protection. The
    // jail's own `logpath` says which log it watches.
    let jail_name = format!("nginx-{}", domain.replace('.', "-"));
    let jail_path = format!("/etc/fail2ban/jail.d/{jail_name}.conf");
    if std::path::Path::new(&jail_path).exists() {
        if services::ownership::fail2ban_jail(&jail_path, &domain).may_delete() {
            let _ = std::fs::remove_file(&jail_path);
            let _ = safe_command_sync("systemctl")
                .args(["reload", "fail2ban"])
                .output();
            tracing::info!("Removed Fail2Ban jail for {domain}");
        } else {
            tracing::warn!(
                "Leaving {jail_path} in place: it does not watch {domain}'s access \
                 log. Jail names collapse '.' to '-', so this file protects a \
                 different domain."
            );
        }
    }

    Ok(Json(NginxResponse {
        success: true,
        message: format!("Site {domain} removed and nginx reloaded"),
    }))
}

/// POST /nginx/test — Test nginx configuration.
async fn test_nginx() -> Json<NginxTestResponse> {
    match services::nginx::test_config().await {
        Ok(output) => Json(NginxTestResponse {
            success: output.success,
            output: if output.success {
                output.stdout
            } else {
                output.stderr
            },
        }),
        Err(e) => Json(NginxTestResponse {
            success: false,
            output: format!("Error: {e}"),
        }),
    }
}

/// POST /nginx/reload — Reload nginx.
async fn reload_nginx() -> Result<Json<NginxResponse>, (StatusCode, Json<NginxResponse>)> {
    match services::nginx::reload().await {
        Ok(_) => Ok(Json(NginxResponse {
            success: true,
            message: "Nginx reloaded".into(),
        })),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(NginxResponse {
                success: false,
                message: format!("Reload failed: {e}"),
            }),
        )),
    }
}

/// GET /nginx/sites/:domain — Get site status.
async fn get_site(
    Path(domain): Path<String>,
) -> Result<Json<SiteStatusResponse>, (StatusCode, Json<NginxResponse>)> {
    if !is_valid_domain(&domain) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(NginxResponse {
                success: false,
                message: "Invalid domain format".into(),
            }),
        ));
    }

    let config_path = format!("{}/{domain}.conf", services::nginx::sites_dir());
    let ssl_cert_path = format!("/etc/dockpanel/ssl/{domain}/fullchain.pem");
    let config_exists = std::path::Path::new(&config_path).exists();
    let ssl_enabled = std::path::Path::new(&ssl_cert_path).exists();

    let ssl_expiry = if ssl_enabled {
        let status = ssl::get_cert_status(&domain).await;
        status.not_after
    } else {
        None
    };

    Ok(Json(SiteStatusResponse {
        domain,
        config_exists,
        ssl_enabled,
        ssl_cert_path: if ssl_enabled {
            Some(ssl_cert_path)
        } else {
            None
        },
        ssl_expiry,
    }))
}

/// Copy the files directly inside `src` into `dst`, creating `dst`.
///
/// Shallow on purpose: a certificate directory is a flat set of PEMs, and a
/// recursive copy here would be reach this function does not need.
fn copy_dir_shallow(src: &str, dst: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            std::fs::copy(entry.path(), std::path::Path::new(dst).join(entry.file_name()))?;
        }
    }
    Ok(())
}

/// A vhost or pool config with a site's per-site pool renamed. The pool and its
/// socket spell the domain with `_` for `.`, so replacing the domain misses them.
fn rename_pool_names(config: &str, old_domain: &str, new_domain: &str) -> String {
    let (old, new) = (old_domain.replace('.', "_"), new_domain.replace('.', "_"));
    config
        .replace(&format!("-fpm-{old}.sock"), &format!("-fpm-{new}.sock"))
        // The RPM family's pool sockets are named by the pool alone.
        .replace(&format!("/run/php-fpm/{old}.sock"), &format!("/run/php-fpm/{new}.sock"))
        .replace(&format!("[{old}]"), &format!("[{new}]"))
}

/// The backup trees this agent keys by site domain.
///
/// Two trees, two spellings of the same site, and each one is rebuilt from
/// the LIVE domain by whoever reads it — the panel's `backups` table stores a
/// filename and no path at all. So a rename that does not carry these leaves
/// every archive on disk under a name nothing will look up again, while the
/// panel keeps listing the rows and answers a restore with a path that does
/// not exist.
fn domain_backup_trees(old_domain: &str, new_domain: &str) -> Vec<(String, String)> {
    let root = "/var/backups/dockpanel";
    vec![
        (format!("{root}/{old_domain}"), format!("{root}/{new_domain}")),
        (
            format!("{root}/wp-snapshots/{old_domain}"),
            format!("{root}/wp-snapshots/{new_domain}"),
        ),
    ]
}

/// Does anything already live at `path`?
///
/// `NotFound` is the only answer that means "free". Every other error — a
/// permission problem, a dangling mount — answers `true`, because the
/// alternative is moving one tenant's archives on top of something we could not
/// read.
fn dir_is_occupied(path: &str) -> bool {
    match std::fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_some(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// One change the rename made on disk, kept so a rename that fails can put it back.
enum RenameStep {
    /// `from` was renamed to `to`: a directory, a log, a certificate directory,
    /// a redirect or password file, a backup tree, an archive.
    Moved { from: String, to: String },
    /// `new_path` was written with a rewritten copy of `old_path`, and `old_path`
    /// was removed. `displaced` is what `new_path` held before, if anything did;
    /// `vhost` marks the site's own nginx config, the one whose restoration the
    /// error message reports.
    Rewritten { old_path: String, old_content: String, new_path: String, displaced: Option<String>, vhost: bool },
    /// `path` did not exist and was created as a copy of a directory that stays.
    Copied { path: String },
    /// A PHP-FPM pool moved to the new name: its version, old config path, old body.
    Pool { version: String, old_path: String, content: String },
}

/// What a rollback left undone.
struct RollbackReport {
    /// A vhost that already sat at the destination was put back.
    displaced_restored: bool,
    /// Steps that could not be undone, each worded for the operator.
    stuck: Vec<String>,
}

impl RollbackReport {
    /// Sentence appended to the error, so a rename that could not be fully undone
    /// says which files are now under the wrong name.
    fn stuck_note(&self) -> String {
        if self.stuck.is_empty() {
            String::new()
        } else {
            format!(" These could not be put back: {}.", self.stuck.join("; "))
        }
    }
}

/// Everything a rename changed, in the order it changed it.
///
/// Every step that touches the disk goes through here, so the undo cannot drift
/// from the doing. It used to be three copies of a hand-written list that put
/// back the vhost, the pools, the webroot and the backup trees and nothing else:
/// a rename that nginx then rejected left the certificate, the logs, the fail2ban
/// jail, the password and redirect files and the parked vhost under the NEW name.
struct RenameJournal {
    new_domain: String,
    steps: Vec<RenameStep>,
    fail2ban_touched: bool,
}

impl RenameJournal {
    fn new(new_domain: &str) -> Self {
        Self { new_domain: new_domain.to_string(), steps: Vec::new(), fail2ban_touched: false }
    }

    /// Rename `from` to `to`, and remember it only if it happened.
    fn rename(&mut self, from: &str, to: &str) -> std::io::Result<()> {
        std::fs::rename(from, to)?;
        self.steps.push(RenameStep::Moved { from: from.to_string(), to: to.to_string() });
        Ok(())
    }

    /// Move `from` to `to` with its body passed through `edit`, and remember it
    /// only if it happened. For a file whose CONTENT names the old domain, so a
    /// plain rename would leave it pointing at a path that no longer exists.
    fn rename_rewriting(&mut self, from: &str, to: &str, edit: impl Fn(&str) -> String) -> std::io::Result<()> {
        let body = std::fs::read_to_string(from)?;
        let displaced = std::fs::read_to_string(to).ok();
        std::fs::write(to, edit(&body))?;
        self.rewrote(from, &body, to, displaced, false);
        std::fs::remove_file(from).ok();
        Ok(())
    }

    fn rewrote(&mut self, old_path: &str, old_content: &str, new_path: &str, displaced: Option<String>, vhost: bool) {
        self.steps.push(RenameStep::Rewritten {
            old_path: old_path.to_string(),
            old_content: old_content.to_string(),
            new_path: new_path.to_string(),
            displaced,
            vhost,
        });
    }

    fn copied(&mut self, path: &str) {
        self.steps.push(RenameStep::Copied { path: path.to_string() });
    }

    fn pool(&mut self, version: &str, old_path: &str, content: &str) {
        self.steps.push(RenameStep::Pool {
            version: version.to_string(),
            old_path: old_path.to_string(),
            content: content.to_string(),
        });
    }

    /// Put everything back, most recent step first.
    ///
    /// Best-effort by necessity, since it runs on a path that is already failing,
    /// but never silent: a step that cannot be undone is logged at ERROR and
    /// returned, so the error the operator sees names it.
    async fn undo(&self) -> RollbackReport {
        let mut report = RollbackReport { displaced_restored: false, stuck: Vec::new() };
        for step in self.steps.iter().rev() {
            match step {
                RenameStep::Moved { from, to } => {
                    if let Err(e) = std::fs::rename(to, from) {
                        tracing::error!("Rolling back a rename, but {to} could not be put back at {from}: {e}");
                        report.stuck.push(format!("{to} is still at the new name, not at {from} ({e})"));
                    }
                }
                RenameStep::Rewritten { old_path, old_content, new_path, displaced, vhost } => {
                    if let Err(e) = std::fs::write(old_path, old_content) {
                        tracing::error!("Rolling back a rename, but {old_path} could not be rewritten: {e}");
                        report.stuck.push(format!("{old_path} could not be rewritten ({e})"));
                    }
                    let restored = services::nginx::restore_or_remove(new_path, displaced.as_deref());
                    report.displaced_restored |= *vhost && restored;
                }
                RenameStep::Copied { path } => {
                    if let Err(e) = std::fs::remove_dir_all(path) {
                        tracing::error!("Rolling back a rename, but the copy at {path} could not be removed: {e}");
                        report.stuck.push(format!("the copy at {path} was left behind ({e})"));
                    }
                }
                RenameStep::Pool { version, old_path, content } => {
                    let new_pool = services::fpm_pools::pool_name(&self.new_domain);
                    let new_path = std::path::Path::new(old_path).with_file_name(format!("{new_pool}.conf"));
                    let _ = services::fpm_pools::remove(&new_path.to_string_lossy()).await;
                    if let Err(e) = services::fpm_pools::write(old_path, content).await {
                        tracing::error!("Could not restore PHP-FPM pool {old_path}: {e}");
                        report.stuck.push(format!("PHP-FPM pool {old_path} was not restored ({e})"));
                    }
                    if let Err(e) = services::nginx::reload_php_fpm(version).await {
                        tracing::warn!("Failed to reload PHP {version} after restoring its pool: {e}");
                    }
                }
            }
        }
        if self.fail2ban_touched {
            let _ = safe_command_sync("systemctl").args(["reload", "fail2ban"]).output();
        }
        report
    }
}

/// POST /nginx/sites/{domain}/rename — Rename a site's domain.
///
/// Every change goes through a `RenameJournal`, so a rename that fails after the
/// first move puts everything it touched back.
async fn rename_site(
    Path(old_domain): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<NginxResponse>, (StatusCode, Json<NginxResponse>)> {
    if !is_valid_domain(&old_domain) {
        return Err((StatusCode::BAD_REQUEST, Json(NginxResponse {
            success: false, message: "Invalid old domain format".into(),
        })));
    }

    let new_domain = body.get("new_domain")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if !is_valid_domain(new_domain) {
        return Err((StatusCode::BAD_REQUEST, Json(NginxResponse {
            success: false, message: "Invalid new domain format".into(),
        })));
    }

    let _guards = crate::site_lock::lock_sites(&old_domain, new_domain).await;
    let old_conf = format!("{}/{old_domain}.conf", services::nginx::sites_dir());
    if !std::path::Path::new(&old_conf).exists() {
        return Err((StatusCode::NOT_FOUND, Json(NginxResponse {
            success: false, message: format!("No nginx config for {old_domain}"),
        })));
    }

    // 0. Refuse, before anything moves, if a backup tree is already occupied at
    //    the destination.
    //
    //    This is not a hypothetical collision — every completed site delete
    //    manufactures one. The panel writes a pre-delete archive for a site it is
    //    about to remove and records no row for it, then the site row goes and the
    //    cascade takes the backup rows with it. The directory outlives every
    //    record of itself. Rename another site onto that domain and two tenants'
    //    archives become one listing, with no ownership filter between them and a
    //    restore one click away.
    //
    //    Refusing costs the operator one directory they can inspect and remove.
    //    Merging costs them somebody else's site restored over their webroot.
    let backup_trees = domain_backup_trees(&old_domain, new_domain);
    for (old_tree, new_tree) in &backup_trees {
        if std::path::Path::new(old_tree).exists() && dir_is_occupied(new_tree) {
            return Err((StatusCode::CONFLICT, Json(NginxResponse {
                success: false,
                message: format!(
                    "{new_tree} already holds files. {old_domain} has backups that must move \
                     there, and merging them would put two sites' archives in one listing. \
                     Move or delete that directory, then rename again."
                ),
            })));
        }
    }

    // Read before anything moves: the owner marker names the old domain.
    let sftp_uid = services::sftp_accounts::account_of(&old_domain);

    let mut journal = RenameJournal::new(new_domain);

    // 1. Rename site directory
    let old_dir = format!("/var/www/{old_domain}");
    let new_dir = format!("/var/www/{new_domain}");
    if std::path::Path::new(&old_dir).exists() {
        if let Err(e) = journal.rename(&old_dir, &new_dir) {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, Json(NginxResponse {
                success: false, message: format!("Failed to rename site directory: {e}"),
            })));
        }
        tracing::info!("Renamed site dir: {old_dir} → {new_dir}");
    }

    // 2. Read nginx config and replace domain references
    let config_content = std::fs::read_to_string(&old_conf).unwrap_or_default();
    let new_content = rename_pool_names(&config_content, &old_domain, new_domain)
        .replace(&old_domain, new_domain);

    // 3. Write new nginx config.
    //
    // Snapshot the destination first. This is the writer the v2.52.0
    // `restore_or_remove` retrofit missed, and it replaces a path that
    // `domain_claim` cannot vouch for: the claim guard clears a name against
    // `sites`, `git_deploys` and Docker-app labels, and never looks at the
    // filesystem — so a vhost the OPERATOR wrote by hand (`webmail.example.com`,
    // a legacy config predating the panel) is claimable, and was silently
    // overwritten here and then bare-deleted on rollback. The tenant's own
    // config came back; the operator's never existed anywhere else.
    let new_conf = format!("{}/{new_domain}.conf", services::nginx::sites_dir());
    let displaced = std::fs::read_to_string(&new_conf).ok();
    if let Some(ref bytes) = displaced {
        tracing::warn!(
            "Renaming {old_domain} onto {new_domain} is replacing an existing vhost \
             at {new_conf} ({} bytes) that no site, git deploy or Docker app claims.",
            bytes.len()
        );
    }
    if let Err(e) = std::fs::write(&new_conf, &new_content) {
        // The write may have left a partial file, and the old vhost is untouched.
        services::nginx::restore_or_remove(&new_conf, displaced.as_deref());
        let report = journal.undo().await;
        return Err((StatusCode::INTERNAL_SERVER_ERROR, Json(NginxResponse {
            success: false, message: format!("Failed to write new config: {e}.{}", report.stuck_note()),
        })));
    }
    journal.rewrote(&old_conf, &config_content, &new_conf, displaced.clone(), true);

    // 4. Remove old config
    std::fs::remove_file(&old_conf).ok();

    // 4b. Carry the parked body across too, if this site is disabled.
    //
    // What step 3 just rewrote is whatever nginx has in service, and for a
    // disabled site that is the maintenance stub — which would leave the real
    // body parked under the OLD name, where enabling the site will never look.
    // The site becomes unenableable through the panel while its configuration
    // sits on disk under a name nothing reads.
    let (_, old_parked) = services::nginx::vhost_paths(&old_domain);
    let (_, new_parked) = services::nginx::vhost_paths(new_domain);
    if std::path::Path::new(&old_parked).exists() {
        match std::fs::read_to_string(&old_parked) {
            Ok(parked) => {
                let carried = rename_pool_names(&parked, &old_domain, new_domain)
                    .replace(&old_domain, new_domain);
                let displaced_parked = std::fs::read_to_string(&new_parked).ok();
                if std::fs::write(&new_parked, &carried).is_ok() {
                    journal.rewrote(&old_parked, &parked, &new_parked, displaced_parked, false);
                    std::fs::remove_file(&old_parked).ok();
                    tracing::info!(
                        "Carried the parked configuration for disabled site {old_domain} over to {new_domain}"
                    );
                } else {
                    tracing::warn!(
                        "Could not carry the parked configuration for disabled site {old_domain} \
                         over to {new_parked} — it can still be enabled under its old name"
                    );
                }
            }
            Err(e) => tracing::warn!(
                "Could not read the parked configuration for disabled site {old_domain}: {e}"
            ),
        }
    }

    // 5. Rename SSL certificates directory.
    //
    // A DNS-01 wildcard is issued once under the zone apex and every site in the
    // zone points its `ssl_certificate` at that one directory. MOVING it because
    // one of those sites was renamed leaves all the others pointing at a path
    // that no longer exists — which does not fail now, because nginx is already
    // serving from memory, but fails the next `nginx -t` anybody triggers and
    // leaves nginx down at the next restart, for every site on the box. v2.53.0
    // guarded the delete paths against exactly this and did not reach the rename.
    //
    // When it is shared we copy instead of moving: the renamed site's vhost was
    // rewritten to the new path two steps ago, so leaving the directory alone
    // would take the whole server's config invalid — the same outage from the
    // other side. A copy is a duplicate that renewal will not refresh, and that
    // is worth saying out loud rather than discovering at expiry.
    let old_ssl = format!("/etc/dockpanel/ssl/{old_domain}");
    let new_ssl = format!("/etc/dockpanel/ssl/{new_domain}");
    if std::path::Path::new(&old_ssl).exists() {
        if services::ownership::cert_dir_in_use_elsewhere(&old_domain) {
            tracing::warn!(
                "{old_ssl} is referenced by another vhost — copying it to {new_ssl} instead of \
                 moving it, so the sites still pointing at it keep working. The copy is a \
                 snapshot: reissue a certificate for {new_domain} before the original expires."
            );
            // Only a directory this rename creates is this rename's to remove.
            if !std::path::Path::new(&new_ssl).exists() {
                journal.copied(&new_ssl);
            }
            if let Err(e) = copy_dir_shallow(&old_ssl, &new_ssl) {
                tracing::warn!("Could not copy {old_ssl} to {new_ssl}: {e}");
            }
        } else if let Err(e) = journal.rename(&old_ssl, &new_ssl) {
            tracing::warn!("Could not move {old_ssl} to {new_ssl}: {e}");
        }
    }

    // 6. Rename log files
    for suffix in &["access.log", "error.log"] {
        let old_log = format!("/var/log/nginx/{old_domain}.{suffix}");
        let new_log = format!("/var/log/nginx/{new_domain}.{suffix}");
        if std::path::Path::new(&old_log).exists()
            && let Err(e) = journal.rename(&old_log, &new_log)
        {
            tracing::warn!("Could not move {old_log} to {new_log}: {e}");
        }
    }

    // 7. Rename PHP-FPM pool configs. The pool is reloaded here, before nginx
    // is, so the socket the new vhost names exists when it starts serving.
    for layout in services::fpm_pools::layouts().await {
        let version = layout.version.as_str();
        let old_pool_path = layout.config_path(&old_domain);
        let new_pool_path = layout.config_path(new_domain);
        let Ok(pool_content) = std::fs::read_to_string(&old_pool_path) else {
            continue;
        };
        let updated = rename_pool_names(&pool_content, &old_domain, new_domain)
            .replace(&old_domain, new_domain);
        if services::fpm_pools::write(&new_pool_path, &updated).await.is_ok() {
            if let Err(e) = services::fpm_pools::remove(&old_pool_path).await {
                tracing::warn!("{e}");
            }
            if let Err(e) = services::nginx::reload_php_fpm(version).await {
                tracing::warn!("Failed to reload PHP {version} after renaming its pool: {e}");
            }
            journal.pool(version, &old_pool_path, &pool_content);
        }
    }

    // 8. Rename Fail2Ban jail.
    //
    // `nginx-{domain with '.' → '-'}` is the non-injective key v2.53.0 fixed on
    // the create and remove paths by reading each jail's own `logpath`. The
    // rename path was missed, and it does both halves of the damage at once:
    // it DELETES the file at the old name (which may be `a.b.com`'s jail while
    // the caller is renaming `a-b.com`) and WRITES the destination (which may be
    // a third domain's). Both are answered the same way — open the file and ask.
    let old_jail = format!("nginx-{}", old_domain.replace('.', "-"));
    let new_jail = format!("nginx-{}", new_domain.replace('.', "-"));
    let old_jail_path = format!("/etc/fail2ban/jail.d/{old_jail}.conf");
    let new_jail_path = format!("/etc/fail2ban/jail.d/{new_jail}.conf");
    let jail_is_ours =
        services::ownership::fail2ban_jail(&old_jail_path, &old_domain).may_delete();
    let destination_is_free = !std::path::Path::new(&new_jail_path).exists()
        || services::ownership::fail2ban_jail(&new_jail_path, new_domain).may_delete();
    if std::path::Path::new(&old_jail_path).exists() && !(jail_is_ours && destination_is_free) {
        tracing::warn!(
            "Not migrating {old_jail_path}: ours={jail_is_ours}, destination_free=\
             {destination_is_free}. The jail name collapses '.' to '-', so one of these files \
             protects a different domain."
        );
    } else if std::path::Path::new(&old_jail_path).exists() {
        if let Ok(jail_content) = std::fs::read_to_string(&old_jail_path) {
            let updated = jail_content
                .replace(&old_jail, &new_jail)
                .replace(&old_domain, new_domain);
            // Remove the old jail only once the new one is on disk: a write that
            // failed followed by a delete leaves the domain with no jail at all.
            let displaced_jail = std::fs::read_to_string(&new_jail_path).ok();
            match std::fs::write(&new_jail_path, updated) {
                Ok(()) => {
                    journal.rewrote(&old_jail_path, &jail_content, &new_jail_path, displaced_jail, false);
                    journal.fail2ban_touched = true;
                    std::fs::remove_file(&old_jail_path).ok();
                }
                Err(e) => tracing::warn!(
                    "Could not write fail2ban jail {new_jail_path}: {e}. {old_jail_path} is left \
                     in place so the domain stays protected."
                ),
            }
            let _ = safe_command_sync("systemctl")
                .args(["reload", "fail2ban"])
                .output();
        }
    }

    // 9. Rename redirect/auth/htpasswd/proxy-routes configs
    for dir in &["/etc/nginx/redirects", "/etc/nginx/auth", "/etc/nginx/htpasswd", "/etc/nginx/proxy-routes"] {
        let old_file = format!("{dir}/{old_domain}.conf");
        let new_file = format!("{dir}/{new_domain}.conf");
        if std::path::Path::new(&old_file).exists() {
            // The auth include names the site's htpasswd file by path, and
            // proxy-routes may reference site-local Unix sockets under
            // `/var/www/{domain}/`. Rewrite both on rename so nginx keeps
            // pointing at the renamed site.
            let moved = if *dir == "/etc/nginx/auth" {
                journal.rename_rewriting(&old_file, &new_file, |body| {
                    body.replace(
                        &format!("/etc/nginx/htpasswd/{old_domain};"),
                        &format!("/etc/nginx/htpasswd/{new_domain};"),
                    )
                })
            } else if *dir == "/etc/nginx/proxy-routes" {
                journal.rename_rewriting(&old_file, &new_file, |body| {
                    body.replace(
                        &format!("http://unix:/var/www/{old_domain}/"),
                        &format!("http://unix:/var/www/{new_domain}/"),
                    )
                })
            } else {
                journal.rename(&old_file, &new_file)
            };
            if let Err(e) = moved {
                tracing::warn!("Could not move {old_file} to {new_file}: {e}");
            }
        }
        // Also handle files without .conf extension (htpasswd)
        let old_plain = format!("{dir}/{old_domain}");
        let new_plain = format!("{dir}/{new_domain}");
        if std::path::Path::new(&old_plain).exists()
            && !old_plain.ends_with(".conf")
            && let Err(e) = journal.rename(&old_plain, &new_plain)
        {
            tracing::warn!(
                "Could not move {old_plain} to {new_plain}: {e}. Password protection on the \
                 renamed site may not work until it is moved by hand."
            );
        }
    }

    // 9c. Carry the backup trees.
    //
    // Last among the moves, deliberately. It is the heaviest and it is the only
    // one whose failure aborts the rename, so putting it here keeps the undo a
    // single self-contained loop and means a cheap failure earlier never has to
    // unwind gigabytes.
    //
    // The result of each move is matched, never discarded. A move that lands on
    // a destination which filled up since step 0 answers ENOTEMPTY, and
    // swallowing that answer is precisely the "reports success while leaking"
    // defect this whole step exists to close.
    let mut carried: Vec<(String, String)> = Vec::new();
    let mut files_renamed = 0usize;
    for (old_tree, new_tree) in &backup_trees {
        if !std::path::Path::new(old_tree).exists() {
            continue;
        }
        if let Some(parent) = std::path::Path::new(new_tree).parent() {
            std::fs::create_dir_all(parent).ok();
        }
        match journal.rename(old_tree, new_tree) {
            Ok(()) => {
                carried.push((old_tree.clone(), new_tree.clone()));
                tracing::info!("Carried backups for {old_domain}: {old_tree} to {new_tree}");
            }
            Err(e) => {
                let report = journal.undo().await;
                // A destination that filled up is the operator's to clear, so it
                // gets a status that carries this sentence to them. Anything else
                // is this machine's fault and keeps its incident id.
                let status = match e.kind() {
                    std::io::ErrorKind::DirectoryNotEmpty
                    | std::io::ErrorKind::AlreadyExists => StatusCode::CONFLICT,
                    _ => StatusCode::INTERNAL_SERVER_ERROR,
                };
                return Err((status, Json(NginxResponse {
                    success: false,
                    message: format!(
                        "Could not move {old_tree} to {new_tree}: {e}. The rename was rolled \
                         back and {old_domain} is unchanged.{}",
                        report.stuck_note()
                    ),
                })));
            }
        }
    }

    // The archive names carry the old domain as a prefix, and that prefix is load
    // bearing rather than decorative: off-site retention is handed the site's
    // live domain and uses it to choose which remote objects it may delete. Left
    // alone, remote pruning silently stops matching this site's archives — and
    // starts matching the previous occupant's if the old name is ever reused.
    if !carried.is_empty() {
        let moved_dir = format!("/var/backups/dockpanel/{new_domain}");
        let old_prefix = format!("{old_domain}-");
        let new_prefix = format!("{new_domain}-");
        if let Ok(entries) = std::fs::read_dir(&moved_dir) {
            for entry in entries.flatten() {
                let Some(name) = entry.file_name().to_str().map(|n| n.to_string()) else {
                    continue;
                };
                let Some(rest) = name.strip_prefix(&old_prefix) else {
                    continue;
                };
                let renamed = format!("{new_prefix}{rest}");
                if let Err(e) = journal.rename(
                    &std::path::Path::new(&moved_dir).join(&name).to_string_lossy(),
                    &std::path::Path::new(&moved_dir).join(&renamed).to_string_lossy(),
                ) {
                    tracing::warn!("Could not rename archive {name} to {renamed}: {e}");
                } else {
                    files_renamed += 1;
                }
            }
        }

        // A moved directory keeps the mode it was created with, and archives are
        // created with the process umask rather than the tightened one. The
        // repair otherwise runs only at agent start, so a tree created since the
        // last restart would ride to its new name still world-traversable.
        services::backups::secure_backup_tree();
        tracing::info!(
            "Backup carry for {old_domain} to {new_domain}: {} trees, {files_renamed} archives renamed",
            carried.len()
        );
    }

    // 10. Test and reload nginx
    match services::nginx::test_config().await {
        Ok(output) if output.success => {
            if let Err(e) = services::nginx::reload().await {
                // nginx still serves the old configuration from memory and the
                // panel will keep the old name, so leaving the files under the new
                // one would split the two. Put them back.
                let report = journal.undo().await;
                return Err((StatusCode::INTERNAL_SERVER_ERROR, Json(NginxResponse {
                    success: false,
                    message: format!(
                        "Config valid but reload failed: {e}. The rename was rolled back and \
                         {old_domain} is unchanged.{}",
                        report.stuck_note()
                    ),
                })));
            }
            tracing::info!("Domain renamed: {old_domain} → {new_domain}");
            // Past the last point that can roll the rename back, so a failure
            // here is reported rather than returned as one.
            let mut message = format!("Domain renamed from {old_domain} to {new_domain}");
            let mut warnings: Vec<String> = Vec::new();
            // Read before the account moves: that kills every process of the account,
            // the app included, and a unit that looks stopped would stay stopped.
            let app_was_running = services::app_process::app_service_running(&old_domain);
            let running_workers = services::site_workers::running_worker_units(&old_domain);
            if let Some(uid) = sftp_uid {
                if let Err(e) = services::sftp_accounts::move_account(&old_domain, new_domain, uid).await {
                    tracing::error!("SFTP did not follow {old_domain} to {new_domain}: {e}");
                    warnings.push(format!(
                        "SFTP did not follow the new name ({e}). Switch SFTP off and on again."
                    ));
                }
            }
            // After the account moved, so a failure here never leaves the unit
            // pointing at a user that is gone.
            if let Err(e) = services::app_process::rename_app_service(&old_domain, new_domain, app_was_running) {
                tracing::error!("App service did not follow {old_domain} to {new_domain}: {e}");
                warnings.push(format!(
                    "The app process did not follow the new name ({e})."
                ));
            }
            if let Err(e) = services::site_workers::rename_all_workers(&old_domain, new_domain, &running_workers) {
                tracing::error!("Background workers did not follow {old_domain} to {new_domain}: {e}");
                warnings.push(format!(
                    "Background workers did not follow the new name ({e})."
                ));
            }
            if let Err(e) = services::wordpress::rename_auto_update_line(&old_domain, new_domain).await {
                tracing::error!("Auto-update cron did not follow {old_domain}: {e}");
                warnings.push(format!("The WordPress auto-update schedule was not moved ({e})."));
            }
            if !warnings.is_empty() {
                message = format!("{message}. {}", warnings.join(" "));
            }
            Ok(Json(NginxResponse { success: true, message }))
        }
        Ok(output) => {
            // Rollback: put back every change, including the vhost it displaced
            // at the destination rather than deleting that.
            let report = journal.undo().await;
            Err((StatusCode::BAD_REQUEST, Json(NginxResponse {
                success: false,
                message: format!(
                    "Nginx config test failed after rename: {}{}{}",
                    output.stderr,
                    services::nginx::restore_note(report.displaced_restored),
                    report.stuck_note()
                ),
            })))
        }
        Err(e) => {
            let report = journal.undo().await;
            Err((StatusCode::INTERNAL_SERVER_ERROR, Json(NginxResponse {
                success: false,
                message: format!("Failed to test config: {e}.{}", report.stuck_note()),
            })))
        }
    }
}

// ──────────────────────────────────────────────────────────────
// Redirect Rules
// ──────────────────────────────────────────────────────────────

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn api_err(status: StatusCode, msg: &str) -> ApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

#[derive(Deserialize)]
struct RedirectRequest {
    domain: String,
    source: String,
    target: String,
    redirect_type: String,
    /// "exact" (default, `location =`), "prefix" (`location ^~`), or "domain" (whole-site redirect preserving ACME).
    #[serde(default = "default_redirect_match_type")]
    match_type: String,
    /// When true, append `$request_uri` to the target URL (e.g. `https://example.com$request_uri`).
    #[serde(default)]
    preserve_path: bool,
}

fn default_redirect_match_type() -> String {
    "exact".to_string()
}

/// Prefix of a whole-domain redirect rule that leaves Let's Encrypt HTTP-01 untouched.
const DOMAIN_REDIRECT_PREFIX: &str = "if ($uri !~ ^/\\.well-known/acme-challenge/) { return ";

fn normalize_redirect_match_type(raw: &str, source: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "exact" | "" => Ok("exact"),
        "prefix" => {
            // A prefix rule on `/` would collide with the vhost's own `location /`.
            if source == "/" {
                Ok("domain")
            } else {
                Ok("prefix")
            }
        }
        "domain" => Ok("domain"),
        other => Err(format!(
            "Invalid match_type '{other}': must be exact, prefix, or domain"
        )),
    }
}

/// Render one redirect line for `/etc/nginx/redirects/{domain}.conf`.
fn render_redirect_rule(
    source: &str,
    target: &str,
    redirect_type: &str,
    match_type: &str,
    preserve_path: bool,
) -> Result<(String, &'static str, String), String> {
    if redirect_type != "301" && redirect_type != "302" {
        return Err("Type must be 301 or 302".into());
    }
    let kind = normalize_redirect_match_type(match_type, source)?;
    let effective_source = if kind == "domain" { "/" } else { source };
    if !effective_source.starts_with('/') {
        return Err("Source must start with /".into());
    }
    if effective_source
        .contains(|c: char| c.is_whitespace() || c == ';' || c == '{' || c == '}' || c == '\n' || c == '\r')
    {
        return Err("Invalid source path characters".into());
    }
    if target.contains(|c: char| c.is_whitespace() || c == '\n' || c == '\r' || c == ';' || c == '{' || c == '}' || c == '$') {
        return Err("Invalid target URL characters".into());
    }
    let effective_target = if preserve_path {
        let trimmed = target.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("preserve_path requires a full target URL or non-root path prefix".into());
        }
        format!("{trimmed}$request_uri")
    } else {
        target.to_string()
    };
    let line = match kind {
        "domain" => format!("{DOMAIN_REDIRECT_PREFIX}{redirect_type} {effective_target}; }}\n"),
        "prefix" => format!("location ^~ {effective_source} {{ return {redirect_type} {effective_target}; }}\n"),
        _ => format!("location = {effective_source} {{ return {redirect_type} {effective_target}; }}\n"),
    };
    Ok((line, kind, effective_source.to_string()))
}

fn parse_redirect_rules(content: &str) -> Vec<serde_json::Value> {
    content
        .lines()
        .filter(|l| l.contains("return "))
        .filter_map(|l| {
            let trimmed = l.trim();
            let (match_type, source) = if trimmed.starts_with(DOMAIN_REDIRECT_PREFIX) {
                ("domain", "/")
            } else if let Some(rest) = trimmed.strip_prefix("location ^~ ") {
                ("prefix", rest.split(' ').next()?)
            } else if let Some(rest) = trimmed.strip_prefix("location = ") {
                ("exact", rest.split(' ').next()?)
            } else {
                return None;
            };
            let after_return = trimmed.split("return ").nth(1)?;
            let parts: Vec<&str> = after_return.split_whitespace().collect();
            if parts.len() >= 2 {
                let rtype = parts[0];
                let raw_target = parts[1].trim_end_matches(';');
                let (target, preserve_path) = match raw_target.strip_suffix("$request_uri") {
                    Some(base) => (base, true),
                    None => (raw_target, false),
                };
                Some(serde_json::json!({
                    "source": source,
                    "target": target,
                    "type": rtype,
                    "match_type": match_type,
                    "preserve_path": preserve_path,
                }))
            } else {
                None
            }
        })
        .collect()
}

fn remove_redirect_rule(content: &str, source: &str, match_type: Option<&str>) -> String {
    content
        .lines()
        .filter(|l| {
            let t = l.trim();
            if t.is_empty() {
                return false;
            }
            match match_type {
                Some("domain") => !t.starts_with(DOMAIN_REDIRECT_PREFIX),
                Some("prefix") => !t.starts_with(&format!("location ^~ {source} ")),
                Some("exact") => !t.starts_with(&format!("location = {source} ")),
                _ => {
                    if source == "/" && t.starts_with(DOMAIN_REDIRECT_PREFIX) {
                        return false;
                    }
                    !t.starts_with(&format!("location = {source} "))
                        && !t.starts_with(&format!("location ^~ {source} "))
                }
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// POST /nginx/redirects/add — Add a redirect rule.
async fn add_redirect(
    Json(body): Json<RedirectRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if body.domain.is_empty() || body.target.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Missing fields"));
    }
    if !super::is_valid_domain(&body.domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let source_input = if body.source.is_empty() && body.match_type.eq_ignore_ascii_case("domain") {
        "/"
    } else {
        body.source.as_str()
    };
    if source_input.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Missing fields"));
    }
    let (rule, kind, effective_source) = render_redirect_rule(
        source_input,
        &body.target,
        &body.redirect_type,
        &body.match_type,
        body.preserve_path,
    )
    .map_err(|msg| api_err(StatusCode::BAD_REQUEST, &msg))?;

    let _guard = crate::site_lock::lock_site(&body.domain).await;
    let redirects_file = format!("/etc/nginx/redirects/{}.conf", body.domain);
    std::fs::create_dir_all("/etc/nginx/redirects").ok();

    let existing = std::fs::read_to_string(&redirects_file).unwrap_or_default();
    let already_exists = parse_redirect_rules(&existing).iter().any(|r| {
        r.get("match_type").and_then(|v| v.as_str()) == Some(kind)
            && r.get("source").and_then(|v| v.as_str()) == Some(effective_source.as_str())
    });
    if already_exists {
        return Err(api_err(
            StatusCode::CONFLICT,
            "A redirect rule for this source and match type already exists",
        ));
    }

    let updated_redirects = if existing.is_empty() || existing.ends_with('\n') {
        format!("{existing}{rule}")
    } else {
        format!("{existing}\n{rule}")
    };
    std::fs::write(&redirects_file, &updated_redirects)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")))?;

    // Include in nginx site config (live or parked) if not already.
    let target = services::nginx::vhost_target(&body.domain);
    let site_conf = target.path().to_string();
    let site_content = std::fs::read_to_string(&site_conf).unwrap_or_default();
    let mut vhost_changed = false;
    if !site_content.is_empty()
        && !site_content.contains(&format!("include /etc/nginx/redirects/{}.conf", body.domain))
    {
        let include_line = format!(
            "    include /etc/nginx/redirects/{}.conf;\n",
            body.domain
        );
        if let Some(pos) = site_content.rfind('}') {
            let new_content = format!(
                "{}{}{}",
                &site_content[..pos],
                include_line,
                &site_content[pos..]
            );
            // The rule file is useless until the site includes it: a write that
            // fails here would otherwise report a redirect that nginx never reads.
            if let Err(e) = std::fs::write(&site_conf, new_content) {
                std::fs::write(&redirects_file, &existing).ok();
                return Err(api_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Could not include the redirect in the site config: {e}"),
                ));
            }
            vhost_changed = true;
        }
    }

    // Test and reload only when the site is live (never revive a parked site).
    if target.is_live() {
        match services::nginx::test_config().await {
            Ok(output) if output.success => {
                if let Err(e) = services::nginx::reload().await {
                    return Err(api_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Config saved but nginx reload failed: {e}"),
                    ));
                }
            }
            _ => {
                // Rollback
                std::fs::write(&redirects_file, &existing).ok();
                if vhost_changed {
                    std::fs::write(&site_conf, &site_content).ok();
                }
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Nginx config test failed — redirect reverted",
                ));
            }
        }
    }

    tracing::info!(
        "Redirect added: [{}] {} → {} ({})",
        kind,
        effective_source,
        body.target,
        body.redirect_type
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// GET /nginx/redirects/{domain} — List redirects for a domain.
async fn list_redirects(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let redirects_file = format!("/etc/nginx/redirects/{domain}.conf");
    let content = std::fs::read_to_string(&redirects_file).unwrap_or_default();
    let rules = parse_redirect_rules(&content);
    Ok(Json(serde_json::json!({ "redirects": rules })))
}

/// POST /nginx/redirects/{domain}/remove — Remove a specific redirect.
async fn remove_redirect(
    Path(domain): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let source = body
        .get("source")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let match_type = body.get("match_type").and_then(|v| v.as_str());
    if source.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Source required"));
    }

    let _guard = crate::site_lock::lock_site(&domain).await;
    let redirects_file = format!("/etc/nginx/redirects/{domain}.conf");
    let content = std::fs::read_to_string(&redirects_file).unwrap_or_default();
    let cleaned = remove_redirect_rule(&content, source, match_type);
    let written = if cleaned.is_empty() {
        String::new()
    } else {
        format!("{cleaned}\n")
    };
    std::fs::write(&redirects_file, written).map_err(|e| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Could not remove the redirect: {e}"),
        )
    })?;

    let target = services::nginx::vhost_target(&domain);
    if target.is_live() {
        match services::nginx::test_config().await {
            Ok(output) if output.success => {
                if let Err(e) = services::nginx::reload().await {
                    return Err(api_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Config saved but nginx reload failed: {e}"),
                    ));
                }
            }
            _ => {
                // Answering ok here would tell the user the redirect is gone while
                // nginx still serves it (it never reloaded), and the rejected file
                // would break every later test. Put the rule back.
                if let Err(e) = std::fs::write(&redirects_file, &content) {
                    tracing::error!("Could not restore {redirects_file} after a rejected config: {e}");
                }
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Nginx config test failed — the redirect was kept",
                ));
            }
        }
    }

    tracing::info!("Redirect removed: {source} from {domain}");
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ──────────────────────────────────────────────────────────────
// Sub-Path Proxy Routes
// ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct PutProxyRoutesRequest {
    #[serde(default)]
    routes: Vec<services::nginx::ProxyRouteSpec>,
}

/// Ensure a rendered vhost includes (when `present == true`) or drops (when
/// `present == false`) `/etc/nginx/proxy-routes/{domain}.conf`.
fn patch_vhost_proxy_routes_include(body: &str, domain: &str, present: bool) -> String {
    let needle = format!("include /etc/nginx/proxy-routes/{domain}.conf;");
    if !present {
        let filtered: Vec<&str> = body
            .lines()
            .filter(|l| l.trim() != needle)
            .collect();
        let mut out = filtered.join("\n");
        if body.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }
    if body.contains(&needle) {
        return body.to_string();
    }
    let include_line = format!("    {needle}\n");
    // Insert right before the primary `location / {` block when present (in the
    // HTTPS or HTTP serving server block), otherwise before the closing brace.
    if let Some(idx) = body.rfind("    location / {") {
        format!("{}{include_line}{}", &body[..idx], &body[idx..])
    } else if let Some(pos) = body.rfind('}') {
        format!("{}{include_line}{}", &body[..pos], &body[pos..])
    } else {
        body.to_string()
    }
}

/// PUT /nginx/proxy-routes/{domain} — Atomically replace structured sub-path proxy routes.
async fn put_proxy_routes(
    Path(domain): Path<String>,
    Json(body): Json<PutProxyRoutesRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let _guard = crate::site_lock::lock_site(&domain).await;
    let target = services::nginx::vhost_target(&domain);
    let site_conf = target.path().to_string();
    let prev_vhost = std::fs::read_to_string(&site_conf).ok();
    let security_headers = prev_vhost
        .as_deref()
        .map(services::nginx::security_headers_in)
        .unwrap_or_default();
    let rendered = services::nginx::render_proxy_routes_conf_with_headers(
        &domain,
        &body.routes,
        &security_headers,
    )
    .map_err(|msg| api_err(StatusCode::BAD_REQUEST, &msg))?;

    let dir = "/etc/nginx/proxy-routes";
    let routes_file = format!("{dir}/{domain}.conf");
    let prev_routes = std::fs::read_to_string(&routes_file).ok();

    let has_routes = !rendered.trim().is_empty();
    if has_routes {
        std::fs::create_dir_all(dir)
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed to create {dir}: {e}")))?;
        let tmp = format!("{routes_file}.tmp");
        std::fs::write(&tmp, &rendered)
            .and_then(|_| std::fs::rename(&tmp, &routes_file))
            .map_err(|e| {
                std::fs::remove_file(&tmp).ok();
                api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed to write proxy routes: {e}"))
            })?;
    } else if std::path::Path::new(&routes_file).exists() {
        std::fs::remove_file(&routes_file)
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed to remove proxy routes: {e}")))?;
    }

    let mut vhost_written = false;
    if let Some(ref existing_vhost) = prev_vhost {
        let next_vhost = patch_vhost_proxy_routes_include(existing_vhost, &domain, has_routes);
        if next_vhost != *existing_vhost {
            let tmp = format!("{site_conf}.tmp");
            if let Err(e) = std::fs::write(&tmp, &next_vhost).and_then(|_| std::fs::rename(&tmp, &site_conf)) {
                std::fs::remove_file(&tmp).ok();
                let _ = restore_or_remove(&routes_file, prev_routes.as_deref());
                return Err(api_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Could not update site config for proxy routes: {e}"),
                ));
            }
            vhost_written = true;
        }
    }

    if target.is_live() {
        match services::nginx::test_config().await {
            Ok(output) if output.success => {
                if let Err(e) = services::nginx::reload().await {
                    let _ = restore_or_remove(&routes_file, prev_routes.as_deref());
                    if vhost_written {
                        let _ = restore_or_remove(&site_conf, prev_vhost.as_deref());
                    }
                    return Err(api_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Nginx reload failed — proxy routes reverted: {e}"),
                    ));
                }
            }
            Ok(output) => {
                let _ = restore_or_remove(&routes_file, prev_routes.as_deref());
                if vhost_written {
                    let _ = restore_or_remove(&site_conf, prev_vhost.as_deref());
                }
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    &format!("Nginx config test failed — proxy routes reverted: {}", output.stderr.trim()),
                ));
            }
            Err(e) => {
                let _ = restore_or_remove(&routes_file, prev_routes.as_deref());
                if vhost_written {
                    let _ = restore_or_remove(&site_conf, prev_vhost.as_deref());
                }
                return Err(api_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Nginx config test failed — proxy routes reverted: {e}"),
                ));
            }
        }
    }

    tracing::info!("Synced {} proxy route(s) for {domain}", body.routes.len());
    Ok(Json(serde_json::json!({ "ok": true, "count": body.routes.len() })))
}

// ──────────────────────────────────────────────────────────────
// Password Protection (htpasswd)
// ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct PasswordProtectRequest {
    domain: String,
    path: String,
    username: String,
    password: String,
}

/// POST /nginx/password-protect — Enable basic auth on a path.
/// Marker line that opens the whole-site (`/`) password rule in an auth file.
const ROOT_AUTH_MARKER: &str = "# dockpanel-root-auth";

/// The rule that protects the whole site. It is written at SERVER level, not as
/// `location / {}`: the vhost already has a `location /`, so a second one makes
/// `nginx -t` fail with a duplicate-location error, and a `location ^~ /` would
/// win over the vhost's own regex denies (`.env`, `.php`) and publish them after
/// login. `auth_basic` at server level is inherited by every location. The ACME
/// challenge path stays open, or certificate issuance and renewal would get a 401:
/// `auth_basic` takes a variable, and the value `off` cancels it for that URI.
fn root_auth_block(htpasswd_file: &str) -> String {
    format!(
        "{ROOT_AUTH_MARKER}\nset $dp_auth_realm \"Restricted\";\n\
         if ($uri ~ ^/\\.well-known/acme-challenge/) {{ set $dp_auth_realm off; }}\n\
         auth_basic $dp_auth_realm;\nauth_basic_user_file {htpasswd_file};\n"
    )
}

/// Drop the whole-site rule from an auth file, keeping every `location` rule.
fn strip_root_auth(content: &str) -> String {
    let mut out = String::new();
    let mut in_rule = false;
    for line in content.lines() {
        if line.trim() == ROOT_AUTH_MARKER {
            in_rule = true;
            continue;
        }
        if in_rule {
            if line.starts_with("set $dp_auth_realm")
                || line.starts_with("if ($uri ~ ^/")
                || line.starts_with("auth_basic ")
            {
                continue;
            }
            if line.starts_with("auth_basic_user_file ") {
                in_rule = false;
                continue;
            }
            in_rule = false;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

async fn password_protect(
    Json(body): Json<PasswordProtectRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if body.domain.is_empty() || body.username.is_empty() || body.password.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Missing fields"));
    }
    if !super::is_valid_domain(&body.domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }

    let htpasswd_dir = "/etc/nginx/htpasswd";
    std::fs::create_dir_all(htpasswd_dir).ok();
    let htpasswd_file = format!("{htpasswd_dir}/{}", body.domain);

    // Generate htpasswd entry using openssl
    let output = safe_command("openssl")
        .args(["passwd", "-apr1", &body.password])
        .output()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")))?;

    let hash = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if hash.is_empty() {
        return Err(api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to generate password hash",
        ));
    }
    let entry = format!("{}:{}", body.username, hash);

    // Append or create htpasswd file, removing existing entry for this username
    let existing = std::fs::read_to_string(&htpasswd_file).unwrap_or_default();
    let mut lines: Vec<&str> = existing
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with(&format!("{}:", body.username)))
        .collect();
    lines.push(&entry);
    std::fs::write(&htpasswd_file, lines.join("\n") + "\n")
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")))?;

    // Add auth_basic to nginx config via include
    let auth_conf_dir = "/etc/nginx/auth";
    std::fs::create_dir_all(auth_conf_dir).ok();
    let auth_file = format!("{auth_conf_dir}/{}.conf", body.domain);

    let path = if body.path.is_empty() { "/" } else { &body.path };
    if !path.starts_with('/') || path.contains(|c: char| c.is_whitespace() || c == ';' || c == '{' || c == '}' || c == '\n' || c == '\r') {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid path format"));
    }
    let root = path == "/";
    let auth_block = if root {
        root_auth_block(&htpasswd_file)
    } else {
        format!(
            "location {} {{\n    auth_basic \"Restricted\";\n    auth_basic_user_file {};\n    try_files $uri $uri/ =404;\n}}\n",
            path, htpasswd_file
        )
    };

    // Check if auth block for this path already exists
    let existing_auth = std::fs::read_to_string(&auth_file).unwrap_or_default();
    let already = if root {
        existing_auth.contains(ROOT_AUTH_MARKER)
    } else {
        existing_auth.contains(&format!("location {} ", path))
    };
    if !already {
        // Password protection that was not written is a site left open: say so.
        std::fs::write(&auth_file, format!("{existing_auth}{auth_block}")).map_err(|e| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Could not write the password-protection rule: {e}"),
            )
        })?;
    }

    // Include in site config if not already
    let site_conf = format!("{}/{}.conf", services::nginx::sites_dir(), body.domain);
    let site_content = std::fs::read_to_string(&site_conf).unwrap_or_default();
    if !site_content.contains(&format!("include /etc/nginx/auth/{}.conf", body.domain)) {
        if let Some(pos) = site_content.rfind('}') {
            let include_line = format!(
                "    include /etc/nginx/auth/{}.conf;\n",
                body.domain
            );
            let new_content = format!(
                "{}{}{}",
                &site_content[..pos],
                include_line,
                &site_content[pos..]
            );
            std::fs::write(&site_conf, new_content).map_err(|e| {
                api_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Could not include the password-protection rule in the site config: {e}"),
                )
            })?;
        }
    }

    match services::nginx::test_config().await {
        Ok(output) if output.success => {
            if let Err(e) = services::nginx::reload().await {
                return Err(api_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Config saved but nginx reload failed: {e}"),
                ));
            }
        }
        _ => {
            // Rollback: a rule nginx rejects must not stay on disk, or every later
            // test and reload on this box fails with it.
            if let Err(e) = std::fs::write(&auth_file, &existing_auth) {
                tracing::error!("Could not restore {auth_file} after a rejected config: {e}");
                return Err(api_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Nginx config test failed and the rule could not be reverted ({e}); nginx will keep failing until {auth_file} is fixed"),
                ));
            }
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "Nginx config test failed — password protection reverted",
            ));
        }
    }

    tracing::info!(
        "Password protection enabled on {} path {} for user {}",
        body.domain,
        path,
        body.username
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// GET /nginx/password-protect/{domain} — List protected paths and users.
async fn list_protected(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let auth_file = format!("/etc/nginx/auth/{domain}.conf");
    let content = std::fs::read_to_string(&auth_file).unwrap_or_default();
    let htpasswd_file = format!("/etc/nginx/htpasswd/{domain}");
    let users_content = std::fs::read_to_string(&htpasswd_file).unwrap_or_default();

    let mut paths: Vec<String> = Vec::new();
    if content.contains(ROOT_AUTH_MARKER) {
        paths.push("/".to_string());
    }
    paths.extend(
        content
            .lines()
            .filter(|l| l.contains("location "))
            .filter_map(|l| {
                l.split("location ")
                    .nth(1)?
                    .split(' ')
                    .next()
                    .map(|s| s.to_string())
            }),
    );

    let users: Vec<String> = users_content
        .lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split(':').next().map(|s| s.to_string()))
        .collect();

    Ok(Json(serde_json::json!({ "paths": paths, "users": users })))
}

/// POST /nginx/password-protect/{domain}/remove — Remove password protection from a path.
async fn remove_protection(
    Path(domain): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let path = body
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("/");
    let auth_file = format!("/etc/nginx/auth/{domain}.conf");
    let content = std::fs::read_to_string(&auth_file).unwrap_or_default();

    // Remove the rule for this path
    let source = if path == "/" { strip_root_auth(&content) } else { content.clone() };
    let mut cleaned = String::new();
    let mut skip = false;
    let mut brace_count: i32 = 0;
    for line in source.lines() {
        if path != "/" && (line.contains(&format!("location {} ", path)) || line.contains(&format!("location {path} "))) {
            skip = true;
            brace_count = 0;
        }
        if skip {
            brace_count += line.matches('{').count() as i32;
            brace_count -= line.matches('}').count() as i32;
            if brace_count <= 0 && line.contains('}') {
                skip = false;
                continue;
            }
            continue;
        }
        cleaned.push_str(line);
        cleaned.push('\n');
    }

    std::fs::write(&auth_file, cleaned).map_err(|e| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Could not remove the password-protection rule: {e}"),
        )
    })?;
    match services::nginx::test_config().await {
        Ok(output) if output.success => {
            if let Err(e) = services::nginx::reload().await {
                return Err(api_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Config saved but nginx reload failed: {e}"),
                ));
            }
        }
        _ => {
            // Answering ok here would tell the user the site is open while nginx
            // still enforces the old rule (it never reloaded). Put the rule back.
            if let Err(e) = std::fs::write(&auth_file, &content) {
                tracing::error!("Could not restore {auth_file} after a rejected config: {e}");
            }
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "Nginx config test failed — the password protection was kept",
            ));
        }
    }

    tracing::info!("Password protection removed from {domain} path {path}");
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ──────────────────────────────────────────────────────────────
// Domain Aliases
// ──────────────────────────────────────────────────────────────

// The extra names live on the vhost's `server_name` line and nowhere else:
// `services::nginx::render_site_config` reads them back from the file it
// replaces, so every writer (settings change, certificate renewal, deploy)
// keeps them. Adding and removing go through the same two helpers.

#[derive(Deserialize)]
struct AliasRequest {
    domain: String,
    alias: String,
}

/// Replace the extra names of `domain`'s vhost with `change(current)`, then make
/// nginx load it; the old body is put back if nginx refuses the new one. A site
/// that is switched off has its body parked and nothing in service, so it is
/// only written.
async fn edit_aliases(
    domain: &str,
    change: impl FnOnce(Vec<String>) -> Result<Vec<String>, ApiErr>,
) -> Result<(), ApiErr> {
    let _guard = crate::site_lock::lock_site(domain).await;
    let target = services::nginx::vhost_target(domain);
    let path = target.path().to_string();
    let content = std::fs::read_to_string(&path)
        .map_err(|_| api_err(StatusCode::NOT_FOUND, "Site config not found"))?;

    let aliases = change(services::nginx::server_aliases_in(&content, domain))?;
    let new_content = services::nginx::with_server_aliases(&content, domain, &aliases)
        .ok_or_else(|| {
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Could not find server_name directive")
        })?;

    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, &new_content)
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| {
            std::fs::remove_file(&tmp).ok();
            api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}"))
        })?;

    if !target.is_live() {
        return Ok(());
    }
    match services::nginx::test_config().await {
        Ok(output) if output.success => services::nginx::reload().await.map_err(|e| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Config saved but nginx reload failed: {e}"),
            )
        }),
        _ => {
            services::nginx::restore_or_remove(&path, Some(&content));
            if let Err(e) = services::nginx::reload().await {
                tracing::warn!("Nginx reload failed during alias rollback for {domain}: {e}");
            }
            Err(api_err(StatusCode::BAD_REQUEST, "Nginx test failed — change reverted"))
        }
    }
}

/// POST /nginx/aliases/add — Add a domain alias (or `*.zone` wildcard) to a site.
async fn add_alias(
    Json(body): Json<AliasRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if body.domain.is_empty() || body.alias.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Missing fields"));
    }
    if !super::is_valid_domain(&body.domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    if !super::is_valid_server_alias(&body.alias) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid alias domain format"));
    }
    if body.alias == body.domain {
        return Err(api_err(StatusCode::BAD_REQUEST, "The alias is the site's own domain"));
    }
    let alias = body.alias.clone();
    edit_aliases(&body.domain, |mut names| {
        if names.contains(&alias) {
            return Err(api_err(StatusCode::CONFLICT, "Alias already exists"));
        }
        names.push(alias);
        Ok(names)
    })
    .await?;
    tracing::info!("Domain alias added: {} → {}", body.alias, body.domain);
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// GET /nginx/aliases/{domain} — List domain aliases.
async fn list_aliases(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let content = std::fs::read_to_string(services::nginx::vhost_target(&domain).path())
        .unwrap_or_default();
    let mut aliases = services::nginx::server_aliases_in(&content, &domain);
    aliases.sort();
    Ok(Json(serde_json::json!({ "aliases": aliases })))
}

/// POST /nginx/aliases/{domain}/remove — Remove a domain alias.
async fn remove_alias(
    Path(domain): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let alias = body.get("alias").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if alias.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Alias required"));
    }
    let wanted = alias.clone();
    edit_aliases(&domain, |mut names| {
        let before = names.len();
        names.retain(|n| *n != wanted);
        if names.len() == before {
            return Err(api_err(StatusCode::NOT_FOUND, "Alias not found"));
        }
        Ok(names)
    })
    .await?;
    tracing::info!("Domain alias removed: {alias} from {domain}");
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ──────────────────────────────────────────────────────────────
// Site Logs & Stats
// ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct LogQuery {
    lines: Option<usize>,
    log_type: Option<String>, // "access" or "error"
}

/// GET /nginx/site-logs/{domain} — Get nginx access or error logs for a site.
async fn site_logs(
    Path(domain): Path<String>,
    axum::extract::Query(params): axum::extract::Query<LogQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let lines = params.lines.unwrap_or(200).min(1000);
    let log_type = params.log_type.as_deref().unwrap_or("access");

    let log_file = match log_type {
        "error" => format!("/var/log/nginx/{domain}.error.log"),
        _ => format!("/var/log/nginx/{domain}.access.log"),
    };

    if !std::path::Path::new(&log_file).exists() {
        return Ok(Json(serde_json::json!({ "logs": "", "lines": 0, "file": log_file })));
    }

    let output = safe_command("tail")
        .args(["-n", &lines.to_string(), &log_file])
        .output()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")))?;

    let content = String::from_utf8_lossy(&output.stdout).to_string();
    let line_count = content.lines().count();

    Ok(Json(serde_json::json!({ "logs": content, "lines": line_count, "file": log_file })))
}

/// GET /nginx/last-activity/{domain} — When this domain last served a request.
///
/// The access log's mtime, as seconds since the epoch. That is deliberately not
/// a parse of the log: the only consumer is the auto-sleep timer, which asks
/// "has anyone visited recently?" every two minutes for every configured
/// container, and reading the last write time of a file answers that exactly,
/// in constant time, no matter how large the log has grown.
///
/// `seconds_ago` is `null` when the domain has no access log at all — a vhost
/// that has never been written, or an app with no domain. That is "unknown",
/// not "idle", and callers must treat it as such: reporting a silent zero here
/// is what would let a timer stop a container it knows nothing about.
async fn last_activity(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let log_file = format!("/var/log/nginx/{domain}.access.log");

    let seconds_ago = std::fs::metadata(&log_file)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs());

    Ok(Json(serde_json::json!({
        "domain": domain,
        "seconds_ago": seconds_ago,
        "log_file": log_file,
    })))
}

/// GET /nginx/site-stats/{domain} — Basic traffic stats from access log.
async fn site_stats(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let log_file = format!("/var/log/nginx/{domain}.access.log");

    if !std::path::Path::new(&log_file).exists() {
        return Ok(Json(serde_json::json!({ "requests": 0, "bandwidth": 0, "unique_ips": 0, "top_pages": [], "status_codes": {} })));
    }

    // Read last 10000 lines for stats
    let output = safe_command("tail")
        .args(["-n", "10000", &log_file])
        .output()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")))?;

    let content = String::from_utf8_lossy(&output.stdout);
    let mut requests = 0u32;
    let mut bandwidth: u64 = 0;
    let mut ips = std::collections::HashSet::new();
    let mut pages: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    let mut status_codes: std::collections::HashMap<String, u32> = std::collections::HashMap::new();

    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        requests += 1;

        // Parse nginx combined log format:
        // IP - - [date] "METHOD /path HTTP/x.x" STATUS SIZE "referrer" "user-agent"
        let parts: Vec<&str> = line.splitn(2, ' ').collect();
        if let Some(ip) = parts.first() {
            ips.insert(ip.to_string());
        }

        // Extract status code and size
        if let Some(rest) = line.split("\" ").nth(1) {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if let Some(status) = fields.first() {
                *status_codes.entry(status.to_string()).or_insert(0) += 1;
            }
            if let Some(size) = fields.get(1) {
                if let Ok(s) = size.parse::<u64>() {
                    bandwidth += s;
                }
            }
        }

        // Extract path
        if let Some(request_line) = line.split('"').nth(1) {
            let req_parts: Vec<&str> = request_line.split_whitespace().collect();
            if let Some(path) = req_parts.get(1) {
                let clean_path = path.split('?').next().unwrap_or(path);
                if clean_path != "/favicon.ico" && !clean_path.starts_with("/api/") {
                    *pages.entry(clean_path.to_string()).or_insert(0) += 1;
                }
            }
        }
    }

    // Top 10 pages
    let mut top_pages: Vec<(&String, &u32)> = pages.iter().collect();
    top_pages.sort_by(|a, b| b.1.cmp(a.1));
    let top: Vec<serde_json::Value> = top_pages
        .iter()
        .take(10)
        .map(|(path, count)| serde_json::json!({ "path": path, "count": count }))
        .collect();

    Ok(Json(serde_json::json!({
        "requests": requests,
        "bandwidth": bandwidth,
        "bandwidth_mb": (bandwidth as f64 / 1024.0 / 1024.0 * 10.0).round() / 10.0,
        "unique_ips": ips.len(),
        "top_pages": top,
        "status_codes": status_codes,
    })))
}

#[derive(serde::Deserialize)]
struct TrafficDeltaQuery {
    last_inode: Option<u64>,
    last_size: Option<u64>,
}

/// Extract the response-size field from one `combined`-format access-log line
/// (`... "METHOD /path HTTP/x.x" STATUS SIZE ...`).
fn parse_log_line_size(line: &str) -> Option<u64> {
    let rest = line.split("\" ").nth(1)?;
    rest.split_whitespace().nth(1)?.parse::<u64>().ok()
}

/// Read `path` starting at byte offset `from`, sum the response-size field of
/// every COMPLETE line found, and return `(bytes_summed, new_offset)`.
///
/// `new_offset` only advances to the last `\n` actually present in what was
/// read — never to whatever `tail` happened to return. nginx can still be
/// mid-write on the final line when this runs; a partial line's bytes are left
/// unconsumed so the NEXT poll re-reads it complete, rather than this poll
/// parsing a truncated size field (which is the number being summed, so a
/// truncated one corrupts the total, not just under-counts a request) and then
/// permanently skipping past it.
async fn read_and_advance(path: &str, from: u64) -> (u64, u64) {
    let output = match safe_command("tail")
        .args(["-c", &format!("+{}", from + 1), path])
        .output()
        .await
    {
        Ok(o) => o,
        Err(_) => return (0, from),
    };
    let bytes = &output.stdout;
    let Some(last_nl) = bytes.iter().rposition(|&b| b == b'\n') else {
        return (0, from);
    };
    let complete = &bytes[..=last_nl];
    let sum: u64 = String::from_utf8_lossy(complete)
        .lines()
        .filter(|l| !l.is_empty())
        .filter_map(parse_log_line_size)
        .sum();
    (sum, from + complete.len() as u64)
}

/// GET /nginx/site-traffic-delta/{domain}?last_inode=&last_size= — bytes
/// transferred since the caller's last checkpoint, crossing a log rotation if
/// one happened in between.
///
/// Stateless by design (mirrors `site_stats`): the caller (the backend's
/// `traffic_accounting_scheduler`) owns the checkpoint and persists it
/// centrally, because the agent itself has no durable store that survives a
/// restart or reinstall. `last_inode`/`last_size` absent means "first poll ever
/// for this site" — nothing to diff against, so this reads whatever the CURRENT
/// file holds (bounded to at most today's traffic, since the file rotates
/// daily) rather than reaching into rotated history no checkpoint ever priced in.
///
/// Only ONE rotation is reconciled per call. `delaycompress` keeps the
/// just-rotated file plain-text as `.1` for one more rotation cycle (about a
/// day) — long enough for any reasonable poll interval — but if the caller goes
/// quiet for longer than that, the tail end of whatever rotated out from under
/// it is dropped rather than guessed at from `.2.gz` onward: an inode neither
/// the current file nor `.1` matches isn't "rotated once", it's "rotated an
/// unknown number of times", and reconstructing that from compressed history
/// for a byte-accounting feature would manufacture a number that looks precise
/// and isn't.
async fn site_traffic_delta(
    Path(domain): Path<String>,
    axum::extract::Query(q): axum::extract::Query<TrafficDeltaQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !super::is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let log_file = format!("/var/log/nginx/{domain}.access.log");

    use std::os::unix::fs::MetadataExt;
    let cur_inode = match std::fs::metadata(&log_file) {
        Ok(m) => m.ino(),
        Err(_) => {
            return Ok(Json(serde_json::json!({
                "inode": 0, "size": 0, "delta_bytes": 0, "rotated": false,
            })));
        }
    };

    let (delta, new_offset, rotated) = match q.as_pair() {
        Some((last_inode, last_size)) if last_inode == cur_inode => {
            let (d, off) = read_and_advance(&log_file, last_size).await;
            (d, off, false)
        }
        Some((last_inode, last_size)) => {
            // Inode changed: rotation happened. The rotated predecessor lives at
            // `.1` (uncompressed — delaycompress) as long as this poll lands
            // within one rotation cycle of the previous one.
            let mut carried = 0u64;
            let rotated_file = format!("/var/log/nginx/{domain}.access.log.1");
            // If `.1`'s inode doesn't match, it has already rotated again
            // (missed more than one cycle) — the tail from the old checkpoint
            // is unrecoverable, by design (see the doc comment above).
            if let Ok(rmeta) = std::fs::metadata(&rotated_file)
                && rmeta.ino() == last_inode
            {
                let (d, _) = read_and_advance(&rotated_file, last_size).await;
                carried = d;
            }
            // The new current file is entirely unaccounted for — read it whole.
            let (d2, off2) = read_and_advance(&log_file, 0).await;
            (carried + d2, off2, true)
        }
        None => {
            // First poll ever for this site: no checkpoint to diff against.
            let (d, off) = read_and_advance(&log_file, 0).await;
            (d, off, false)
        }
    };

    Ok(Json(serde_json::json!({
        "inode": cur_inode,
        "size": new_offset,
        "delta_bytes": delta,
        "rotated": rotated,
    })))
}

// Local helper: `Option<(u64, u64)>` from the two independently-optional query
// params — either both are present (a real checkpoint) or the caller has none.
impl TrafficDeltaQuery {
    fn as_pair(&self) -> Option<(u64, u64)> {
        match (self.last_inode, self.last_size) {
            (Some(i), Some(s)) => Some((i, s)),
            _ => None,
        }
    }
}

const LARAVEL_LOG: &str = "laravel.log (inside the site)";

/// GET /nginx/php-errors/{domain} — Get PHP-FPM error log for a site.
async fn php_errors(
    Path(domain): Path<String>,
    axum::extract::Query(params): axum::extract::Query<LogQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let lines = params.lines.unwrap_or(100).min(500);

    // PHP error log locations to check
    let pool_name = domain.replace('.', "_");
    let log_candidates = [
        format!("/var/log/php-fpm/{pool_name}.error.log"),
        format!("/var/log/php-fpm/{domain}.error.log"),
        // Inside the site: read through the pinned-path layer below, never by name.
        LARAVEL_LOG.to_string(),
        "/var/log/php8.3-fpm.log".to_string(),
        "/var/log/php8.2-fpm.log".to_string(),
    ];

    let mut content = String::new();
    let mut found_file = String::new();

    for candidate in &log_candidates {
        if candidate == LARAVEL_LOG {
            // The site's own user owns storage/logs and can make the log a symlink.
            if let Ok(target) = services::files::resolve_safe_path(&domain, "storage/logs/laravel.log")
                && let Ok(Some(text)) = services::files::tail_lines(&target, lines).await
            {
                content = text;
                found_file = format!("/var/www/{domain}/storage/logs/laravel.log");
                break;
            }
            continue;
        }
        if std::path::Path::new(candidate).exists() {
            let output = safe_command("tail")
                .args(["-n", &lines.to_string(), candidate])
                .output()
                .await;
            if let Ok(out) = output {
                let text = String::from_utf8_lossy(&out.stdout).to_string();
                if !text.trim().is_empty() {
                    content = text;
                    found_file = candidate.clone();
                    break;
                }
            }
        }
    }

    Ok(Json(serde_json::json!({ "logs": content, "file": found_file, "lines": content.lines().count() })))
}

// ──────────────────────────────────────────────────────────────
// Site Cloning
// ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct CloneRequest {
    source_domain: String,
    target_domain: String,
}

/// POST /nginx/clone-site — Clone site files from one domain to another.
async fn clone_site(Json(body): Json<CloneRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    if body.source_domain.is_empty() || body.target_domain.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Source and target domains required"));
    }
    if !is_valid_domain(&body.source_domain) || !is_valid_domain(&body.target_domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }

    let target_dir = format!("/var/www/{}", body.target_domain);

    // The actual copy — source-existence check, target dir creation, `rsync -a
    // --delete`, and the www-data/`.git` ownership fixup — lives in
    // `services::staging::clone_files`, which also backs `POST /staging/clone`.
    // This used to be a second, inline copy of that same logic; the 300s cap
    // stays here as the request-level SLA guard it's always been. `is_valid_domain`
    // above is strictly narrower than `clone_files`'s own internal domain check
    // (it requires dotted, length-capped labels), so anything that reaches this
    // point already satisfies `clone_files`'s validation too.
    tokio::time::timeout(
        std::time::Duration::from_secs(300),
        services::staging::clone_files(&body.source_domain, &body.target_domain),
    ).await
        .map_err(|_| api_err(StatusCode::GATEWAY_TIMEOUT, "Clone timed out (300s)"))?
        .map_err(|e| {
            let status = if e.contains("directory not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            api_err(status, &e)
        })?;

    // Get size
    let du_output = safe_command("du").args(["-sb", &target_dir]).output().await;
    let size: u64 = du_output.ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap_or("0").parse().unwrap_or(0))
        .unwrap_or(0);

    tracing::info!("Site cloned: {} → {} ({} bytes)", body.source_domain, body.target_domain, size);
    Ok(Json(serde_json::json!({ "ok": true, "size": size })))
}

// ──────────────────────────────────────────────────────────────
// Environment Variables
// ──────────────────────────────────────────────────────────────

/// GET /nginx/env/{domain} — Read .env file for a site.
async fn get_env(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    // Through the pinned-path layer: the site's own user can plant a symlink at
    // `.env`, and this runs as root.
    let target = services::files::resolve_safe_path(&domain, ".env")
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, &e))?;
    let content = services::files::read_text_optional(&target)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, &e))?
        .unwrap_or_default();

    let vars: Vec<serde_json::Value> = content.lines()
        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .filter_map(|l| {
            let eq = l.find('=')?;
            let key = l[..eq].trim().to_string();
            let value = l[eq+1..].trim().trim_matches('"').trim_matches('\'').to_string();
            Some(serde_json::json!({ "key": key, "value": value }))
        })
        .collect();

    Ok(Json(serde_json::json!({ "vars": vars, "raw": content })))
}

/// PUT /nginx/env/{domain} — Write .env file for a site.
async fn set_env(Path(domain): Path<String>, Json(body): Json<serde_json::Value>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain format"));
    }
    let vars = body.get("vars").and_then(|v| v.as_array());

    let content = match vars {
        Some(vars) => {
            vars.iter().filter_map(|v| {
                let key = v.get("key")?.as_str()?;
                let value = v.get("value")?.as_str()?;
                if key.is_empty() { return None; }
                // Quote values with spaces
                if value.contains(' ') || value.contains('"') {
                    Some(format!("{key}=\"{value}\""))
                } else {
                    Some(format!("{key}={value}"))
                }
            }).collect::<Vec<_>>().join("\n") + "\n"
        }
        None => body.get("raw").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    };

    // Replaces the file by rename, so a symlink planted at `.env` is replaced, not
    // followed; an existing file keeps its owner and mode (a tightened 640 stays),
    // a new one is handed to the web user.
    let target = services::files::resolve_safe_path(&domain, ".env")
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, &e))?;
    services::files::write_file_as(
        &target,
        &content,
        services::files::WriteAs::Keep {
            new_owner: services::site_user::of(&domain).map(|u| u.ids()),
        },
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    // Restart the app service if it's a Node/Python/Rust site — if the unit at that
    // name is in fact this site's. The name is not injective.
    if let Some(svc) = services::app_process::owned_service_name(&domain) {
        let _ = safe_command("systemctl").args(["restart", &svc]).output().await;
    }
    let (_, parked) = services::nginx::vhost_paths(&domain);
    if !std::path::Path::new(&parked).exists() {
        if let Err(e) = services::site_workers::restart_enabled_workers(&domain) {
            tracing::warn!("Failed to restart workers for {domain} after .env update: {e}");
        }
    }

    tracing::info!("Environment variables updated for {domain}");
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /nginx/sites/{domain}/disable — Disable a site by replacing its nginx config with a 503 page.
async fn disable_site(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, "Invalid domain".into()));
    }
    let (conf_path, backup_path) = services::nginx::vhost_paths(&domain);

    // Check config exists
    if !std::path::Path::new(&conf_path).exists() {
        return Err((StatusCode::NOT_FOUND, format!("No config for {domain}")));
    }

    // Back up the current config
    let live = std::fs::read_to_string(&conf_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Read config: {e}")))?;
    std::fs::copy(&conf_path, &backup_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Backup config: {e}")))?;

    // The maintenance response has to answer where the SITE answered. Naming the
    // addresses here instead of taking them from the body being parked is what
    // made disabling a site do nothing at all on any install whose panel knows
    // its own address — see `services::nginx::listener_lines`.
    let mut listeners = services::nginx::listener_lines(&live);
    if listeners.trim().is_empty() {
        listeners = "    listen 80;\n    listen [::]:80;\n".to_string();
    }

    // Write a 503 maintenance page config
    let disabled_conf = format!(
        r#"server {{
{listeners}    server_name {domain} www.{domain};
    return 503;
    error_page 503 @maintenance;
    location @maintenance {{
        default_type text/html;
        return 503 '<html><body style="font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;background:#1a1a2e;color:#e0e0e0"><div style="text-align:center"><h1>Site Disabled</h1><p>{domain} is currently disabled by the administrator.</p></div></body></html>';
    }}
}}
"#
    );

    std::fs::write(&conf_path, &disabled_conf)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Write disabled config: {e}")))?;

    // Stop and disable app process and background workers if they exist — and are this site's.
    if let Some(svc) = services::app_process::owned_service_name(&domain) {
        let _ = safe_command("systemctl").args(["stop", &svc]).output().await;
        let _ = safe_command("systemctl").args(["disable", &svc]).output().await;
    }
    let _ = services::site_workers::stop_all_workers(&domain);

    // Reload nginx
    services::nginx::reload().await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Nginx reload: {e}")))?;

    tracing::info!("Site disabled: {domain}");
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /nginx/sites/{domain}/enable — Re-enable a disabled site by restoring its nginx config.
async fn enable_site(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, "Invalid domain".into()));
    }
    let (conf_path, backup_path) = services::nginx::vhost_paths(&domain);

    // Restore the backed-up config
    if !std::path::Path::new(&backup_path).exists() {
        return Err((StatusCode::NOT_FOUND, format!("No disabled config backup for {domain}")));
    }

    // The backup holds the body as it was when the site was disabled. For a site
    // switched php→static under v2.67.0 and disabled before the operator upgraded,
    // that is the UNPATCHED body — and the startup retrofit cannot reach it: it
    // scans sites-enabled for `*.conf`, while this is `*.conf.disabled` in
    // sites-available, failing both tests. A plain copy therefore re-arms the
    // disclosure v2.68.0 shipped for, at the exact moment the body goes back into
    // service. Patch on the way in: restoring is the only path by which a disabled
    // body is ever served, so this is where that population is reachable.
    let backup = std::fs::read_to_string(&backup_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Read disabled config: {e}")))?;
    let patched = services::nginx::patch_static_vhost(&backup);
    if patched.is_some() {
        tracing::info!("Retrofitted static denies onto {domain} while re-enabling it");
    }
    std::fs::write(&conf_path, patched.as_deref().unwrap_or(&backup))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Restore config: {e}")))?;
    std::fs::remove_file(&backup_path).ok();

    // Re-enable and restart app process and enabled background workers if they exist — and are this site's.
    if let Some(svc) = services::app_process::owned_service_name(&domain) {
        let _ = safe_command("systemctl").args(["enable", &svc]).output().await;
        let _ = safe_command("systemctl").args(["restart", &svc]).output().await;
    }
    if let Err(e) = services::site_workers::start_enabled_workers(&domain) {
        tracing::warn!("Failed to restart workers for {domain} on enable: {e}");
    }

    // Reload nginx
    services::nginx::reload().await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Nginx reload: {e}")))?;

    tracing::info!("Site enabled: {domain}");
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /nginx/sites/{domain}/cache/purge — Purge FastCGI cache for a site.
async fn purge_cache(
    Path(domain): Path<String>,
) -> Result<Json<NginxResponse>, (StatusCode, Json<NginxResponse>)> {
    if !is_valid_domain(&domain) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(NginxResponse {
                success: false,
                message: "Invalid domain format".into(),
            }),
        ));
    }

    let cache_dir = format!(
        "/var/cache/nginx/fastcgi/{}",
        domain.replace('.', "_")
    );

    if !std::path::Path::new(&cache_dir).exists() {
        return Ok(Json(NginxResponse {
            success: true,
            message: "No cache directory found (cache may not be enabled)".into(),
        }));
    }

    // Remove all files in the cache directory
    match std::fs::remove_dir_all(&cache_dir) {
        Ok(_) => {
            // Recreate the empty directory
            std::fs::create_dir_all(&cache_dir).ok();
            if let Err(msg) = chown_cache_dir(&cache_dir) {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(NginxResponse { success: false, message: msg }),
                ));
            }
            tracing::info!("FastCGI cache purged for {domain}");
            Ok(Json(NginxResponse {
                success: true,
                message: format!("FastCGI cache purged for {domain}"),
            }))
        }
        Err(e) => {
            tracing::warn!("Failed to purge cache for {domain}: {e}");
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(NginxResponse {
                    success: false,
                    message: format!("Failed to purge cache: {e}"),
                }),
            ))
        }
    }
}

// ── Redis object cache per site ─────────────────────────────────────

#[derive(Deserialize)]
struct RedisEnableBody {
    redis_db: i32,
    php_preset: Option<String>,
}

/// POST /nginx/sites/{domain}/redis/enable — Configure Redis object cache for a PHP site.
async fn redis_enable(
    Path(domain): Path<String>,
    Json(body): Json<RedisEnableBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid domain"}))));
    }

    let redis_db = body.redis_db.clamp(0, 15);

    // Verify Redis is running
    let redis_cli = crate::services::pkg::redis_cli_bin().await;
    let check = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        safe_command(redis_cli).args(["ping"]).output(),
    ).await;

    match check {
        Ok(Ok(out)) if String::from_utf8_lossy(&out.stdout).trim() == "PONG" => {}
        _ => {
            return Err((StatusCode::PRECONDITION_FAILED, Json(serde_json::json!({
                "error": "Redis is not running. Install Redis first from the Services page."
            }))));
        }
    }

    // For WordPress sites, configure wp-config.php
    if body.php_preset.as_deref() == Some("wordpress") {
        // The site's own user owns public/, so wp-config.php may be a planted symlink:
        // read and rewrite it only through the pinned-path layer.
        let wp_err = |m: String| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": m})));
        let wp_config = services::files::resolve_safe_path(&domain, "public/wp-config.php")
            .map_err(|e| wp_err(format!("Read wp-config: {e}")))?;
        let current = services::files::read_text_optional(&wp_config)
            .await
            .map_err(|e| wp_err(format!("Read wp-config: {e}")))?;
        if let Some(content) = current {

            // Remove any existing Redis config lines
            let cleaned: Vec<&str> = content.lines()
                .filter(|l| !l.contains("WP_REDIS_") && !l.contains("WP_CACHE_KEY_SALT"))
                .collect();

            // Insert Redis config before "That's all, stop editing!" or before first require
            let redis_config = format!(
                "// Redis Object Cache (managed by DockPanel)\n\
                 define('WP_REDIS_HOST', '127.0.0.1');\n\
                 define('WP_REDIS_PORT', 6379);\n\
                 define('WP_REDIS_DATABASE', {redis_db});\n\
                 define('WP_CACHE_KEY_SALT', '{domain}:');\n\
                 define('WP_REDIS_TIMEOUT', 1);\n\
                 define('WP_REDIS_READ_TIMEOUT', 1);\n"
            );

            let joined = cleaned.join("\n");
            let new_content = if let Some(pos) = joined.find("/* That's all, stop editing!") {
                format!("{}\n{}\n{}", &joined[..pos], redis_config, &joined[pos..])
            } else if let Some(pos) = joined.find("require_once") {
                format!("{}\n{}\n{}", &joined[..pos], redis_config, &joined[pos..])
            } else {
                format!("{redis_config}\n{joined}")
            };

            services::files::write_file_as(
                &wp_config,
                &new_content,
                services::files::WriteAs::Keep { new_owner: None },
            )
            .await
            .map_err(|e| wp_err(format!("Write wp-config: {e}")))?;

            // Install Redis Object Cache drop-in if not present
            let dropin = format!("/var/www/{domain}/public/wp-content/object-cache.php");
            if !std::path::Path::new(&dropin).exists() {
                // Use wp-cli to install the Redis Object Cache plugin
                let _ = services::wordpress::wp_at_root(
                    &format!("/var/www/{domain}/public"),
                    &["plugin", "install", "redis-cache", "--activate"],
                    true,
                )
                .await;

                // Enable the Redis drop-in
                let _ = services::wordpress::wp_at_root(
                    &format!("/var/www/{domain}/public"),
                    &["redis", "enable"],
                    true,
                )
                .await;
            }

            tracing::info!("WordPress Redis configured for {domain} (db: {redis_db})");
        }
    }

    tracing::info!("Redis object cache enabled for {domain} (db: {redis_db})");
    Ok(Json(serde_json::json!({
        "ok": true,
        "redis_db": redis_db,
    })))
}

/// POST /nginx/sites/{domain}/redis/disable — Remove Redis object cache config.
async fn redis_disable(
    Path(domain): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid domain"}))));
    }

    // For WordPress, remove Redis config from wp-config.php
    let wp_config = services::files::resolve_safe_path(&domain, "public/wp-config.php").ok();
    let current = match &wp_config {
        Some(target) => services::files::read_text_optional(target).await.ok().flatten(),
        None => None,
    };
    if let (Some(wp_config), Some(content)) = (wp_config, current) {
        {
            let cleaned: Vec<&str> = content.lines()
                .filter(|l| {
                    !l.contains("WP_REDIS_") &&
                    !l.contains("WP_CACHE_KEY_SALT") &&
                    !l.contains("// Redis Object Cache (managed by DockPanel)")
                })
                .collect();
            let _ = services::files::write_file_as(
                &wp_config,
                &cleaned.join("\n"),
                services::files::WriteAs::Keep { new_owner: None },
            )
            .await;
        }

        // Disable the Redis drop-in
        let _ = services::wordpress::wp_at_root(
            &format!("/var/www/{domain}/public"),
            &["redis", "disable"],
            true,
        )
        .await;
    }

    tracing::info!("Redis object cache disabled for {domain}");
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /nginx/sites/{domain}/redis/purge — Flush the Redis DB for a site.
async fn redis_purge(
    Path(domain): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid domain"}))));
    }

    let redis_db = body.get("redis_db").and_then(|v| v.as_i64()).unwrap_or(0);
    if !(0..=15).contains(&redis_db) {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid Redis DB (0-15)"}))));
    }

    let redis_cli = crate::services::pkg::redis_cli_bin().await;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        safe_command(redis_cli)
            .args(["-n", &redis_db.to_string(), "FLUSHDB"])
            .output(),
    ).await;

    match result {
        Ok(Ok(out)) if out.status.success() => {
            tracing::info!("Redis DB {redis_db} flushed for {domain}");
            Ok(Json(serde_json::json!({
                "ok": true,
                "message": format!("Redis DB {redis_db} flushed for {domain}"),
            })))
        }
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err((StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": format!("redis-cli failed: {stderr}")}))))
        }
        Ok(Err(e)) => Err((StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": format!("redis-cli: {e}")})))),
        Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, Json(serde_json::json!({"error": "Redis flush timed out"})))),
    }
}

// ── WAF (ModSecurity) per-site configuration ───────────────────────

/// POST /nginx/sites/{domain}/waf/configure — Generate per-site ModSecurity config.
async fn waf_configure(
    Path(domain): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid domain"}))));
    }

    // Verify ModSecurity is installed
    if !std::path::Path::new("/etc/modsecurity/modsecurity.conf").exists() {
        return Err((StatusCode::PRECONDITION_FAILED, Json(serde_json::json!({
            "error": "WAF not installed. Install it from the Services page first."
        }))));
    }

    let mode = body.get("mode").and_then(|v| v.as_str()).unwrap_or("detection");
    if mode != "detection" && mode != "prevention" {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Mode must be 'detection' or 'prevention'"}))));
    }
    let engine = if mode == "prevention" { "On" } else { "DetectionOnly" };

    let safe_domain = domain.replace('.', "_");
    let log_dir = "/var/log/modsecurity";
    std::fs::create_dir_all(log_dir).ok();
    std::fs::create_dir_all("/etc/modsecurity/sites").ok();

    // Generate per-site config. `ensure` also repairs an install that ended up
    // without rules, so enabling the WAF again is enough.
    let crs_dir = crate::services::waf_rules::ensure()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e}))))?;
    let crs_dir = crs_dir.display();

    let config = format!(
        "# WAF config for {domain} (managed by DockPanel)\n\
         Include /etc/modsecurity/modsecurity.conf\n\
         SecRuleEngine {engine}\n\
         SecAuditLog {log_dir}/{safe_domain}_audit.log\n\
         SecAuditLogType Serial\n\
         {body_parsers}\
         Include {crs_dir}/crs-setup.conf\n\
         Include {crs_dir}/rules/*.conf\n\
         # Allow larger request bodies for file uploads\n\
         SecRequestBodyLimit 52428800\n",
        body_parsers = crate::services::waf_rules::BODY_PARSERS,
    );

    let config_path = format!("/etc/modsecurity/sites/{safe_domain}.conf");
    std::fs::write(&config_path, &config)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": format!("Write config: {e}")}))))?;

    tracing::info!("WAF configured for {domain} (mode: {mode})");
    Ok(Json(serde_json::json!({
        "ok": true,
        "mode": mode,
        "config_path": config_path,
    })))
}

/// GET /nginx/sites/{domain}/waf/logs — Get recent WAF events.
async fn waf_logs(
    Path(domain): Path<String>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid domain"}))));
    }

    let safe_domain = domain.replace('.', "_");
    let log_path = format!("/var/log/modsecurity/{safe_domain}_audit.log");
    let limit: usize = params.get("limit").and_then(|v| v.parse().ok()).unwrap_or(50);

    if !std::path::Path::new(&log_path).exists() {
        return Ok(Json(serde_json::json!({
            "events": [],
            "total": 0,
        })));
    }

    // Read last N KB of the log and parse events
    let content = match tokio::fs::read_to_string(&log_path).await {
        Ok(c) => c,
        Err(_) => return Ok(Json(serde_json::json!({ "events": [], "total": 0 }))),
    };

    // ModSecurity audit log format: sections separated by "---xxx---"
    // Parse the last `limit` entries
    let mut events: Vec<serde_json::Value> = Vec::new();
    let mut current_event = String::new();
    let mut in_event = false;

    for line in content.lines().rev().take(10000) {
        if line.starts_with("--") && line.ends_with("-A--") {
            // Start of a new event boundary (reading backwards)
            if !current_event.is_empty() {
                if let Some(evt) = parse_modsec_event(&current_event) {
                    events.push(evt);
                    if events.len() >= limit {
                        break;
                    }
                }
                current_event.clear();
            }
            in_event = true;
        }
        if in_event {
            current_event = format!("{line}\n{current_event}");
        }
        if line.starts_with("--") && line.ends_with("-Z--") {
            in_event = false;
        }
    }

    // Handle last event
    if !current_event.is_empty() {
        if let Some(evt) = parse_modsec_event(&current_event) {
            events.push(evt);
        }
    }

    let total = events.len();
    Ok(Json(serde_json::json!({
        "events": events,
        "total": total,
    })))
}

fn parse_modsec_event(raw: &str) -> Option<serde_json::Value> {
    let mut timestamp = "";
    let mut request_line = "";
    let mut uri = "";
    let mut client_ip = "";
    let mut rule_msg = "";
    let mut severity = "";
    let mut action = "";

    for line in raw.lines() {
        if line.starts_with('[') && timestamp.is_empty() {
            timestamp = line;
        }
        if let Some(rest) = line.strip_prefix("GET ").or(line.strip_prefix("POST ").or(line.strip_prefix("PUT ").or(line.strip_prefix("DELETE ")))) {
            request_line = line;
            uri = rest.split_whitespace().next().unwrap_or("");
        }
        if line.contains("client:") || line.contains("client ") {
            if let Some(ip) = line.split("client:").nth(1).or(line.split("client ").nth(1)) {
                client_ip = ip.trim().split(',').next().unwrap_or("").trim();
            }
        }
        if line.contains("[msg \"") {
            if let Some(msg) = line.split("[msg \"").nth(1) {
                rule_msg = msg.split('"').next().unwrap_or("");
            }
        }
        if line.contains("[severity \"") {
            if let Some(sev) = line.split("[severity \"").nth(1) {
                severity = sev.split('"').next().unwrap_or("");
            }
        }
        if line.contains("Action:") {
            action = if line.contains("Intercepted") { "blocked" } else { "logged" };
        }
    }

    if rule_msg.is_empty() && request_line.is_empty() {
        return None;
    }

    Some(serde_json::json!({
        "timestamp": timestamp,
        "client_ip": client_ip,
        "request": request_line,
        "uri": uri,
        "rule_message": rule_msg,
        "severity": severity,
        "action": if action.is_empty() { "logged" } else { action },
    }))
}

// ── Image Optimization ──────────────────────────────────────────────

/// POST /nginx/sites/{domain}/optimize-images — Convert images to WebP/AVIF.
async fn optimize_images(
    Path(domain): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !is_valid_domain(&domain) {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid domain"}))));
    }

    // Where this site's files actually are. node/python/proxy serve from the site
    // root; static and php nest under `public/`. This hardcoded `public/`, which
    // for a node or python site is not where the images are — and before v2.123.0
    // that directory existed and was empty (`create_app_service` made it), so the
    // WebP/AVIF buttons reported a clean run over zero files rather than failing.
    // An absent `runtime` means an older backend, and keeps the previous behaviour.
    let runtime = body.get("runtime").and_then(|v| v.as_str());
    let site_dir = crate::services::nginx::document_root_for(
        &format!("/var/www/{domain}"),
        runtime.unwrap_or("static"),
    );
    if !std::path::Path::new(&site_dir).exists() {
        return Err((StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "Site directory not found"}))));
    }

    let format = body.get("format").and_then(|v| v.as_str()).unwrap_or("webp");
    if format != "webp" && format != "avif" {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Format must be 'webp' or 'avif'"}))));
    }
    let quality = body.get("quality").and_then(|v| v.as_u64()).unwrap_or(80);
    let quality = quality.clamp(1, 100);

    // Check if tools are installed
    let tool = match format {
        "avif" => "avifenc",
        _ => "cwebp",
    };

    let has_tool = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        safe_command("which").arg(tool).output()
    ).await.ok().and_then(|r| r.ok()).map(|o| o.status.success()).unwrap_or(false);

    if !has_tool {
        // The agent runs under ProtectSystem=strict, so `apt-get` from here dies
        // with "Read-only file system" on /var/cache/apt. `pkg::install` is the
        // one path that leaves the sandbox, takes the package lock and knows the
        // RHEL names (`libwebp-tools`, `libavif-tools`).
        let pkg = match format {
            "avif" => "libavif-bin",
            _ => "webp",
        };
        match crate::services::pkg::install(&[pkg]).await {
            Ok(()) => tracing::info!("Installed {pkg} for image optimization"),
            Err(e) => {
                return Err((StatusCode::PRECONDITION_FAILED, Json(serde_json::json!({
                    "error": format!("{tool} not available and installing '{pkg}' failed: {e}")
                }))));
            }
        }
    }

    // Find images and convert
    let _ext_pattern = "jpg,jpeg,png";
    let find_cmd = format!(
        "find {site_dir} -type f \\( -name '*.jpg' -o -name '*.jpeg' -o -name '*.png' \\) -size +1k 2>/dev/null | head -500"
    );

    let find_output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        safe_command("sh").args(["-c", &find_cmd]).output()
    ).await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, Json(serde_json::json!({"error": "Find timed out"}))))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": format!("Find: {e}")}))))?;

    let files: Vec<&str> = std::str::from_utf8(&find_output.stdout)
        .unwrap_or("")
        .lines()
        .filter(|l| !l.is_empty())
        .collect();

    let total = files.len();
    let mut converted = 0u32;
    let mut skipped = 0u32;
    let mut saved_bytes: i64 = 0;

    let site_root = std::path::PathBuf::from(format!("/var/www/{domain}"));
    for file in &files {
        let Ok(relative) = std::path::Path::new(file).strip_prefix(&site_root) else { continue };
        let Some(relative) = relative.to_str() else { continue };

        // Skip if already converted (a symlink there counts, wherever it points)
        if std::fs::symlink_metadata(format!("{file}.{format}")).is_ok() {
            skipped += 1;
            continue;
        }

        use services::image_optimize::Outcome;
        match services::image_optimize::convert(&site_root, relative, format, quality).await {
            Outcome::Converted(saved) => {
                saved_bytes += saved;
                converted += 1;
            }
            Outcome::Skipped => skipped += 1,
            Outcome::Failed => {}
        }
    }

    let saved_mb = saved_bytes as f64 / 1048576.0;
    tracing::info!("Image optimization for {domain}: {converted}/{total} converted ({format}), {saved_mb:.1}MB saved");

    Ok(Json(serde_json::json!({
        "ok": true,
        "format": format,
        "quality": quality,
        "total_images": total,
        "converted": converted,
        "skipped": skipped,
        "saved_bytes": saved_bytes,
        "saved_mb": format!("{saved_mb:.1}"),
    })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/nginx/sites/{domain}", put(put_site))
        .route("/nginx/sites/{domain}", delete(delete_site))
        .route("/nginx/sites/{domain}", get(get_site))
        .route("/nginx/sites/{domain}/rename", post(rename_site))
        .route("/nginx/sites/{domain}/disable", post(disable_site))
        .route("/nginx/sites/{domain}/enable", post(enable_site))
        .route("/nginx/sites/{domain}/app", get(app_status))
        .route("/nginx/sites/{domain}/app/restart", post(restart_app))
        .route("/nginx/sites/{domain}/cache/purge", post(purge_cache))
        .route("/nginx/sites/{domain}/redis/enable", post(redis_enable))
        .route("/nginx/sites/{domain}/redis/disable", post(redis_disable))
        .route("/nginx/sites/{domain}/redis/purge", post(redis_purge))
        .route("/nginx/sites/{domain}/waf/configure", post(waf_configure))
        .route("/nginx/sites/{domain}/waf/logs", get(waf_logs))
        .route("/nginx/sites/{domain}/optimize-images", post(optimize_images))
        .route("/nginx/test", post(test_nginx))
        .route("/nginx/reload", post(reload_nginx))
        // Redirects
        .route("/nginx/redirects/add", post(add_redirect))
        .route("/nginx/redirects/{domain}", get(list_redirects))
        .route(
            "/nginx/redirects/{domain}/remove",
            post(remove_redirect),
        )
        // Sub-path proxy routes
        .route("/nginx/proxy-routes/{domain}", put(put_proxy_routes))
        // Password Protection
        .route("/nginx/password-protect", post(password_protect))
        .route(
            "/nginx/password-protect/{domain}",
            get(list_protected),
        )
        .route(
            "/nginx/password-protect/{domain}/remove",
            post(remove_protection),
        )
        // Domain Aliases
        .route("/nginx/aliases/add", post(add_alias))
        .route("/nginx/aliases/{domain}", get(list_aliases))
        .route("/nginx/aliases/{domain}/remove", post(remove_alias))
        // Site Logs & Stats
        .route("/nginx/site-logs/{domain}", get(site_logs))
        .route("/nginx/site-stats/{domain}", get(site_stats))
        .route("/nginx/site-traffic-delta/{domain}", get(site_traffic_delta))
        .route("/nginx/last-activity/{domain}", get(last_activity))
        .route("/nginx/php-errors/{domain}", get(php_errors))
        // Site Cloning
        .route("/nginx/clone-site", post(clone_site))
        // Environment Variables
        .route("/nginx/env/{domain}", get(get_env).put(set_env))
}

/// Hand a FastCGI cache directory to the nginx worker account. A directory nginx
/// cannot write silently turns the cache off (every request is a MISS), so a
/// failed chown is the caller's error, not a success message over a dead cache.
fn chown_cache_dir(cache_dir: &str) -> Result<(), String> {
    let (u, g) = crate::services::host_env::nginx_owner();
    let owner = format!("{u}:{g}");
    match safe_command_sync("chown").args([&owner, cache_dir]).output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "Could not hand the cache directory {cache_dir} to {owner}: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("chown could not run for {cache_dir}: {e}")),
    }
}

#[cfg(test)]
mod traffic_delta_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parse_log_line_size_extracts_the_response_size_field() {
        let line = r#"1.2.3.4 - - [08/Sep/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 4521 "-" "curl/8.0""#;
        assert_eq!(parse_log_line_size(line), Some(4521));
    }

    #[test]
    fn parse_log_line_size_rejects_a_line_with_no_quoted_request() {
        assert_eq!(parse_log_line_size("not a log line"), None);
    }

    #[test]
    fn parse_log_line_size_rejects_a_non_numeric_size_field() {
        let line = r#"1.2.3.4 - - [x] "GET / HTTP/1.1" 200 not-a-number "-" "-""#;
        assert_eq!(parse_log_line_size(line), None);
    }

    fn write_temp(content: &[u8]) -> std::path::PathBuf {
        // Tests run concurrently in the same process, so PID + a coarse
        // timestamp isn't unique enough — an atomic counter is.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "dockpanel-traffic-delta-test-{}-{n}",
            std::process::id()
        ));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content).unwrap();
        f.sync_all().unwrap();
        path
    }

    fn log_line(size: u64) -> String {
        format!(
            "1.2.3.4 - - [08/Sep/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 {size} \"-\" \"-\"\n"
        )
    }

    #[tokio::test]
    async fn read_and_advance_sums_complete_lines_from_the_given_offset() {
        let l1 = log_line(100);
        let l2 = log_line(250);
        let content = format!("{l1}{l2}");
        let path = write_temp(content.as_bytes());

        let (sum, new_offset) = read_and_advance(path.to_str().unwrap(), 0).await;
        assert_eq!(sum, 350);
        assert_eq!(new_offset, content.len() as u64);

        // A second read starting at the returned offset finds nothing new.
        let (sum2, offset2) = read_and_advance(path.to_str().unwrap(), new_offset).await;
        assert_eq!(sum2, 0);
        assert_eq!(offset2, new_offset);

        std::fs::remove_file(path).ok();
    }

    #[tokio::test]
    async fn read_and_advance_only_counts_bytes_after_the_given_offset() {
        let l1 = log_line(100);
        let l2 = log_line(250);
        let content = format!("{l1}{l2}");
        let path = write_temp(content.as_bytes());

        // Simulate having already consumed the first line.
        let (sum, new_offset) = read_and_advance(path.to_str().unwrap(), l1.len() as u64).await;
        assert_eq!(sum, 250);
        assert_eq!(new_offset, content.len() as u64);

        std::fs::remove_file(path).ok();
    }

    #[tokio::test]
    async fn read_and_advance_leaves_a_partial_trailing_line_unconsumed() {
        let complete = log_line(100);
        // No trailing newline: nginx caught mid-write.
        let partial = r#"5.6.7.8 - - [x] "GET /still-writing HTTP/1.1" 200 99"#;
        let content = format!("{complete}{partial}");
        let path = write_temp(content.as_bytes());

        let (sum, new_offset) = read_and_advance(path.to_str().unwrap(), 0).await;
        // Only the complete line is counted...
        assert_eq!(sum, 100);
        // ...and the offset stops right after it, NOT at end-of-file — so the
        // partial line's bytes are re-read (and get counted) once it's finished.
        assert_eq!(new_offset, complete.len() as u64);
        assert!(new_offset < content.len() as u64);

        std::fs::remove_file(path).ok();
    }

    #[tokio::test]
    async fn read_and_advance_on_a_missing_file_returns_zero_and_the_same_offset() {
        let (sum, offset) = read_and_advance("/nonexistent/dockpanel-test-path.log", 42).await;
        assert_eq!(sum, 0);
        assert_eq!(offset, 42);
    }

    #[test]
    fn traffic_delta_query_as_pair_requires_both_fields() {
        assert_eq!(
            TrafficDeltaQuery { last_inode: Some(1), last_size: Some(2) }.as_pair(),
            Some((1, 2))
        );
        assert_eq!(
            TrafficDeltaQuery { last_inode: Some(1), last_size: None }.as_pair(),
            None
        );
        assert_eq!(
            TrafficDeltaQuery { last_inode: None, last_size: None }.as_pair(),
            None
        );
    }
}

#[cfg(test)]
mod document_root_tests {
    use super::document_root_is_allowed;

    #[test]
    fn a_root_must_be_strictly_under_var_www() {
        assert!(document_root_is_allowed("/var/www/example.com"));
        // The bare parent was what site cloning used to send: it never passed.
        assert!(!document_root_is_allowed("/var/www"));
        assert!(!document_root_is_allowed("/var/www/../etc"));
        assert!(!document_root_is_allowed("/var/wwwx/a"));
        assert!(!document_root_is_allowed("/etc"));
    }
}

#[cfg(test)]
mod rename_journal_tests {
    use super::RenameJournal;
    use std::path::{Path, PathBuf};

    /// A scratch directory named for this suite, removed when the test ends.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("dockpanel-test-rename-journal-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
        fn at(&self, name: &str) -> String {
            self.0.join(name).to_string_lossy().into_owned()
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    #[tokio::test]
    async fn moves_come_back_most_recent_first() {
        // A tree is moved, then an archive inside it is renamed: undone in the
        // wrong order the archive would be looked for at a path that is gone.
        let t = Scratch::new();
        std::fs::create_dir_all(t.at("old")).unwrap();
        std::fs::write(t.at("old/a-1.tar"), "x").unwrap();
        let mut j = RenameJournal::new("b.test");
        j.rename(&t.at("old"), &t.at("new")).unwrap();
        j.rename(&t.at("new/a-1.tar"), &t.at("new/b-1.tar")).unwrap();
        let report = j.undo().await;
        assert!(report.stuck.is_empty(), "{:?}", report.stuck);
        assert!(Path::new(&t.at("old/a-1.tar")).exists());
        assert!(!Path::new(&t.at("new")).exists());
    }

    #[tokio::test]
    async fn a_move_that_failed_is_not_undone() {
        let t = Scratch::new();
        let mut j = RenameJournal::new("b.test");
        assert!(j.rename(&t.at("missing"), &t.at("elsewhere")).is_err());
        std::fs::write(t.at("elsewhere"), "someone else's").unwrap();
        let report = j.undo().await;
        assert!(report.stuck.is_empty());
        assert_eq!(std::fs::read_to_string(t.at("elsewhere")).unwrap(), "someone else's");
    }

    #[tokio::test]
    async fn a_rewritten_file_gets_its_body_back_and_the_new_name_goes() {
        let t = Scratch::new();
        std::fs::write(t.at("new.conf"), "rewritten").unwrap();
        let mut j = RenameJournal::new("b.test");
        j.rewrote(&t.at("old.conf"), "original", &t.at("new.conf"), None, false);
        let report = j.undo().await;
        assert_eq!(std::fs::read_to_string(t.at("old.conf")).unwrap(), "original");
        assert!(!Path::new(&t.at("new.conf")).exists());
        assert!(!report.displaced_restored);
    }

    #[tokio::test]
    async fn what_the_new_name_held_before_is_restored_not_deleted() {
        let t = Scratch::new();
        std::fs::write(t.at("new.conf"), "rewritten").unwrap();
        let mut j = RenameJournal::new("b.test");
        j.rewrote(&t.at("old.conf"), "original", &t.at("new.conf"), Some("hand-written".into()), true);
        let report = j.undo().await;
        assert_eq!(std::fs::read_to_string(t.at("new.conf")).unwrap(), "hand-written");
        assert!(report.displaced_restored);
    }

    #[tokio::test]
    async fn only_the_vhost_reports_a_restored_body() {
        let t = Scratch::new();
        let mut j = RenameJournal::new("b.test");
        j.rewrote(&t.at("old.jail"), "original", &t.at("new.jail"), Some("other".into()), false);
        assert!(!j.undo().await.displaced_restored);
    }

    #[tokio::test]
    async fn a_file_that_names_the_old_domain_is_rewritten_on_the_way_and_comes_back_whole() {
        let t = Scratch::new();
        let body = "auth_basic_user_file /etc/nginx/htpasswd/a.test;\nlocation /x { auth_basic_user_file /etc/nginx/htpasswd/a.test; }\n";
        std::fs::write(t.at("old.conf"), body).unwrap();
        let mut j = RenameJournal::new("b.test");
        j.rename_rewriting(&t.at("old.conf"), &t.at("new.conf"), |b| {
            b.replace("/etc/nginx/htpasswd/a.test;", "/etc/nginx/htpasswd/b.test;")
        })
        .unwrap();
        let moved = std::fs::read_to_string(t.at("new.conf")).unwrap();
        assert_eq!(moved.matches("htpasswd/b.test;").count(), 2, "{moved}");
        assert!(!moved.contains("htpasswd/a.test"), "{moved}");
        assert!(!Path::new(&t.at("old.conf")).exists());
        let report = j.undo().await;
        assert!(report.stuck.is_empty());
        assert_eq!(std::fs::read_to_string(t.at("old.conf")).unwrap(), body);
        assert!(!Path::new(&t.at("new.conf")).exists());
    }

    #[tokio::test]
    async fn a_copy_is_removed_and_the_original_stays() {
        let t = Scratch::new();
        std::fs::create_dir_all(t.at("ssl-old")).unwrap();
        std::fs::write(t.at("ssl-old/fullchain.pem"), "cert").unwrap();
        super::copy_dir_shallow(&t.at("ssl-old"), &t.at("ssl-new")).unwrap();
        let mut j = RenameJournal::new("b.test");
        j.copied(&t.at("ssl-new"));
        let report = j.undo().await;
        assert!(report.stuck.is_empty());
        assert!(!Path::new(&t.at("ssl-new")).exists());
        assert!(Path::new(&t.at("ssl-old/fullchain.pem")).exists());
    }

    #[tokio::test]
    async fn a_step_that_cannot_be_undone_is_named_and_the_rest_still_are() {
        let t = Scratch::new();
        std::fs::write(t.at("a"), "1").unwrap();
        std::fs::write(t.at("c"), "2").unwrap();
        let mut j = RenameJournal::new("b.test");
        j.rename(&t.at("a"), &t.at("b")).unwrap();
        j.rename(&t.at("c"), &t.at("d")).unwrap();
        // The later move's target vanishes, so its undo fails.
        std::fs::remove_file(t.at("d")).unwrap();
        let report = j.undo().await;
        assert_eq!(report.stuck.len(), 1);
        assert!(report.stuck[0].contains(&t.at("d")), "{:?}", report.stuck);
        assert!(report.stuck_note().starts_with(" These could not be put back:"));
        assert!(Path::new(&t.at("a")).exists());
    }
}

#[cfg(test)]
mod rename_pool_tests {
    use super::rename_pool_names;

    #[test]
    fn the_pool_and_its_socket_follow_the_domain_and_a_longer_one_does_not() {
        let config = "[a_test]\nlisten = /run/php/php8.4-fpm-a_test.sock\n\
                      fastcgi_pass unix:/run/php/php8.4-fpm-aa_test.sock;\n";
        let renamed = rename_pool_names(config, "a.test", "b.test");
        assert!(renamed.starts_with("[b_test]\nlisten = /run/php/php8.4-fpm-b_test.sock\n"));
        assert!(renamed.contains("-fpm-aa_test.sock"));

        // RPM family, system and Remi: both end in /run/php-fpm/<pool>.sock.
        let rpm = "fastcgi_pass unix:/run/php-fpm/a_test.sock;\n\
                   fastcgi_pass unix:/var/opt/remi/php83/run/php-fpm/a_test.sock;\n\
                   fastcgi_pass unix:/run/php-fpm/www.sock;\n";
        let renamed = rename_pool_names(rpm, "a.test", "b.test");
        assert!(renamed.contains("unix:/run/php-fpm/b_test.sock;"));
        assert!(renamed.contains("php83/run/php-fpm/b_test.sock;"));
        assert!(renamed.contains("unix:/run/php-fpm/www.sock;"));
    }
}

#[cfg(test)]
mod alias_tests {
    use super::SiteConfig;
    use crate::services::nginx::{
        init_templates, render_site_config_with, server_aliases_in, with_server_aliases,
    };

    fn render(ssl: bool) -> String {
        render_with(ssl, &[]).unwrap()
    }

    fn render_with(ssl: bool, aliases: &[&str]) -> Result<String, tera::Error> {
        let cfg: SiteConfig = serde_json::from_value(serde_json::json!({
            "runtime": "proxy", "proxy_port": 3000, "ssl": ssl,
            "ssl_cert": if ssl { Some("/etc/ssl/a/fullchain.pem") } else { None },
            "ssl_key": if ssl { Some("/etc/ssl/a/privkey.pem") } else { None },
        }))
        .unwrap();
        render_site_config_with(&init_templates(), "a.example.com", &cfg, &names(aliases))
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_second_alias_extends_a_line_that_already_has_one() {
        let one = with_server_aliases(&render(false), "a.example.com", &names(&["b.example.com"])).unwrap();
        let mut now = server_aliases_in(&one, "a.example.com");
        now.push("*.example.com".into());
        let two = with_server_aliases(&one, "a.example.com", &now).unwrap();
        assert!(two.contains("server_name a.example.com b.example.com *.example.com;"), "{two}");
    }

    #[test]
    fn a_tls_vhost_is_rewritten_in_both_server_blocks_and_nothing_else_moves() {
        let base = render(true);
        let out = with_server_aliases(&base, "a.example.com", &names(&["b.example.com"])).unwrap();
        assert_eq!(out.matches("server_name a.example.com b.example.com;").count(), 2);
        assert_eq!(out.replace(" b.example.com;", ";"), base);
    }

    #[test]
    fn removing_an_alias_touches_only_the_server_name_line() {
        // The old text replace removed " alias" from the whole file, including
        // other directives and longer names that merely contained it.
        let body = "server {\n    server_name a.example.com b.example.com x.b.example.com;\n    proxy_set_header Host b.example.com ;\n}\n";
        let mut now = server_aliases_in(body, "a.example.com");
        now.retain(|n| n != "b.example.com");
        let out = with_server_aliases(body, "a.example.com", &now).unwrap();
        assert!(out.contains("server_name a.example.com x.b.example.com;"), "{out}");
        assert!(out.contains("Host b.example.com ;"), "{out}");
    }

    #[test]
    fn a_regenerated_vhost_keeps_the_names_read_from_the_one_it_replaces() {
        // The replaced file's names go in as `aliases`; two renders in a row
        // are the regeneration that used to drop them.
        let old = with_server_aliases(&render(true), "a.example.com", &names(&["b.example.com", "*.example.com"])).unwrap();
        let carried = server_aliases_in(&old, "a.example.com");
        for ssl in [false, true] {
            let out = render_with(ssl, &carried.iter().map(String::as_str).collect::<Vec<_>>()).unwrap();
            assert!(out.contains("server_name a.example.com b.example.com *.example.com;"), "{out}");
        }
    }

    #[test]
    fn a_render_refuses_a_name_that_could_leave_the_line() {
        for bad in ["b.example.com; return 301 http://x.example", "~^(.*)$", "*.com", "b.example.com }"] {
            assert!(render_with(false, &[bad]).is_err(), "accepted {bad:?}");
        }
        let dup = render_with(false, &["b.example.com", "b.example.com", "a.example.com"]).unwrap();
        assert!(dup.contains("server_name a.example.com b.example.com;"));
    }

    #[test]
    fn the_names_are_read_back_from_the_file_a_render_replaces() {
        let one = with_server_aliases(&render(true), "a.example.com", &names(&["b.example.com", "*.example.com"])).unwrap();
        assert_eq!(server_aliases_in(&one, "a.example.com"), names(&["b.example.com", "*.example.com"]));
    }

    #[test]
    fn a_line_that_is_not_this_domains_yields_nothing() {
        assert!(server_aliases_in("server { server_name other.example b.example.com; }\n", "a.example.com").is_empty());
        assert!(server_aliases_in("nothing here", "a.example.com").is_empty());
        assert!(with_server_aliases("server { listen 80; }\n", "a.example.com", &[]).is_none());
    }

    #[test]
    fn text_that_could_leave_the_server_name_line_is_dropped_on_read() {
        let body = "server_name a.example.com ok.example.com ~^(.*)$ .example.com *.com a*.example.com }  a.example.com;\n";
        assert_eq!(server_aliases_in(body, "a.example.com"), names(&["ok.example.com"]));
    }

    #[test]
    fn the_alias_validator_takes_hosts_and_zone_wildcards_only() {
        use crate::routes::is_valid_server_alias as ok;
        assert!(ok("b.example.com") && ok("*.example.com") && ok("*.a.b.example.co.uk"));
        for bad in ["", "*", "*.com", "**.example.com", "*.*.example.com", "a*.example.com",
                    "~x.example.com", ".example.com", "b.example.com;", "a b.example.com"] {
            assert!(!ok(bad), "accepted {bad:?}");
        }
    }
}

#[cfg(test)]
mod root_auth_tests {
    use super::{root_auth_block, strip_root_auth, ROOT_AUTH_MARKER};

    #[test]
    fn the_whole_site_rule_is_server_level_not_a_second_location() {
        let b = root_auth_block("/etc/nginx/htpasswd/a.example");
        assert!(b.starts_with(ROOT_AUTH_MARKER));
        assert!(b.contains("auth_basic $dp_auth_realm;"));
        assert!(b.contains("auth_basic_user_file /etc/nginx/htpasswd/a.example;"));
        // The vhost owns `location /`; a second one is a duplicate-location error.
        assert!(!b.contains("location"), "{b}");
    }

    #[test]
    fn the_acme_challenge_stays_open() {
        let b = root_auth_block("/x");
        assert!(b.contains(r"if ($uri ~ ^/\.well-known/acme-challenge/) { set $dp_auth_realm off; }"), "{b}");
    }

    #[test]
    fn stripping_the_whole_site_rule_keeps_location_rules() {
        let loc = "location /admin {\n    auth_basic \"Restricted\";\n    auth_basic_user_file /x;\n}\n";
        let content = format!("{}{}", root_auth_block("/x"), loc);
        assert_eq!(strip_root_auth(&content), loc);
        assert_eq!(strip_root_auth(&root_auth_block("/x")), "");
        assert_eq!(strip_root_auth(loc), loc);
    }
}

#[cfg(test)]
mod redirect_and_proxy_route_tests {
    use super::{
        parse_redirect_rules, patch_vhost_proxy_routes_include, remove_redirect_rule,
        render_redirect_rule,
    };

    #[test]
    fn redirect_rules_cover_exact_prefix_and_whole_domain_while_keeping_acme_open() {
        let (exact_line, exact_kind, exact_src) =
            render_redirect_rule("/old", "https://example.com/new", "301", "exact", false).unwrap();
        assert_eq!(exact_kind, "exact");
        assert_eq!(exact_src, "/old");
        assert_eq!(exact_line, "location = /old { return 301 https://example.com/new; }\n");

        let (prefix_line, prefix_kind, prefix_src) =
            render_redirect_rule("/blog/", "https://blog.example.com/", "302", "prefix", true).unwrap();
        assert_eq!(prefix_kind, "prefix");
        assert_eq!(prefix_src, "/blog/");
        assert_eq!(prefix_line, "location ^~ /blog/ { return 302 https://blog.example.com$request_uri; }\n");

        let (domain_line, domain_kind, domain_src) =
            render_redirect_rule("/", "https://old.example.test/", "301", "domain", true).unwrap();
        assert_eq!(domain_kind, "domain");
        assert_eq!(domain_src, "/");
        assert!(domain_line.contains("^/\\.well-known/acme-challenge/"));
        assert!(domain_line.contains("return 301 https://old.example.test$request_uri;"));
        assert!(!domain_line.contains("location"), "whole-domain rule must not collide with location /");

        // Prefix on `/` is normalized to `domain` so nginx never sees duplicate `location /`.
        let (_, norm_kind, _) =
            render_redirect_rule("/", "https://old.example.test", "301", "prefix", false).unwrap();
        assert_eq!(norm_kind, "domain");

        // Dollar signs in user-supplied target are rejected (agent owns `$request_uri`).
        assert!(render_redirect_rule("/a", "https://evil.test/$host", "301", "exact", false).is_err());

        let combined = format!("{exact_line}{prefix_line}{domain_line}");
        let parsed = parse_redirect_rules(&combined);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0]["match_type"], "exact");
        assert_eq!(parsed[0]["preserve_path"], false);
        assert_eq!(parsed[1]["match_type"], "prefix");
        assert_eq!(parsed[1]["preserve_path"], true);
        assert_eq!(parsed[1]["target"], "https://blog.example.com");
        assert_eq!(parsed[2]["match_type"], "domain");
        assert_eq!(parsed[2]["source"], "/");
        assert_eq!(parsed[2]["preserve_path"], true);

        let without_domain = remove_redirect_rule(&combined, "/", Some("domain"));
        assert_eq!(parse_redirect_rules(&without_domain).len(), 2);
        let without_prefix = remove_redirect_rule(&without_domain, "/blog/", Some("prefix"));
        assert_eq!(parse_redirect_rules(&without_prefix).len(), 1);
    }

    #[test]
    fn patch_vhost_proxy_routes_include_inserts_idempotently_and_removes_cleanly() {
        let vhost = "server {\n    listen 443 ssl;\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n    }\n}\n";
        let added = patch_vhost_proxy_routes_include(vhost, "otp.pt", true);
        assert!(added.contains("    include /etc/nginx/proxy-routes/otp.pt.conf;\n    location / {"));
        assert_eq!(patch_vhost_proxy_routes_include(&added, "otp.pt", true), added);
        let removed = patch_vhost_proxy_routes_include(&added, "otp.pt", false);
        assert_eq!(removed, vhost);
    }
}
