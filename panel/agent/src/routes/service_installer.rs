use axum::{
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use std::time::Duration;
use crate::safe_cmd::{safe_command, safe_command_unsandboxed};

use super::AppState;

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

fn ok(msg: &str) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "message": msg }))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/services/install-status", get(install_status))
        .route("/services/install/php", post(install_php))
        .route("/services/install/certbot", post(install_certbot))
        .route("/services/install/ufw", post(install_ufw))
        .route("/services/install/fail2ban", post(install_fail2ban))
        .route("/services/install/powerdns", post(install_powerdns))
        .route("/services/install/redis", post(install_redis))
        .route("/services/install/mysql", post(install_mysql))
        .route("/services/mysql/connect", post(connect_mysql))
        .route("/services/install/nodejs", post(install_nodejs))
        .route("/services/install/composer", post(install_composer))
        .route("/services/install/sshpass", post(install_sshpass))
        .route("/services/uninstall/php", post(uninstall_php))
        .route("/services/uninstall/certbot", post(uninstall_certbot))
        .route("/services/uninstall/ufw", post(uninstall_ufw))
        .route("/services/uninstall/fail2ban", post(uninstall_fail2ban))
        .route("/services/uninstall/powerdns", post(uninstall_powerdns))
        .route("/services/uninstall/redis", post(uninstall_redis))
        .route("/services/uninstall/mysql", post(uninstall_mysql))
        .route("/services/uninstall/nodejs", post(uninstall_nodejs))
        .route("/services/uninstall/composer", post(uninstall_composer))
        .route("/services/install/waf", post(install_waf))
        .route("/services/uninstall/waf", post(uninstall_waf))
        .route("/services/upgrade/waf-rules", post(upgrade_waf_rules))
        .route("/services/install/cloudflared", post(install_cloudflared))
        .route("/services/uninstall/cloudflared", post(uninstall_cloudflared))
        .route("/services/cloudflared/configure", post(configure_cloudflared))
        .route("/services/cloudflared/status", get(cloudflared_status))
}

// ── Status check ────────────────────────────────────────────────────────

async fn install_status() -> Result<Json<serde_json::Value>, ApiErr> {
    let pdns_installed = is_installed("pdns-server").await;
    let pdns_running = is_active("pdns").await;

    // Keep these version lists in lock-step with php.rs ALLOWED_VERSIONS — both
    // installer paths (setup.sh, php.rs, this file) install `php{ver}-fpm`
    // directly (never the `php-fpm` metapackage), so a missing version here
    // reports an installed+running PHP as absent on the Services page. On RPM
    // hosts, Remi SCL parallel versions (`php81-php-fpm`..`php85-php-fpm`) also
    // count as installed/running alongside any system `php-fpm`.
    let is_rpm = crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm;
    let sys_rpm_php = if is_rpm {
        crate::services::pkg::installed_php_version().await
    } else {
        None
    };
    let mut php_versions: Vec<String> = Vec::new();
    let mut php_installed = false;
    let mut php_running = false;
    for v in ["8.5", "8.4", "8.3", "8.2", "8.1"] {
        if is_rpm {
            let remi = crate::services::pkg::is_remi_php_installed(v).await;
            let sys = sys_rpm_php.as_deref() == Some(v);
            if remi || sys {
                php_versions.push(v.to_string());
                php_installed = true;
            }
            if remi
                && let Some(unit) = crate::services::pkg::remi_php_fpm_unit(v)
                && is_active(&unit).await
            {
                php_running = true;
            }
            if sys && is_active("php-fpm").await {
                php_running = true;
            }
        } else if is_installed(&format!("php{v}-fpm")).await {
            php_versions.push(v.to_string());
            php_installed = true;
            if is_active(&format!("php{v}-fpm")).await {
                php_running = true;
            }
        }
    }
    if is_rpm {
        if let Some(ref sv) = sys_rpm_php
            && !php_versions.contains(sv)
        {
            php_versions.push(sv.clone());
            php_installed = true;
            if is_active("php-fpm").await {
                php_running = true;
            }
        }
    } else if !php_installed && is_installed("php-fpm").await {
        php_installed = true;
        if is_active("php-fpm").await {
            php_running = true;
        }
    }
    let certbot_installed = which("certbot").await;
    let ufw_installed = which("ufw").await;
    let ufw_active = is_ufw_active().await;
    let fw_backend = crate::services::firewall::host_firewall_unit().await;
    let (fw_installed, fw_active) = if fw_backend == "firewalld" {
        let installed =
            crate::services::firewall::is_firewalld_installed() || which("firewall-cmd").await;
        let active = is_active("firewalld").await;
        (installed, active)
    } else {
        (ufw_installed, ufw_active)
    };
    let fail2ban_installed = is_installed("fail2ban").await;
    let fail2ban_running = is_active("fail2ban").await;

    // Detect installed PHP version
    let php_version = detect_php_version()
        .await
        .or_else(|| php_versions.first().cloned());

    let redis_installed = crate::services::pkg::redis_server_installed().await;
    let redis_unit = crate::services::pkg::service_name("redis-server").await;
    let redis_running = is_active(&redis_unit).await;

    let mariadb_conflict = crate::services::pkg::mariadb_server_installed().await;
    let mysqld_ver = crate::services::pkg::detect_mysqld_version().await;
    let mysql_installed = !mariadb_conflict
        && (mysqld_ver.as_ref().is_some_and(|(_, is_m)| !*is_m)
            || is_installed("mysql-server").await
            || is_installed("mysql-community-server").await);
    let mysql_version = if mysql_installed {
        mysqld_ver.filter(|(_, is_m)| !*is_m).map(|(v, _)| v)
    } else {
        None
    };
    let mysql_unit = crate::services::pkg::mysql_service_unit().await;
    let mysql_running = mysql_installed && is_active(&mysql_unit).await;
    let (mysql_port, mysql_bind_address) = if mysql_running {
        observe_local_mysql_endpoint(None).await
    } else {
        (None, None)
    };
    let mysql_client_native = crate::services::external_db::has_native_client(
        &crate::services::external_db::RemoteTarget {
            engine: "mysql".to_string(),
            host: "127.0.0.1".to_string(),
            port: 3306,
            tls_mode: "prefer".to_string(),
            server_major: None,
        },
    )
    .await;
    let (mysql_avail_state, mysql_unavailable_reason) = if mariadb_conflict {
        (
            crate::services::pkg::PackageAvailability::NotAvailable,
            Some(
                "MariaDB server is already installed on this host; installing native MySQL alongside it would conflict with its data directory."
                    .to_string(),
            ),
        )
    } else {
        mysql_availability_cached(mysql_installed).await
    };
    let (mysql_available, mysql_availability_label) = match mysql_avail_state {
        crate::services::pkg::PackageAvailability::Available => (Some(true), "available"),
        crate::services::pkg::PackageAvailability::NotAvailable => (Some(false), "unavailable"),
        crate::services::pkg::PackageAvailability::Unknown => (None, "unknown"),
    };

    let nodejs_installed = which("node").await;
    let composer_installed = which("composer").await;

    // Ubuntu 24.04 (Noble) renamed libmodsecurity3 → libmodsecurity3t64 in the
    // time_t-64 ABI transition (virtual-provides, no transitional shim). Check
    // both names so the install-state detect works on Noble and Debian alike.
    let waf_installed = std::path::Path::new("/etc/modsecurity/modsecurity.conf").exists()
        && (is_installed("libmodsecurity3").await
            || is_installed("libmodsecurity3t64").await);
    let (waf_avail_state, waf_unavailable_reason) = waf_availability_cached(waf_installed).await;
    let (waf_available, waf_availability_label) = match waf_avail_state {
        crate::services::pkg::PackageAvailability::Available => (Some(true), "available"),
        crate::services::pkg::PackageAvailability::NotAvailable => (Some(false), "unavailable"),
        crate::services::pkg::PackageAvailability::Unknown => (None, "unknown"),
    };

    let cloudflared_installed = which("cloudflared").await;
    let cloudflared_running = is_active("cloudflared").await;
    // No unit to probe: sshpass is a binary the backup path execs, not a daemon.
    let sshpass_installed = which("sshpass").await;

    Ok(Json(serde_json::json!({
        "php": { "installed": php_installed, "running": php_running, "version": php_version, "versions": php_versions },
        "certbot": { "installed": certbot_installed },
        "ufw": { "installed": ufw_installed, "active": ufw_active },
        "firewall": { "backend": fw_backend, "installed": fw_installed, "active": fw_active },
        "fail2ban": { "installed": fail2ban_installed, "running": fail2ban_running },
        "powerdns": { "installed": pdns_installed, "running": pdns_running },
        "redis": { "installed": redis_installed, "running": redis_running },
        "mysql": {
            "installed": mysql_installed,
            "running": mysql_running,
            "version": mysql_version,
            "port": mysql_port,
            "bind_address": mysql_bind_address,
            "client_native": mysql_client_native,
            "mariadb_conflict": mariadb_conflict,
            "available": mysql_available,
            "availability": mysql_availability_label,
            "unavailable_reason": mysql_unavailable_reason,
        },
        "nodejs": { "installed": nodejs_installed },
        "composer": { "installed": composer_installed },
        "waf": {
            "installed": waf_installed,
            "available": waf_available,
            "availability": waf_availability_label,
            "unavailable_reason": waf_unavailable_reason,
            // The rule set against the one this release carries. Only meaningful
            // once the WAF is installed.
            "crs": if waf_installed { Some(crate::services::waf_rules::status()) } else { None },
        },
        "cloudflared": { "installed": cloudflared_installed, "running": cloudflared_running },
        "sshpass": { "installed": sshpass_installed },
    })))
}

// ── PHP installer ───────────────────────────────────────────────────────

async fn install_php() -> Result<Json<serde_json::Value>, ApiErr> {
    let _php = crate::routes::php::PHP_CHANGE.lock().await;
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing PHP").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing PHP...");

    // Version selection is the one part that genuinely differs by family.
    // apt picks a version out of the archive; dnf resolves `php-fpm` to the
    // NON-modular base package unless a module stream is enabled first — which
    // on Rocky 9 means PHP 8.0, older than every stream the box offers and
    // end-of-life since 2023, installed silently under a green status (s266).
    let streams = pkg::php_streams().await;
    let version = if streams.is_empty() {
        if pkg::manager().await == pkg::PkgMgr::Rpm {
            pkg::available_rpm_php_version()
                .await
                .unwrap_or_else(|| "8.3".to_string())
        } else {
            detect_available_php()
                .await
                .unwrap_or_else(|| "8.3".to_string())
        }
    } else {
        // Honour the distro's newest stream. `detect_available_php` probes
        // apt-cache and cannot answer here, so it is not consulted.
        let chosen = streams[0].clone();
        pkg::enable_php_stream(&chosen).await.map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Could not select PHP {chosen}: {e}"))
        })?;
        chosen
    };

    // Core first (must succeed), then only the extensions this box has a real
    // candidate for. Both families need that split: one uninstallable name
    // fails the ENTIRE transaction on apt (Lesson #73) and equally on dnf,
    // which answers a missing package with "Unable to find a match" and
    // installs nothing.
    let core = [format!("php{version}-fpm"), format!("php{version}-cli")];
    let core_refs: Vec<&str> = core.iter().map(String::as_str).collect();
    pkg::install(&core_refs).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PHP install failed: {e}"))
    })?;

    let exts: Vec<String> = [
        "mysql", "pgsql", "sqlite3", "curl", "gd", "mbstring",
        "xml", "zip", "bcmath", "intl", "readline", "opcache",
    ]
    .iter()
    .map(|e| format!("php{version}-{e}"))
    .collect();
    let ext_refs: Vec<&str> = exts.iter().map(String::as_str).collect();
    let skipped = pkg::install_available(&ext_refs).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PHP extension install failed: {e}"))
    })?;
    if !skipped.is_empty() {
        // Not a failure: newer PHP builds some of these in (8.5 absorbed
        // opcache) and the RHEL family provides curl/sqlite3/json from
        // php-common. Logged so an operator asking "where is my zip extension"
        // has an answer.
        tracing::info!("PHP extensions with no candidate here, skipped: {}", skipped.join(" "));
    }

    // The UNIT name is a separate translation from the PACKAGE name — on the
    // RHEL family the package set is unversioned and so is the unit, so
    // enabling `php8.3-fpm` there would enable nothing at all.
    if pkg::manager().await == pkg::PkgMgr::Rpm {
        if let Err(e) = crate::routes::php::ensure_fpm_nginx_acl("/etc/php-fpm.d/www.conf").await {
            tracing::warn!("PHP-FPM nginx socket ACL patch failed: {e}");
        }
    }

    crate::routes::php::write_php_security_ini().await;

    let unit = pkg::service_name(&format!("php{version}-fpm")).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["enable", &unit]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["restart", &unit]).output()).await;

    tracing::info!("PHP {version} installed (unit {unit})");
    Ok(ok(&format!("PHP {version} with FPM installed and started")))
}

// ── Certbot installer ───────────────────────────────────────────────────

async fn install_certbot() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing Certbot").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing Certbot...");

    // On the RHEL family EPEL packages certbot and its nginx plugin directly.
    // The snap-then-pip ladder below is a Debian/Ubuntu strategy for getting a
    // 4.x certbot with ARI support; snap is not the idiomatic route here, and
    // the whole ladder was unreachable anyway because the guard refused before
    // any of it ran — this refusal was over-broad, since its only apt call is
    // `python3-venv` inside the *fallback*.
    if pkg::manager().await == pkg::PkgMgr::Rpm {
        pkg::install(&["certbot", "python3-certbot-nginx"]).await.map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Certbot install failed: {e}"))
        })?;
        // EPEL ships a renewal timer with the package.
        let _ = tokio::time::timeout(Duration::from_secs(30),
            safe_command("systemctl").args(["enable", "--now", "certbot-renew.timer"]).output()).await;
        tracing::info!("Certbot installed from EPEL with the nginx plugin");
        return Ok(ok("Certbot installed with the nginx plugin and automatic renewal"));
    }

    // Remove old apt-based certbot first (if present) to avoid conflicts
    let _ = safe_command_unsandboxed("sh", &[])
        .args(["-c", "systemctl stop certbot.timer 2>/dev/null; systemctl disable certbot.timer 2>/dev/null; DEBIAN_FRONTEND=noninteractive apt-get purge -y certbot python3-certbot-nginx 2>/dev/null; true"])
        .output_with_timeout(Duration::from_secs(120))
        .await;

    // Strategy: snap (gets certbot 4.x with ARI support for 45-day certs)
    // Fallback: pip (works when snap is unavailable)
    let snap_ok = tokio::time::timeout(
        Duration::from_secs(300),
        safe_command_unsandboxed("sh", &[])
            .args(["-c", "snap install --classic certbot && ln -sf /snap/bin/certbot /usr/bin/certbot"])
            .output()
    ).await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| o.status.success())
        .unwrap_or(false);

    // Install nginx plugin separately (non-fatal if it fails — certbot still works)
    if snap_ok {
        let _ = tokio::time::timeout(
            Duration::from_secs(120),
            safe_command_unsandboxed("sh", &[])
                .args(["-c", "snap set certbot trust-plugin-with-root=ok && snap install certbot-nginx"])
                .output()
        ).await;
    }

    if snap_ok {
        tracing::info!("Certbot installed via snap (4.x with ARI support)");
        // snap auto-renewal runs via snap.certbot.renew.timer
        let _ = tokio::time::timeout(Duration::from_secs(30),
            safe_command("systemctl").args(["enable", "snap.certbot.renew.timer"]).output()).await;
        let _ = tokio::time::timeout(Duration::from_secs(30),
            safe_command("systemctl").args(["start", "snap.certbot.renew.timer"]).output()).await;
        return Ok(ok("Certbot 4.x installed via snap with nginx plugin and auto-renewal (ARI-ready for 45-day certs)"));
    }

    tracing::warn!("Snap certbot failed, falling back to pip...");

    // Fallback: pip install (gets latest certbot from PyPI)
    let pip_ok = safe_command_unsandboxed("sh", &[])
            .args(["-c", "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv && \
                python3 -m venv /opt/certbot && \
                /opt/certbot/bin/pip install --upgrade pip && \
                /opt/certbot/bin/pip install certbot certbot-nginx && \
                ln -sf /opt/certbot/bin/certbot /usr/bin/certbot"])
        .output_with_timeout(Duration::from_secs(300))
        .await
        .ok()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if pip_ok {
        tracing::info!("Certbot installed via pip");
        // Create systemd timer for auto-renewal
        let timer_unit = "[Unit]\nDescription=Certbot renewal timer\n\n[Timer]\nOnCalendar=*-*-* 00,12:00:00\nRandomizedDelaySec=3600\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";
        let service_unit = "[Unit]\nDescription=Certbot renewal\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/certbot renew --quiet --deploy-hook \"systemctl reload nginx\"\n";
        for (path, unit) in [
            ("/etc/systemd/system/certbot.timer", timer_unit),
            ("/etc/systemd/system/certbot.service", service_unit),
        ] {
            std::fs::write(path, unit).map_err(|e| {
                err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Certbot installed but the renewal unit {path} could not be written: {e}"))
            })?;
        }
        let _ = tokio::time::timeout(Duration::from_secs(30), safe_command("systemctl").args(["daemon-reload"]).output()).await;
        let _ = tokio::time::timeout(Duration::from_secs(30), safe_command("systemctl").args(["enable", "certbot.timer"]).output()).await;
        let _ = tokio::time::timeout(Duration::from_secs(30), safe_command("systemctl").args(["start", "certbot.timer"]).output()).await;
        return Ok(ok("Certbot installed via pip with nginx plugin and auto-renewal timer"));
    }

    Err(err(StatusCode::INTERNAL_SERVER_ERROR, "Certbot install failed: both snap and pip methods failed"))
}

// ── UFW installer ───────────────────────────────────────────────────────

/// Install UFW — on Debian/Ubuntu only, **deliberately**.
///
/// This is the one installer s266 did NOT give a `dnf` path, and the reason is
/// the s265 outage: the RHEL family boots with **firewalld** enforcing, and
/// installing UFW beside it produces two rule sets where the one nobody
/// configured is the one the kernel consults. That is how a box ended up with
/// 80/443 "open" in ufw, unreachable in practice, and no certificate — because
/// Let's Encrypt could not fetch the ACME challenge either.
///
/// UFW *is* installable from EPEL, so "the package exists" is true and beside
/// the point. Ports are opened through [`crate::services::firewall`], which
/// speaks to whichever filter is actually running, so refusing costs nothing.
async fn install_ufw() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing UFW").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    if let Some(why) = pkg::ufw_refusal_reason().await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing UFW...");

    pkg::install(&["ufw"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("UFW install failed: {e}"))
    })?;

    // Configure default rules
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("ufw").args(["default", "deny", "incoming"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("ufw").args(["default", "allow", "outgoing"]).output()).await;

    // Open essential ports. Routed through the firewall service rather than
    // `ufw` directly so the result is a fact we can report instead of assume —
    // `open_mail_ports()` used to discard every result and log success anyway.
    let failed = crate::services::firewall::allow_tcp_ports(
        &["22", "80", "443", "587", "993"],
    ).await;

    // Enable (--force to skip interactive prompt)
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("ufw").args(["--force", "enable"]).output()).await;

    if !failed.is_empty() {
        tracing::warn!("UFW installed but these ports could not be opened: {}", failed.join(" "));
        return Ok(ok(&format!(
            "UFW installed, but these ports could not be opened: {}",
            failed.join(", ")
        )));
    }

    tracing::info!("UFW installed and enabled with default rules");
    Ok(ok("UFW installed — SSH, HTTP, HTTPS, SMTP, IMAPS ports opened"))
}

// ── Fail2Ban installer ──────────────────────────────────────────────────

async fn install_fail2ban() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing Fail2Ban").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing Fail2Ban...");

    pkg::install(&["fail2ban"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Fail2Ban install failed: {e}"))
    })?;

    // Write default jail config
    let jail_config = r#"[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 5

[sshd]
enabled = true

[nginx-http-auth]
enabled = true

[nginx-limit-req]
enabled = true

[postfix]
enabled = true

[dovecot]
enabled = true
"#;

    tokio::fs::write("/etc/fail2ban/jail.local", jail_config)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Fail2Ban installed but its jail config could not be written: {e}")))?;

    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["enable", "fail2ban"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["restart", "fail2ban"]).output()).await;

    tracing::info!("Fail2Ban installed with default jails");
    Ok(ok("Fail2Ban installed with SSH, Nginx, Postfix, Dovecot jails"))
}

// ── PowerDNS installer ──────────────────────────────────────────────────

/// Addresses pdns should bind, or `None` to leave PowerDNS on its `0.0.0.0`
/// default.
///
/// Ubuntu runs systemd-resolved, whose stub listeners own `127.0.0.53:53` and
/// `127.0.0.54:53`. A wildcard bind therefore fails with EADDRINUSE and pdns
/// crash-loops, so when port 53 is already spoken for we pin pdns to the real
/// interface addresses and leave the stub resolver alone. Distros without a
/// stub listener (Debian 12 ships none) keep the wildcard bind, which also
/// keeps pdns listening on addresses added after install.
async fn pdns_local_addresses() -> Option<String> {
    // apt's postinst starts pdns with the stock config, so pdns may be holding
    // :53 itself by now. Ignore its own sockets — only a *foreign* listener
    // means the wildcard bind is unavailable.
    let listeners = safe_command("ss").args(["-tulnpH", "sport", "=", ":53"]).output().await
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let busy = listeners
        .lines()
        .any(|l| !l.trim().is_empty() && !l.contains("pdns"));
    if !busy {
        return None;
    }

    let out = safe_command("ip").args(["-o", "addr", "show", "scope", "global"]).output().await.ok()?;
    let mut addrs: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().nth(3))
        .filter_map(|cidr| cidr.split('/').next())
        .map(str::to_string)
        .collect();
    if addrs.is_empty() {
        return None;
    }
    // Loopback stays reachable for local tooling; 127.0.0.1 never collides with
    // the stub listeners, which sit on .53/.54.
    addrs.push("127.0.0.1".to_string());
    Some(addrs.join(","))
}

/// The panel's PostgreSQL password, parsed out of the API's env file.
///
/// `setup.sh` writes `DATABASE_URL=postgresql://dockpanel:<pw>@127.0.0.1:<port>/dockpanel`
/// to `/etc/dockpanel/api.env` (mode 600, and the agent runs as root). Env vars
/// are checked first so a non-standard deployment can still override.
async fn panel_db_password() -> Option<String> {
    fn password_from_url(url: &str) -> Option<String> {
        let creds = url.split("://").nth(1)?.split('@').next()?;
        let pw = creds.split(':').nth(1)?;
        (!pw.is_empty()).then(|| pw.to_string())
    }

    if let Ok(pw) = std::env::var("PANEL_DB_PASSWORD") {
        if !pw.is_empty() {
            return Some(pw);
        }
    }
    if let Some(pw) = std::env::var("DATABASE_URL").ok().as_deref().and_then(password_from_url) {
        return Some(pw);
    }

    let env_file = tokio::fs::read_to_string("/etc/dockpanel/api.env").await.ok()?;
    env_file
        .lines()
        .find_map(|l| l.trim().strip_prefix("DATABASE_URL="))
        .map(|v| v.trim_matches(['"', '\''].as_ref()))
        .and_then(password_from_url)
}

/// Whether pdns settled into `active`.
///
/// A failing pdns is restarted by systemd, so a single probe can catch it
/// mid-`activating` and read as healthy. Poll until it is unambiguously up or
/// the budget runs out.
async fn pdns_is_active() -> bool {
    for _ in 0..10 {
        let state = safe_command("systemctl").args(["is-active", "pdns"]).output().await
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        if state == "active" {
            return true;
        }
        if state == "failed" || state == "inactive" {
            return false;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    false
}

/// The most useful line from pdns's journal, for the operator-facing error.
async fn pdns_failure_detail() -> String {
    let journal = safe_command("journalctl")
        .args(["-u", "pdns", "--no-pager", "-n", "40", "-o", "cat"])
        .output().await
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    journal
        .lines()
        .rev()
        .find(|l| l.contains("Fatal error") || l.contains("Unable to bind") || l.contains("error"))
        .map(|l| l.trim().chars().take(300).collect::<String>())
        .unwrap_or_else(|| "check `journalctl -u pdns` for details".to_string())
}

/// Pure distro-family mapping for PowerDNS's configuration directory.
///
/// Keyed strictly on the package manager family — never on whether `/etc/pdns`
/// exists on disk, because `agent_unit::heal_agent_unit()` and `setup.sh`
/// pre-create every `ReadWritePaths` directory (including `-/etc/pdns`) on
/// Debian/Ubuntu hosts too.
fn pdns_conf_dir_for(is_rpm: bool) -> &'static str {
    if is_rpm {
        "/etc/pdns"
    } else {
        "/etc/powerdns"
    }
}

async fn pdns_conf_dir() -> &'static str {
    pdns_conf_dir_for(crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm)
}

async fn selinux_active() -> bool {
    if std::path::Path::new("/sys/fs/selinux/enforce").exists() {
        return true;
    }
    safe_command("selinuxenabled")
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

async fn selinux_restorecon_path(path: &str) {
    if !selinux_active().await || !std::path::Path::new(path).exists() {
        return;
    }
    match safe_command_unsandboxed("restorecon", &[])
        .args(["-RF", path])
        .output()
        .await
    {
        Ok(o) if o.status.success() => {}
        Ok(o) => tracing::warn!(
            "SELinux: restorecon -RF {path} failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => tracing::warn!("SELinux: restorecon unavailable for {path}: {e}"),
    }
}

/// Apply the first SELinux type accepted by the host policy to `path` via
/// `semanage fcontext` + `restorecon -RF`, falling back to `chcon -R -t`.
async fn selinux_label_dir_with_fallback(path: &str, types: &[&str]) {
    if types.is_empty() || !selinux_active().await {
        return;
    }
    if safe_command("semanage")
        .arg("--help")
        .output()
        .await
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        let _ = crate::services::pkg::install_available(&["policycoreutils-python-utils"]).await;
    }
    let spec = format!("{path}(/.*)?");
    for &ty in types {
        let added = safe_command_unsandboxed("semanage", &[])
            .args(["fcontext", "-a", "-t", ty, &spec])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);
        let fcontext_ok = added
            || safe_command_unsandboxed("semanage", &[])
                .args(["fcontext", "-m", "-t", ty, &spec])
                .output()
                .await
                .map(|o| o.status.success())
                .unwrap_or(false);
        if fcontext_ok {
            let restored = safe_command_unsandboxed("restorecon", &[])
                .args(["-RF", path])
                .output()
                .await
                .map(|o| o.status.success())
                .unwrap_or(false);
            if restored {
                return;
            }
        }
        let chcon_ok = safe_command_unsandboxed("chcon", &[])
            .args(["-R", "-t", ty, path])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);
        if chcon_ok {
            return;
        }
    }
    tracing::warn!(
        "SELinux: failed to label {path} with any candidate type ({}) — service may hit AVC denials",
        types.join(", ")
    );
}

/// Write `{conf_dir}/pdns.conf` (`/etc/pdns/pdns.conf` on RPM,
/// `/etc/powerdns/pdns.conf` on Debian/Ubuntu) through the unsandboxed escape
/// hatch.
///
/// Both directories are in the agent unit's `ReadWritePaths`, and systemd
/// creates them at unit start — but `apt-get purge pdns-server` / `dnf remove`
/// deletes the directory, which detaches that bind mount for the remaining life
/// of the agent process. A direct `tokio::fs::write` then fails EROFS on every
/// reinstall until the agent restarts. Staging through `/var/lib/dockpanel` (a
/// live ReadWritePaths entry) and moving the file into place with `install`
/// sidesteps the detached mount entirely — and keeps the embedded API key off
/// both the process argv and a world-readable config.
async fn write_pdns_conf(contents: &str) -> Result<(), ApiErr> {
    const STAGED: &str = "/var/lib/dockpanel/pdns.conf.staged";

    // The staged copy carries the generated API key (and, on the pgsql path, the
    // database password), so create it 0600 rather than letting the umask decide
    // — and remove it on every exit path, not just the happy one.
    let staged_result = stage_and_install_pdns_conf(STAGED, contents).await;
    let _ = tokio::fs::remove_file(STAGED).await;
    staged_result
}

async fn stage_and_install_pdns_conf(staged: &str, contents: &str) -> Result<(), ApiErr> {
    // `mode` comes from tokio's own OpenOptions on unix — no std trait import needed.
    let mut f = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(staged)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed to stage pdns.conf: {e}")))?;
    {
        use tokio::io::AsyncWriteExt;
        f.write_all(contents.as_bytes()).await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed to stage pdns.conf: {e}")))?;
        f.flush().await.ok();
    }

    let conf_dir = pdns_conf_dir().await;
    let conf_path = format!("{conf_dir}/pdns.conf");

    let placed = tokio::time::timeout(
        Duration::from_secs(60),
        safe_command_unsandboxed("sh", &[])
            .args(["-c", &format!(
                "mkdir -p {conf_dir} && install -o root -g pdns -m 640 {staged} {conf_path}"
            )])
            .output(),
    ).await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Writing pdns.conf timed out"))?
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed to write pdns.conf: {e}")))?;

    if !placed.status.success() {
        let stderr = String::from_utf8_lossy(&placed.stderr);
        return Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!(
            "Failed to write pdns.conf: {}", stderr.trim().chars().take(300).collect::<String>()
        )));
    }
    selinux_restorecon_path(&conf_path).await;
    Ok(())
}

async fn install_powerdns(body: axum::body::Bytes) -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing PowerDNS").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    // Optional JSON body {"backend": "sqlite" | "pgsql"}. Absent/empty/invalid → pgsql
    // (back-compat: older panels POST no body). SQLite removes the dependency on the
    // panel's containerized PostgreSQL that broke installs in issue #63.
    let use_sqlite = serde_json::from_slice::<serde_json::Value>(&body).ok()
        .and_then(|v| v.get("backend").and_then(|b| b.as_str()).map(str::to_string))
        .as_deref() == Some("sqlite");
    let backend_name = if use_sqlite { "sqlite" } else { "pgsql" };
    tracing::info!("Installing PowerDNS (backend={backend_name})...");

    // 1. Install packages (backend-specific). Both backend package names differ
    // on the RHEL family — Debian names them after the library version
    // (`pdns-backend-sqlite3`), the RHEL family after the database
    // (`pdns-backend-sqlite`) — and neither was translated before s266, so this
    // installer would have failed on its very first argument.
    let pkgs: &[&str] = if use_sqlite {
        &["pdns-server", "pdns-backend-sqlite3", "sqlite3"]
    } else {
        &["pdns-server", "pdns-backend-pgsql"]
    };
    pkg::install(pkgs).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PowerDNS install failed: {e}"))
    })?;

    // 2. Generate the HTTP-API key (shared by both backends)
    let api_key: String = {
        use rand::Rng;
        let mut rng = rand::rng();
        (0..32).map(|_| rng.sample(rand::distr::Alphanumeric) as char).collect()
    };

    // 3. Backend-specific storage setup
    if use_sqlite {
        // /var/lib/powerdns is NOT in the agent's ReadWritePaths, so create the DB
        // and load the schema via the unsandboxed escape hatch (same mechanism the
        // package transaction uses) — otherwise ProtectSystem=strict EROFS's the write.
        //
        // The schema's PATH is distro-specific and the old code hardcoded Debian's:
        // `pdns-backend-sqlite3` ships it under its own doc directory, while the RHEL
        // family puts it in `/usr/share/doc/pdns/` (verified s266). Both branches here
        // were `[ -f ]`-guarded, so a miss did not fail — it **skipped**, leaving an
        // empty database, a PowerDNS that starts fine and a DNS server that answers
        // nothing, under an installer reporting success. Searching the candidates and
        // then FAILING when none matched is the difference between a bug that reports
        // itself and one that waits to be discovered by a user.
        let setup = "set -e; mkdir -p /var/lib/powerdns; \
            if [ ! -s /var/lib/powerdns/pdns.sqlite3 ]; then \
              SCHEMA=''; \
              for c in /usr/share/doc/pdns-backend-sqlite3/schema.sqlite3.sql \
                       /usr/share/doc/pdns/schema.sqlite3.sql \
                       /usr/share/pdns-backend-sqlite3/schema.sqlite3.sql \
                       /usr/share/doc/pdns-backend-sqlite/schema.sqlite3.sql; do \
                if [ -f \"$c\" ]; then SCHEMA=\"$c\"; break; fi; \
                if [ -f \"$c.gz\" ]; then SCHEMA=\"$c.gz\"; break; fi; \
              done; \
              if [ -z \"$SCHEMA\" ]; then \
                echo 'PowerDNS SQLite schema not found in any known location' >&2; exit 1; \
              fi; \
              case \"$SCHEMA\" in \
                *.gz) zcat \"$SCHEMA\" | sqlite3 /var/lib/powerdns/pdns.sqlite3 ;; \
                *)    sqlite3 /var/lib/powerdns/pdns.sqlite3 < \"$SCHEMA\" ;; \
              esac; \
              if ! sqlite3 /var/lib/powerdns/pdns.sqlite3 \
                   'SELECT 1 FROM domains LIMIT 1;' >/dev/null 2>&1; then \
                echo 'PowerDNS SQLite schema loaded but the domains table is missing' >&2; exit 1; \
              fi; \
            fi; \
            chown -R pdns:pdns /var/lib/powerdns";
        let sql_out = tokio::time::timeout(
            Duration::from_secs(120),
            safe_command_unsandboxed("sh", &[]).args(["-c", setup]).output()
        ).await
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "PowerDNS SQLite schema load timed out"))?
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("SQLite setup failed: {e}")))?;
        if !sql_out.status.success() {
            let stderr = String::from_utf8_lossy(&sql_out.stderr);
            return Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PowerDNS SQLite setup failed: {}", stderr.chars().take(300).collect::<String>())));
        }
        selinux_label_dir_with_fallback(
            "/var/lib/powerdns",
            &["pdns_var_lib_t", "named_cache_t"],
        )
        .await;
    } else {
        // Create the pdns database in the panel's PostgreSQL container + load schema.
        let db_exists = tokio::time::timeout(
            Duration::from_secs(120),
            safe_command("docker")
                .args(["exec", "dockpanel-postgres", "psql", "-U", "dockpanel", "-lqt"])
                .output()
        ).await
            .ok()
            .and_then(|r| r.ok())
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("pdns"))
            .unwrap_or(false);

        if !db_exists {
            let _ = tokio::time::timeout(
                Duration::from_secs(120),
                safe_command("docker")
                    .args(["exec", "dockpanel-postgres", "psql", "-U", "dockpanel", "-c", "CREATE DATABASE pdns;"])
                    .output()
            ).await;

            // Load PowerDNS schema (probe both Debian and RPM doc paths)
            const PGSQL_SCHEMA_CANDIDATES: &[&str] = &[
                "/usr/share/doc/pdns-backend-pgsql/schema.pgsql.sql",
                "/usr/share/doc/pdns/schema.pgsql.sql",
                "/usr/share/doc/pdns-backend-postgresql/schema.pgsql.sql",
            ];
            let mut found_schema: Option<&str> = None;
            for &candidate in PGSQL_SCHEMA_CANDIDATES {
                if tokio::fs::metadata(candidate).await.is_ok() {
                    found_schema = Some(candidate);
                    break;
                }
            }
            if found_schema.is_none() {
                tracing::warn!("PowerDNS PostgreSQL schema not found in any known location");
            }
            if let Some(schema_path) = found_schema {
                // Use shell pipe to feed schema to psql
                let _ = tokio::time::timeout(
                    Duration::from_secs(120),
                    safe_command_unsandboxed("sh", &[])
                        .args(["-c", &format!("cat {} | docker exec -i dockpanel-postgres psql -U dockpanel -d pdns", schema_path)])
                        .output()
                ).await;
            }
        }
    }

    // 4. Build the backend-specific config
    let mut pdns_conf = if use_sqlite {
        format!(r#"# DockPanel PowerDNS configuration (SQLite backend)
launch=gsqlite3
gsqlite3-database=/var/lib/powerdns/pdns.sqlite3

# HTTP API
api=yes
api-key={api_key}
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1

# SOA defaults
default-soa-content=ns1.@ hostmaster.@ 0 10800 3600 604800 3600
"#)
    } else {
        // Use the same DB password as the panel's postgres connection (never
        // hardcode). The agent unit carries no EnvironmentFile — it is started
        // with `Environment=RUST_LOG=info` and nothing else — so PANEL_DB_PASSWORD
        // and DATABASE_URL are never set here and the old env-var lookup always
        // fell through to a freshly generated random password. That password
        // matches no role, so pdns failed authentication on every start and the
        // pgsql backend could not have worked on any install. Read the real
        // credential from the API's env file instead.
        let pdns_db_password = panel_db_password().await.ok_or_else(|| err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not read the panel database password from /etc/dockpanel/api.env — \
             install PowerDNS with the SQLite backend instead, or repair DATABASE_URL",
        ))?;

        format!(r#"# DockPanel PowerDNS configuration
launch=gpgsql
gpgsql-host=127.0.0.1
gpgsql-port=5450
gpgsql-dbname=pdns
gpgsql-user=dockpanel
gpgsql-password={pdns_db_password}

# HTTP API
api=yes
api-key={api_key}
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1

# SOA defaults
default-soa-content=ns1.@ hostmaster.@ 0 10800 3600 604800 3600
"#)
    };

    // 5. Pin the listening addresses when something already owns port 53
    if let Some(addrs) = pdns_local_addresses().await {
        tracing::info!("Port 53 already in use — binding PowerDNS to {addrs}");
        pdns_conf.push_str(&format!(
            "\n# Port 53 was already claimed at install time (systemd-resolved stub\n\
             # listener on 127.0.0.53/127.0.0.54 on Ubuntu), so bind explicitly.\n\
             local-address={addrs}\n"
        ));
    }

    // 6. Write PowerDNS config
    write_pdns_conf(&pdns_conf).await?;

    // 7. Enable and start. `enable` stays best-effort, but a pdns that never
    //    comes up must not be reported as a successful install — that silence
    //    is what let the port-53 conflict ship unnoticed.
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["reset-failed", "pdns"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["enable", "pdns"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["restart", "pdns"]).output()).await;

    if !pdns_is_active().await {
        let detail = pdns_failure_detail().await;
        return Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!(
            "PowerDNS was installed and configured ({backend_name} backend) but the service failed to start: {detail}"
        )));
    }

    tracing::info!("PowerDNS installed with API key (backend={backend_name})");

    Ok(Json(serde_json::json!({
        "ok": true,
        "message": format!("PowerDNS installed and configured ({backend_name} backend)"),
        "api_url": "http://127.0.0.1:8081",
        "api_key": api_key,
        "backend": backend_name,
    })))
}

// ── Redis installer ────────────────────────────────────────────────

async fn install_redis() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing Redis").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing Redis...");

    pkg::refresh_index().await;
    pkg::install(&["redis-server"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Redis install failed: {e}"))
    })?;

    // `redis-server` is the package AND the unit on Debian; on the RHEL family
    // both are `redis`, and they are translated by separate maps because a
    // package name and a unit name are not the same kind of string.
    let unit = pkg::service_name("redis-server").await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["enable", &unit]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["start", &unit]).output()).await;

    // Verify Redis (or Valkey on EL10 / Fedora 41+) is responding
    let cli = pkg::redis_cli_bin().await;
    let verify = tokio::time::timeout(
        Duration::from_secs(10),
        safe_command(cli).arg("ping").output()
    ).await;
    let verified = verify
        .ok()
        .and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_uppercase() == "PONG")
        .unwrap_or(false);

    tracing::info!("Redis installed, ping verified: {verified}");
    Ok(ok("Redis installed and started"))
}

// ── Native MySQL 8.4 installer, connector & uninstaller ──────────────────

const MYSQL_AVAIL_CACHE_TTL: Duration = Duration::from_secs(300);
const MYSQL_STATUS_PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const DEFAULT_MYSQL_ADMIN_USER: &str = "dockpanel_admin";
const RESERVED_MYSQL_ACCOUNTS: &[&str] = &[
    "root",
    "mysql.sys",
    "mysql.session",
    "mysql.infoschema",
    "debian-sys-maint",
];

type MysqlAvailCacheEntry = (
    std::time::Instant,
    crate::services::pkg::PackageAvailability,
    Option<String>,
);

static MYSQL_AVAIL_CACHE: std::sync::OnceLock<tokio::sync::RwLock<Option<MysqlAvailCacheEntry>>> =
    std::sync::OnceLock::new();

fn mysql_avail_cache() -> &'static tokio::sync::RwLock<Option<MysqlAvailCacheEntry>> {
    MYSQL_AVAIL_CACHE.get_or_init(|| tokio::sync::RwLock::new(None))
}

async fn clear_mysql_avail_cache() {
    *mysql_avail_cache().write().await = None;
}

async fn probe_mysql_availability(
    timeout: Duration,
) -> (crate::services::pkg::PackageAvailability, Option<String>) {
    use crate::services::pkg::{self, PackageAvailability};
    if let Some(why) = pkg::no_installer_reason("Installing MySQL").await {
        return (PackageAvailability::NotAvailable, Some(why));
    }
    match pkg::check_availability("mysql-server", timeout).await {
        PackageAvailability::Available => (PackageAvailability::Available, None),
        PackageAvailability::NotAvailable => (
            PackageAvailability::NotAvailable,
            Some(
                "mysql-server is not available in this OS's enabled repositories (Debian ships MariaDB by default; add the MySQL APT repo or install MySQL manually, then connect it here)."
                    .to_string(),
            ),
        ),
        PackageAvailability::Unknown => (PackageAvailability::Unknown, None),
    }
}

async fn mysql_availability_cached(
    mysql_installed: bool,
) -> (crate::services::pkg::PackageAvailability, Option<String>) {
    if mysql_installed {
        return (crate::services::pkg::PackageAvailability::Available, None);
    }
    {
        let guard = mysql_avail_cache().read().await;
        if let Some((at, state, reason)) = guard.as_ref()
            && at.elapsed() < MYSQL_AVAIL_CACHE_TTL
        {
            return (*state, reason.clone());
        }
    }
    let (state, reason) = probe_mysql_availability(MYSQL_STATUS_PROBE_TIMEOUT).await;
    let store_at = if state == crate::services::pkg::PackageAvailability::Unknown {
        std::time::Instant::now()
            .checked_sub(MYSQL_AVAIL_CACHE_TTL - Duration::from_secs(30))
            .unwrap_or_else(std::time::Instant::now)
    } else {
        std::time::Instant::now()
    };
    *mysql_avail_cache().write().await = Some((store_at, state, reason.clone()));
    (state, reason)
}

#[derive(serde::Deserialize, Default)]
struct MysqlSetupRequest {
    #[serde(default)]
    bootstrap_admin: bool,
    #[serde(default)]
    admin_user: Option<String>,
    #[serde(default)]
    admin_password: Option<String>,
    #[serde(default)]
    root_password: Option<String>,
}

fn mysql_local_conf_path_for(is_rpm: bool) -> &'static str {
    if is_rpm {
        "/etc/my.cnf.d/99-dockpanel-local.cnf"
    } else {
        "/etc/mysql/mysql.conf.d/99-dockpanel-local.cnf"
    }
}

fn validate_local_mysql_admin(user: &str, password: &str) -> Result<(), String> {
    if !crate::services::external_db::is_valid_login(user) || user.len() > 32 {
        return Err("Invalid MySQL admin user (1-32 letters, digits, _ - .)".to_string());
    }
    let lower = user.to_ascii_lowercase();
    if RESERVED_MYSQL_ACCOUNTS.contains(&lower.as_str()) {
        return Err(format!(
            "Refusing to manage reserved MySQL system account '{user}'"
        ));
    }
    if !crate::services::external_db::is_valid_password(password) {
        return Err("Invalid MySQL admin password".to_string());
    }
    Ok(())
}

/// Build non-destructive SQL to create/rotate DockPanel's loopback-only
/// management user (`'user'@'127.0.0.1'`). Never alters `root`, never grants
/// remote `'%'` access, and never touches existing databases or users.
fn local_mysql_bootstrap_sql(admin_user: &str, admin_password: &str) -> Result<String, String> {
    validate_local_mysql_admin(admin_user, admin_password)?;
    let u = crate::services::database::mysql_string_escape(admin_user);
    let p = crate::services::database::mysql_string_escape(admin_password);
    Ok(format!(
        "CREATE USER IF NOT EXISTS '{u}'@'127.0.0.1' IDENTIFIED BY '{p}';\n\
         ALTER USER '{u}'@'127.0.0.1' IDENTIFIED BY '{p}';\n\
         GRANT ALL PRIVILEGES ON *.* TO '{u}'@'127.0.0.1' WITH GRANT OPTION;\n\
         FLUSH PRIVILEGES;\n"
    ))
}

/// Parse tab-separated `SELECT VERSION(), @@port, @@bind_address;` output.
fn parse_mysql_runtime_info(stdout: &str) -> (Option<String>, Option<u16>, Option<String>) {
    let line = stdout.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        return (None, None, None);
    }
    let mut fields = line.split('\t');
    let version = fields
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.split('-').next().unwrap_or(s).to_string());
    let port = fields
        .next()
        .and_then(|p| p.trim().parse::<u16>().ok())
        .filter(|p| *p > 0);
    let bind = fields
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "NULL")
        .map(str::to_string);
    (version, port, bind)
}

/// Return true iff every comma-separated address in `bind` is loopback-only.
fn is_loopback_bind_address(bind: &str) -> bool {
    let mut saw_any = false;
    for raw in bind.split(',') {
        let addr = raw.trim().trim_start_matches('[').trim_end_matches(']');
        if addr.is_empty() {
            continue;
        }
        saw_any = true;
        if addr.eq_ignore_ascii_case("localhost") {
            continue;
        }
        match addr.parse::<std::net::IpAddr>() {
            Ok(ip) if ip.is_loopback() => {}
            _ => return false,
        }
    }
    saw_any
}

/// Parse `ss -H -ltnp` lines for listening `mysqld` TCP endpoints `(host, port)`.
fn parse_ss_mysql_listeners(stdout: &str) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        if !line.contains("\"mysqld\"") {
            continue;
        }
        let Some(local) = line.split_whitespace().nth(3) else {
            continue;
        };
        let Some((raw_host, raw_port)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = raw_port.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let host = raw_host.trim_start_matches('[').trim_end_matches(']');
        let entry = (host.to_string(), port);
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    out
}

fn all_listeners_loopback(listeners: &[(String, u16)]) -> bool {
    !listeners.is_empty()
        && listeners
            .iter()
            .all(|(host, _)| is_loopback_bind_address(host))
}

fn primary_endpoint_from_listeners(listeners: &[(String, u16)]) -> (Option<u16>, Option<String>) {
    // Prefer the SQL port (not the MySQL X plugin port 33060) when both are present.
    let chosen_port = listeners
        .iter()
        .map(|(_, p)| *p)
        .find(|p| *p != 33060)
        .or_else(|| listeners.first().map(|(_, p)| *p));
    let Some(port) = chosen_port else {
        return (None, None);
    };
    let mut hosts: Vec<&str> = Vec::new();
    for (h, p) in listeners {
        if *p == port && !hosts.contains(&h.as_str()) {
            hosts.push(h.as_str());
        }
    }
    (Some(port), if hosts.is_empty() { None } else { Some(hosts.join(",")) })
}

async fn probe_local_mysql_listeners() -> Vec<(String, u16)> {
    let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(5),
        safe_command("ss").args(["-H", "-ltnp"]).output(),
    )
    .await
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_ss_mysql_listeners(&String::from_utf8_lossy(&out.stdout))
}

async fn observe_local_mysql_endpoint(root_password: Option<&str>) -> (Option<u16>, Option<String>) {
    if let Ok(out) = run_local_mysql_root_sql("SELECT VERSION(), @@port, @@bind_address;", root_password).await {
        let (_, port, bind) = parse_mysql_runtime_info(&out);
        if port.is_some() || bind.is_some() {
            return (port, bind);
        }
    }
    let listeners = probe_local_mysql_listeners().await;
    primary_endpoint_from_listeners(&listeners)
}

async fn exec_mysql_stdin(
    args: &[&str],
    pwd: Option<&str>,
    sql: &str,
) -> Result<std::process::Output, String> {
    use tokio::io::AsyncWriteExt;
    let mut cmd = safe_command("mysql");
    if let Some(p) = pwd {
        cmd.env("MYSQL_PWD", p);
    }
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to run mysql client: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(sql.as_bytes())
            .await
            .map_err(|e| format!("Failed to send SQL to mysql: {e}"))?;
    }
    tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .map_err(|_| "Local MySQL command timed out after 30s".to_string())?
        .map_err(|e| format!("Local MySQL command wait failed: {e}"))
}

/// Execute SQL against the local native MySQL server as root via Unix socket
/// (Ubuntu/Debian `auth_socket` or fresh RPM install), falling back to
/// `/etc/mysql/debian.cnf`, or using an explicit `root_password` via `MYSQL_PWD`
/// (never on argv).
async fn run_local_mysql_root_sql(sql: &str, root_password: Option<&str>) -> Result<String, String> {
    let mut last_err = String::new();
    if let Some(pw) = root_password.filter(|s| !s.is_empty()) {
        for args in [
            &["--no-defaults", "--protocol=SOCKET", "-u", "root", "--batch", "--skip-column-names"][..],
            &["--no-defaults", "--protocol=TCP", "-h", "127.0.0.1", "-P", "3306", "-u", "root", "--batch", "--skip-column-names"][..],
        ] {
            let out = exec_mysql_stdin(args, Some(pw), sql).await?;
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
            }
            last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        }
        return Err(format!("MySQL root authentication failed: {last_err}"));
    }

    // 1. Default local Unix socket (auth_socket on Ubuntu / fresh RPM root),
    //    plus explicit distro socket paths in case the client binary's compiled-in
    //    default differs from mysqld's runtime socket.
    let mut socket_attempts: Vec<Vec<&str>> = vec![vec![
        "--no-defaults",
        "--protocol=SOCKET",
        "-u",
        "root",
        "--batch",
        "--skip-column-names",
    ]];
    for sock in ["/var/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock"] {
        if std::path::Path::new(sock).exists() {
            socket_attempts.push(vec![
                "--no-defaults",
                "--protocol=SOCKET",
                "--socket",
                sock,
                "-u",
                "root",
                "--batch",
                "--skip-column-names",
            ]);
        }
    }
    for args in &socket_attempts {
        let out = exec_mysql_stdin(args, None, sql).await?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        // Only retry alternate socket paths on a socket-connect error (ERROR 2002).
        if !last_err.contains("2002") && !last_err.contains("socket") {
            break;
        }
    }

    // 2. Debian/Ubuntu maintainer credentials file if present.
    if std::path::Path::new("/etc/mysql/debian.cnf").is_file() {
        let out = exec_mysql_stdin(
            &["--defaults-file=/etc/mysql/debian.cnf", "--batch", "--skip-column-names"],
            None,
            sql,
        )
        .await?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    }

    if last_err.contains("Access denied")
        || last_err.contains("ERROR 1045")
        || last_err.contains("ERROR 1698")
    {
        return Err(
            "Local MySQL root socket authentication is disabled or requires a password. \
             Supply the MySQL root password to create DockPanel's loopback management user, \
             or register Local MySQL manually under External Database Servers."
                .to_string(),
        );
    }
    Err(format!("Local MySQL query failed: {last_err}"))
}

/// Write a loopback-only MySQL config drop-in if the drop-in directory exists
/// and DockPanel's drop-in is not already present (never overwrites user config).
/// Returns true if a new file was written.
async fn ensure_mysql_loopback_conf(is_rpm: bool) -> Result<bool, String> {
    let conf = mysql_local_conf_path_for(is_rpm);
    if std::path::Path::new(conf).exists() {
        return Ok(false);
    }
    let Some(parent) = std::path::Path::new(conf).parent().and_then(|p| p.to_str()) else {
        return Err(format!("Invalid MySQL loopback config path: {conf}"));
    };
    if !std::path::Path::new(parent).is_dir() {
        return Err(format!(
            "Expected MySQL drop-in directory {parent} does not exist; cannot guarantee loopback-only binding"
        ));
    }
    let script = format!(
        "cat <<'EOF' > '{conf}'\n\
         # Managed by DockPanel — bind native MySQL to loopback only.\n\
         [mysqld]\n\
         bind-address = 127.0.0.1\n\
         mysqlx-bind-address = 127.0.0.1\n\
         EOF\n\
         chmod 644 '{conf}'"
    );
    let out = safe_command_unsandboxed("sh", &[])
        .args(["-c", &script])
        .output_with_timeout(Duration::from_secs(30))
        .await
        .map_err(|e| format!("Failed to write {conf}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "Failed to write {conf}: {}",
            stderr.chars().take(300).collect::<String>()
        ));
    }
    Ok(true)
}

async fn wait_for_local_mysql_ready(unit: &str, root_password: Option<&str>) -> bool {
    for _ in 0..20 {
        if is_active(unit).await {
            if run_local_mysql_root_sql("SELECT 1;", root_password).await.is_ok() {
                return true;
            }
            if let Ok(Ok(out)) = tokio::time::timeout(
                Duration::from_secs(5),
                safe_command("mysqladmin")
                    .args(["--no-defaults", "-h", "127.0.0.1", "-P", "3306", "--protocol=TCP", "ping"])
                    .output(),
            )
            .await
                && out.status.success()
            {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    is_active(unit).await
}

async fn bootstrap_and_verify_local_mysql(
    admin_user: &str,
    admin_password: &str,
    root_password: Option<&str>,
    port: u16,
) -> Result<crate::services::external_db::TestReport, ApiErr> {
    let sql = local_mysql_bootstrap_sql(admin_user, admin_password)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    run_local_mysql_root_sql(&sql, root_password)
        .await
        .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?;

    crate::services::external_db::invalidate_native_client_cache().await;
    let target = crate::services::external_db::RemoteTarget {
        engine: "mysql".to_string(),
        host: "127.0.0.1".to_string(),
        port,
        tls_mode: "prefer".to_string(),
        server_major: None,
    };
    let admin = crate::services::external_db::AdminLogin {
        user: admin_user.to_string(),
        password: admin_password.to_string(),
        maintenance_db: "mysql".to_string(),
        user_host: "127.0.0.1".to_string(),
    };
    let report = crate::services::external_db::test(&target, Some(&admin))
        .await
        .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &format!("Verification failed: {e}")))?;
    if !report.reachable {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!(
                "MySQL is running locally but not accepting TCP connections on 127.0.0.1:{port} \
                 (check skip-networking / bind-address): {}",
                report.message
            ),
        ));
    }
    if !report.authenticated || report.can_provision != Some(true) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!(
                "Bootstrapped '{admin_user}'@'127.0.0.1' but verification did not confirm provisioning rights: {}",
                report.message
            ),
        ));
    }
    Ok(report)
}

async fn install_mysql(body: axum::body::Bytes) -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing MySQL").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    if pkg::mariadb_server_installed().await {
        return Err(err(
            StatusCode::CONFLICT,
            "MariaDB server is already installed on this host. Installing native MySQL alongside \
             MariaDB would conflict with its data directory. Register MariaDB under External \
             Database Servers or remove MariaDB first.",
        ));
    }
    let req: MysqlSetupRequest = if body.is_empty() {
        MysqlSetupRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Invalid JSON body: {e}")))?
    };
    let is_rpm = pkg::manager().await == pkg::PkgMgr::Rpm;
    let was_installed = pkg::mysql_server_installed().await;

    let mut wrote_conf = false;
    if !was_installed {
        tracing::info!("Installing native MySQL server...");
        clear_mysql_avail_cache().await;
        pkg::refresh_index().await;
        let (avail, why) = probe_mysql_availability(Duration::from_secs(30)).await;
        if avail == pkg::PackageAvailability::NotAvailable {
            return Err(err(
                StatusCode::NOT_IMPLEMENTED,
                why.as_deref()
                    .unwrap_or("mysql-server is not available in this OS's repositories"),
            ));
        }
        pkg::install(&["mysql-server", "mysql-client"])
            .await
            .map_err(|e| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("MySQL install failed: {e}"),
                )
            })?;
        wrote_conf = ensure_mysql_loopback_conf(is_rpm).await.map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("MySQL installed but its loopback config could not be written: {e}"),
            )
        })?;
        crate::services::external_db::invalidate_native_client_cache().await;
        clear_mysql_avail_cache().await;
    }

    let unit = pkg::mysql_service_unit().await;
    let _ = tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("systemctl").args(["enable", &unit]).output(),
    )
    .await;
    let action = if wrote_conf { "restart" } else { "start" };
    let start_out = tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("systemctl").args([action, &unit]).output(),
    )
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Starting MySQL timed out"))?
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed to start MySQL: {e}")))?;
    if !start_out.status.success() {
        let stderr = String::from_utf8_lossy(&start_out.stderr);
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!(
                "MySQL service ({unit}) failed to start: {}",
                stderr.chars().take(300).collect::<String>()
            ),
        ));
    }

    if !wait_for_local_mysql_ready(&unit, req.root_password.as_deref()).await {
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("MySQL service ({unit}) started but did not become ready within 20s"),
        ));
    }

    let (mut version, mut port, mut bind_address) = match run_local_mysql_root_sql(
        "SELECT VERSION(), @@port, @@bind_address;",
        req.root_password.as_deref(),
    )
    .await
    {
        Ok(out) => parse_mysql_runtime_info(&out),
        Err(_) => (None, None, None),
    };
    let listeners = probe_local_mysql_listeners().await;
    if port.is_none() || bind_address.is_none() {
        let (obs_port, obs_bind) = primary_endpoint_from_listeners(&listeners);
        if port.is_none() {
            port = obs_port;
        }
        if bind_address.is_none() {
            bind_address = obs_bind;
        }
    }
    if version.is_none() {
        version = pkg::detect_mysqld_version()
            .await
            .filter(|(_, m)| !*m)
            .map(|(v, _)| v);
    }
    if !was_installed {
        let sql_bind_ok = bind_address.as_deref().is_some_and(is_loopback_bind_address);
        let ss_bind_ok = listeners.is_empty() || all_listeners_loopback(&listeners);
        if !sql_bind_ok || !ss_bind_ok {
            let observed = if !ss_bind_ok {
                let exposed: Vec<String> = listeners
                    .iter()
                    .filter(|(h, _)| !is_loopback_bind_address(h))
                    .map(|(h, p)| format!("{h}:{p}"))
                    .collect();
                exposed.join(", ")
            } else {
                bind_address.clone().unwrap_or_else(|| "unknown".to_string())
            };
            let _ = tokio::time::timeout(
                Duration::from_secs(30),
                safe_command("systemctl").args(["stop", &unit]).output(),
            )
            .await;
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!(
                    "Freshly installed MySQL is not confirmed loopback-only (observed bind: {observed}); \
                     stopped {unit} to avoid leaving it exposed."
                ),
            ));
        }
    }

    let admin_user = req
        .admin_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MYSQL_ADMIN_USER)
        .to_string();
    let mut bootstrapped = false;
    if req.bootstrap_admin || req.admin_password.is_some() {
        let Some(admin_pw) = req.admin_password.as_deref().filter(|s| !s.is_empty()) else {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "admin_password is required when bootstrap_admin is true",
            ));
        };
        let Some(tcp_port) = port else {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "MySQL is running locally but its TCP port could not be determined (check skip-networking)",
            ));
        };
        let report = bootstrap_and_verify_local_mysql(
            &admin_user,
            admin_pw,
            req.root_password.as_deref(),
            tcp_port,
        )
        .await?;
        if let Some(rv) = report.version {
            version = Some(rv);
        }
        bootstrapped = true;
    }

    let ver_label = version.as_deref().unwrap_or("MySQL");
    let listen_label = match (bind_address.as_deref(), port) {
        (Some(b), Some(p)) => format!("{b}:{p}"),
        (Some(b), None) => b.to_string(),
        (None, Some(p)) => format!("port {p}"),
        (None, None) => "an unknown address".to_string(),
    };
    let msg = if was_installed {
        format!("Native MySQL ({ver_label}) is running on {listen_label}")
    } else {
        format!("Native MySQL ({ver_label}) installed and started on {listen_label}")
    };
    tracing::info!("{msg} (bootstrapped={bootstrapped})");
    Ok(Json(serde_json::json!({
        "ok": true,
        "success": true,
        "installed": true,
        "running": true,
        "version": version,
        "port": port,
        "bind_address": bind_address,
        "admin_user": if bootstrapped { Some(admin_user) } else { None },
        "bootstrapped": bootstrapped,
        "message": msg,
    })))
}

async fn connect_mysql(body: axum::body::Bytes) -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if pkg::mariadb_server_installed().await {
        return Err(err(
            StatusCode::CONFLICT,
            "This host runs native MariaDB rather than MySQL. Register it under External Database Servers with engine MariaDB.",
        ));
    }
    if !pkg::mysql_server_installed().await {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Native MySQL server is not installed on this host. Install it first from Settings -> Services.",
        ));
    }
    let unit = pkg::mysql_service_unit().await;
    if !is_active(&unit).await {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("Native MySQL service ({unit}) is installed but not running. Start it before connecting."),
        ));
    }
    let req: MysqlSetupRequest = if body.is_empty() {
        MysqlSetupRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Invalid JSON body: {e}")))?
    };
    let admin_user = req
        .admin_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MYSQL_ADMIN_USER)
        .to_string();
    let Some(admin_pw) = req.admin_password.as_deref().filter(|s| !s.is_empty()) else {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "admin_password is required to bootstrap the local MySQL management user",
        ));
    };

    let info_out = run_local_mysql_root_sql(
        "SELECT VERSION(), @@port, @@bind_address;",
        req.root_password.as_deref(),
    )
    .await
    .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?;
    let (mut version, port, bind_address) = parse_mysql_runtime_info(&info_out);
    let Some(port) = port else {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Local MySQL did not report a TCP port (check skip-networking)",
        ));
    };

    let report = bootstrap_and_verify_local_mysql(
        &admin_user,
        admin_pw,
        req.root_password.as_deref(),
        port,
    )
    .await?;
    if let Some(rv) = report.version {
        version = Some(rv);
    }

    let ver_label = version.as_deref().unwrap_or("MySQL");
    tracing::info!("Connected local native MySQL ({ver_label}) on 127.0.0.1:{port} as {admin_user}");
    Ok(Json(serde_json::json!({
        "ok": true,
        "version": version,
        "port": port,
        "bind_address": bind_address,
        "admin_user": admin_user,
        "bootstrapped": true,
        "message": format!("Connected local MySQL ({ver_label}) on 127.0.0.1:{port}"),
    })))
}

async fn uninstall_mysql() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing MySQL").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    if pkg::mariadb_server_installed().await {
        return Err(err(
            StatusCode::CONFLICT,
            "MariaDB server is installed on this host, not MySQL; refusing to remove it from the MySQL uninstaller.",
        ));
    }
    tracing::info!("Uninstalling native MySQL server (preserving /var/lib/mysql)...");

    let unit = pkg::mysql_service_unit().await;
    stop_and_disable_unit(&unit).await;

    pkg::remove_keep_data(&["mysql-server"])
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("MySQL uninstall failed: {e}")))?;

    let is_rpm = pkg::manager().await == pkg::PkgMgr::Rpm;
    let conf = mysql_local_conf_path_for(is_rpm);
    if std::path::Path::new(conf).exists() {
        let _ = safe_command_unsandboxed("rm", &[])
            .args(["-f", conf])
            .output_with_timeout(Duration::from_secs(30))
            .await;
    }

    crate::services::external_db::invalidate_native_client_cache().await;
    clear_mysql_avail_cache().await;
    tracing::info!("Native MySQL uninstalled (/var/lib/mysql preserved)");
    Ok(ok("MySQL stopped and removed (data directory /var/lib/mysql preserved)"))
}

// ── Node.js installer ──────────────────────────────────────────────

async fn install_nodejs() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing Node.js").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing Node.js...");

    // NodeSource publishes a per-family setup script. `setup.sh` has branched to
    // the rpm one since s264; the agent still fetched the **deb** script on every
    // distro, which s265 recorded as a half-migration deliberately left alone
    // until there was a dnf path to migrate onto. This is that path.
    pkg::add_repo(pkg::Repo::NodeSource).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("NodeSource repository setup failed: {e}"))
    })?;
    pkg::install(&["nodejs"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Node.js install failed: {e}"))
    })?;

    // Verify
    let ver = tokio::time::timeout(
        Duration::from_secs(10),
        safe_command("node").arg("--version").output()
    ).await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    tracing::info!("Node.js {ver} installed");
    Ok(ok(&format!("Node.js {ver} with npm installed")))
}

// ── Composer installer ─────────────────────────────────────────────

async fn install_composer() -> Result<Json<serde_json::Value>, ApiErr> {
    tracing::info!("Installing Composer...");

    let output = tokio::time::timeout(
        Duration::from_secs(300),
        safe_command_unsandboxed("sh", &[])
            .args(["-c", "curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin --filename=composer"])
            .output()
    ).await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Composer install timed out after 300s"))?
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Composer install failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Composer install failed: {}", stderr.chars().take(300).collect::<String>())));
    }

    // Verify
    let ver = tokio::time::timeout(
        Duration::from_secs(10),
        safe_command("composer").arg("--version").output()
    ).await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    tracing::info!("Composer installed: {ver}");
    Ok(ok("Composer installed globally at /usr/local/bin/composer"))
}

// ── PHP uninstaller ─────────────────────────────────────────────────────

async fn stop_and_disable_unit(unit: &str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("systemctl").args(["stop", unit]).output(),
    )
    .await;
    let _ = tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("systemctl").args(["disable", unit]).output(),
    )
    .await;
}

async fn uninstall_php() -> Result<Json<serde_json::Value>, ApiErr> {
    let _php = crate::routes::php::PHP_CHANGE.lock().await;
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing PHP").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling PHP...");

    let version = detect_php_version().await.unwrap_or_else(|| "8.3".to_string());

    // Stop/disable PHP-FPM units and build the family-specific purge command.
    // On RPM hosts, handle both Remi SCL parallel versions (`{prefix}-php-*`)
    // and system `php-fpm` (`php-*`) so Remi-only hosts uninstall cleanly too.
    let cmd = if pkg::manager().await == pkg::PkgMgr::Rpm {
        let mut patterns: Vec<String> = Vec::new();
        for v in ["8.5", "8.4", "8.3", "8.2", "8.1"] {
            if pkg::is_remi_php_installed(v).await {
                if let Some(unit) = pkg::remi_php_fpm_unit(v) {
                    stop_and_disable_unit(&unit).await;
                }
                if let Some(prefix) = pkg::remi_php_prefix(v) {
                    patterns.push(format!("'{prefix}-php-*'"));
                }
            }
        }
        let has_system_php = pkg::installed_php_version().await.is_some();
        if has_system_php || patterns.is_empty() {
            stop_and_disable_unit("php-fpm").await;
            patterns.push("'php-*'".to_string());
        }
        format!("dnf remove -y {}", patterns.join(" "))
    } else {
        // Stop and disable PHP-FPM under whichever unit name this family uses.
        let unit = pkg::service_name(&format!("php{version}-fpm")).await;
        stop_and_disable_unit(&unit).await;

        let glob = format!("php{version}-*");
        format!("DEBIAN_FRONTEND=noninteractive apt-get purge -y {glob} && apt-get autoremove -y")
    };

    let output = safe_command_unsandboxed("sh", &[])
        .args(["-c", &cmd])
        .output_with_timeout(Duration::from_secs(300))
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PHP uninstall failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PHP uninstall failed: {}", stderr.chars().take(300).collect::<String>())));
    }

    tracing::info!("PHP {version} uninstalled");
    Ok(ok(&format!("PHP {version} purged and removed")))
}

// ── Certbot uninstaller ─────────────────────────────────────────────────

async fn uninstall_certbot() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing Certbot").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling Certbot...");

    // Stop every renewal timer certbot might have arrived with — the apt/pip
    // one, the snap one, and EPEL's `certbot-renew.timer`. Which one exists
    // depends on how it was installed, so all are tried and none is required.
    for t in ["certbot.timer", "snap.certbot.renew.timer", "certbot-renew.timer"] {
        let _ = tokio::time::timeout(Duration::from_secs(30), safe_command("systemctl").args(["stop", t]).output()).await;
        let _ = tokio::time::timeout(Duration::from_secs(30), safe_command("systemctl").args(["disable", t]).output()).await;
    }

    // Remove snap certbot (if installed)
    let _ = tokio::time::timeout(
        Duration::from_secs(120),
        safe_command_unsandboxed("sh", &[])
            .args(["-c", "snap remove certbot 2>/dev/null; snap remove certbot-nginx 2>/dev/null; true"])
            .output()
    ).await;

    // Remove pip certbot (if installed)
    if std::path::Path::new("/opt/certbot").exists() {
        let _ = std::fs::remove_dir_all("/opt/certbot");
        let _ = std::fs::remove_file("/etc/systemd/system/certbot.timer");
        let _ = std::fs::remove_file("/etc/systemd/system/certbot.service");
        let _ = tokio::time::timeout(Duration::from_secs(30), safe_command("systemctl").args(["daemon-reload"]).output()).await;
    }

    // Remove the packaged certbot (if installed). Best-effort on purpose: the
    // snap and pip paths above may already have removed it, and a box that
    // never had the packaged one must not fail the uninstall.
    let _ = pkg::remove(&["certbot", "python3-certbot-nginx"]).await;

    // Clean up symlink
    let _ = std::fs::remove_file("/usr/bin/certbot");

    tracing::info!("Certbot uninstalled");
    Ok(ok("Certbot and auto-renewal timer removed"))
}

// ── UFW uninstaller ─────────────────────────────────────────────────────

/// Remove UFW.
///
/// Unlike [`install_ufw`], this is allowed on every family — and on the RHEL
/// family it is actively useful, because it is the cleanup for boxes that a
/// pre-v2.38.0 `setup.sh` left with ufw installed beside firewalld. Refusing to
/// remove a package we should never have installed would strand exactly the
/// operators worst affected.
async fn uninstall_ufw() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing UFW").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling UFW...");

    // Disable UFW first
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("ufw").arg("disable").output()).await;

    pkg::remove(&["ufw"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("UFW uninstall failed: {e}"))
    })?;

    tracing::info!("UFW uninstalled");
    Ok(ok("UFW disabled and removed"))
}

// ── Fail2Ban uninstaller ────────────────────────────────────────────────

async fn uninstall_fail2ban() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing Fail2Ban").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling Fail2Ban...");

    // Stop and disable fail2ban
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["stop", "fail2ban"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["disable", "fail2ban"]).output()).await;

    pkg::remove(&["fail2ban"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Fail2Ban uninstall failed: {e}"))
    })?;

    // Remove custom jail config
    let _ = tokio::fs::remove_file("/etc/fail2ban/jail.local").await;

    tracing::info!("Fail2Ban uninstalled");
    Ok(ok("Fail2Ban stopped and purged with jail config removed"))
}

// ── PowerDNS uninstaller ────────────────────────────────────────────────

async fn uninstall_powerdns() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing PowerDNS").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling PowerDNS...");

    // Stop and disable pdns. The unit is literally `pdns` on BOTH families —
    // Debian's PACKAGE is `pdns-server` while its UNIT is already `pdns` — so
    // this deliberately does NOT go through `service_name`, which would hand
    // back `pdns-server` on Debian and stop a unit that has never existed
    // there. It is the sharpest example of why the package map and the unit
    // map have to be separate: for this service they disagree on Debian and
    // agree on RHEL, which no single translation can express.
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["stop", "pdns"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["disable", "pdns"]).output()).await;

    pkg::remove(&["pdns-server", "pdns-backend-pgsql", "pdns-backend-sqlite3"])
        .await
        .map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PowerDNS uninstall failed: {e}"))
        })?;

    // Remove config file on both Debian (/etc/powerdns) and RPM (/etc/pdns) layouts
    // (keep the pdns database — user may want DNS records)
    for conf in ["/etc/powerdns/pdns.conf", "/etc/pdns/pdns.conf"] {
        let _ = tokio::fs::remove_file(conf).await;
    }

    tracing::info!("PowerDNS uninstalled (database preserved)");
    Ok(ok("PowerDNS purged and config removed (database preserved)"))
}

// ── Redis uninstaller ───────────────────────────────────────────────────

async fn uninstall_redis() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing Redis").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling Redis...");

    let unit = pkg::service_name("redis-server").await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["stop", &unit]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(120), safe_command("systemctl").args(["disable", &unit]).output()).await;

    pkg::remove(&["redis-server"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Redis uninstall failed: {e}"))
    })?;

    tracing::info!("Redis uninstalled");
    Ok(ok("Redis stopped and purged"))
}

// ── Node.js uninstaller ─────────────────────────────────────────────────

async fn uninstall_nodejs() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing Node.js").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling Node.js...");

    pkg::remove(&["nodejs"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Node.js uninstall failed: {e}"))
    })?;

    // Remove the NodeSource repo on whichever family added it. This used to
    // delete the apt sources file only, so an RPM box would have kept a repo
    // definition for a package it no longer has.
    pkg::remove_repo(pkg::Repo::NodeSource).await;

    tracing::info!("Node.js uninstalled");
    Ok(ok("Node.js purged and nodesource repo removed"))
}

// ── Composer uninstaller ────────────────────────────────────────────────

async fn uninstall_composer() -> Result<Json<serde_json::Value>, ApiErr> {
    tracing::info!("Uninstalling Composer...");

    // Composer is just a binary — remove it. Wrapped in systemd-run because
    // /usr/local/bin is under /usr, which the agent's ProtectSystem=strict
    // sandbox makes read-only.
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        safe_command_unsandboxed("rm", &[]).args(["-f", "/usr/local/bin/composer"]).output()
    ).await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Composer uninstall timed out"))?
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Composer uninstall failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Composer uninstall failed: {}", stderr.chars().take(300).collect::<String>())));
    }

    tracing::info!("Composer uninstalled");
    Ok(ok("Composer binary removed from /usr/local/bin"))
}

// ── Helpers ─────────────────────────────────────────────────────────────

/// Package presence, on dpkg and rpm boxes alike — see `services::pkg`.
/// This used to shell out to `dpkg` directly, which answered `false` for
/// every package on the entire RHEL family (s265).
async fn is_installed(package: &str) -> bool {
    crate::services::pkg::is_installed(package).await
}

async fn is_active(service: &str) -> bool {
    tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("systemctl").args(["is-active", "--quiet", service]).output()
    ).await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Install `sshpass`, which password-authenticated SFTP backup destinations
/// shell out to.
///
/// Servers added through `install-agent.sh` get it at install time. A box that
/// was already running when that landed never did, and `update.sh` upgrades
/// binaries without installing packages — so before this route the only way to
/// fix such a server was to tell its operator to run a package manager by hand,
/// which is exactly what issue #93 was left open until we stopped doing.
async fn install_sshpass() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing sshpass").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing sshpass...");

    // An already-running server is precisely the box whose package index is
    // months stale — that is the population this route exists for.
    pkg::refresh_index().await;
    pkg::install(&["sshpass"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("sshpass install failed: {e}"))
    })?;

    // Report the thing the caller actually depends on: whether the binary the
    // backup path shells out to is now on PATH. A package manager reporting
    // success is a different claim, and `remote_backup` fails on ENOENT of the
    // binary, not on the package's absence.
    if !which("sshpass").await {
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The sshpass package reported a successful install but no sshpass binary is on \
             PATH. Password-authenticated SFTP destinations will still fail from this server.",
        ));
    }

    Ok(Json(serde_json::json!({
        "success": true,
        "message": "sshpass installed. Password-authenticated SFTP backup destinations can \
                    now run from this server."
    })))
}

async fn which(cmd: &str) -> bool {
    tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("which").arg(cmd).output()
    ).await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| o.status.success())
        .unwrap_or(false)
}

async fn is_ufw_active() -> bool {
    tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("ufw").arg("status").output()
    ).await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("Status: active"))
        .unwrap_or(false)
}

async fn detect_php_version() -> Option<String> {
    if let Ok(Ok(output)) = tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("php")
            .args(["-r", "echo PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION;"])
            .output(),
    )
    .await
        && output.status.success()
    {
        return Some(String::from_utf8_lossy(&output.stdout).trim().to_string());
    }
    // Fall back to Remi SCL binaries when only parallel RPM PHP versions are installed.
    for v in ["8.5", "8.4", "8.3", "8.2", "8.1"] {
        if crate::services::pkg::is_remi_php_installed(v).await {
            return Some(v.to_string());
        }
    }
    None
}

// ── WAF (ModSecurity3 + OWASP CRS) installer ───────────────────────

const WAF_AVAIL_CACHE_TTL: Duration = Duration::from_secs(300);
const WAF_STATUS_PROBE_TIMEOUT: Duration = Duration::from_secs(8);

type WafAvailCacheEntry = (
    std::time::Instant,
    crate::services::pkg::PackageAvailability,
    Option<String>,
);

static WAF_AVAIL_CACHE: std::sync::OnceLock<tokio::sync::RwLock<Option<WafAvailCacheEntry>>> =
    std::sync::OnceLock::new();

fn waf_avail_cache() -> &'static tokio::sync::RwLock<Option<WafAvailCacheEntry>> {
    WAF_AVAIL_CACHE.get_or_init(|| tokio::sync::RwLock::new(None))
}

async fn clear_waf_avail_cache() {
    *waf_avail_cache().write().await = None;
}

fn waf_unavailable_reason_for(
    pkg_mgr: crate::services::pkg::PkgMgr,
    epel_present: bool,
) -> &'static str {
    match (pkg_mgr, epel_present) {
        (crate::services::pkg::PkgMgr::Rpm, false) => {
            "nginx-mod-modsecurity (ModSecurity v3 for Nginx) is not available in the enabled repositories. On EL9 (Rocky/AlmaLinux 9), enabling EPEL provides it; on EL10 it is not packaged in AppStream or EPEL."
        }
        (crate::services::pkg::PkgMgr::Rpm, true) => {
            "nginx-mod-modsecurity (ModSecurity v3 for Nginx) is not available in this OS's repositories (including EPEL)."
        }
        _ => {
            "libnginx-mod-http-modsecurity (ModSecurity v3 for Nginx) is not available in this OS's repositories."
        }
    }
}

async fn probe_waf_availability(
    timeout: Duration,
) -> (crate::services::pkg::PackageAvailability, Option<String>) {
    use crate::services::pkg::{self, PackageAvailability};
    if let Some(why) = pkg::no_installer_reason("Installing the WAF").await {
        return (PackageAvailability::NotAvailable, Some(why));
    }
    match pkg::check_availability("libnginx-mod-http-modsecurity", timeout).await {
        PackageAvailability::Available => (PackageAvailability::Available, None),
        PackageAvailability::NotAvailable => {
            let mgr = pkg::manager().await;
            let epel = if mgr == pkg::PkgMgr::Rpm {
                pkg::epel_repo_present().await
            } else {
                false
            };
            (
                PackageAvailability::NotAvailable,
                Some(waf_unavailable_reason_for(mgr, epel).to_string()),
            )
        }
        PackageAvailability::Unknown => (PackageAvailability::Unknown, None),
    }
}

async fn waf_availability_cached(
    waf_installed: bool,
) -> (crate::services::pkg::PackageAvailability, Option<String>) {
    if waf_installed {
        return (crate::services::pkg::PackageAvailability::Available, None);
    }
    {
        let guard = waf_avail_cache().read().await;
        if let Some((at, state, reason)) = guard.as_ref()
            && at.elapsed() < WAF_AVAIL_CACHE_TTL
        {
            return (*state, reason.clone());
        }
    }
    let (state, reason) = probe_waf_availability(WAF_STATUS_PROBE_TIMEOUT).await;
    let store_at = if state == crate::services::pkg::PackageAvailability::Unknown {
        std::time::Instant::now()
            .checked_sub(WAF_AVAIL_CACHE_TTL - Duration::from_secs(30))
            .unwrap_or_else(std::time::Instant::now)
    } else {
        std::time::Instant::now()
    };
    *waf_avail_cache().write().await = Some((store_at, state, reason.clone()));
    (state, reason)
}

async fn install_waf() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing the WAF").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing WAF (ModSecurity3 + OWASP CRS)...");

    // 1. Install the library and the nginx connector. Debian splits them and
    // needs both names; the RHEL family ships one `nginx-mod-modsecurity` that
    // pulls the library in, so both Debian spellings collapse onto it — which
    // is why passing both here is correct on either family rather than a
    // duplicate. (Only one of the two was translated before s266.)
    clear_waf_avail_cache().await;
    pkg::refresh_index().await;
    if let (pkg::PackageAvailability::NotAvailable, Some(reason)) =
        probe_waf_availability(Duration::from_secs(30)).await
    {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &reason));
    }
    pkg::install(&["libmodsecurity3", "libnginx-mod-http-modsecurity"])
        .await
        .map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR,
                &format!("WAF install failed (libmodsecurity3 or the nginx module is not available): {e}"))
        })?;

    // 2. Create directory structure
    let dirs = ["/etc/modsecurity", "/etc/modsecurity/sites", "/var/log/modsecurity"];
    for dir in dirs {
        std::fs::create_dir_all(dir).ok();
    }

    // 3. Install the OWASP CRS. A failure here fails the install: "WAF
    // installed" with no rules protects nothing.
    crate::services::waf_rules::ensure()
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;

    // 4. Write base ModSecurity config
    let modsec_conf = r#"# ModSecurity base config (managed by DockPanel)
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
SecResponseBodyAccess Off
SecTmpDir /tmp/
SecDataDir /tmp/
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABIJDEFHZ
SecAuditLogType Serial
SecAuditLog /var/log/modsecurity/modsec_audit.log
SecArgumentSeparator &
SecCookieFormat 0
SecUnicodeMapFile unicode.mapping 20127
SecStatusEngine Off
"#;

    std::fs::write("/etc/modsecurity/modsecurity.conf", modsec_conf)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Write modsec config: {e}")))?;

    // 5. Write unicode mapping (required by ModSecurity)
    //
    // `modsecurity.conf` above declares `SecUnicodeMapFile unicode.mapping
    // 20127`, and ModSecurity refuses to load a mapping file it cannot parse —
    // so an ABSENT or EMPTY file here does not fail the install, it fails
    // `nginx -t` later, the first time a site actually turns the WAF on. That
    // is what issue #92 hit on Debian 13, where `libmodsecurity3t64` ships no
    // `unicode.mapping` anywhere on the filesystem (verified: `find / -name
    // unicode.mapping` on a clean debian:13 after installing the package
    // returns nothing) and the old code's copy source
    // `/usr/share/modsecurity-crs/unicode.mapping` therefore never existed —
    // leaving the `write("")` fallback to create a zero-byte file that is
    // guaranteed to break the very nginx config this installer is for.
    //
    // The file rides the BINARY instead of depending on distro packaging, the
    // same delivery discipline as the agent's own systemd unit. Vendored from
    // upstream ModSecurity at `panel/agent/assets/unicode.mapping`.
    const UNICODE_MAPPING: &str = include_str!("../../assets/unicode.mapping");
    const MAPPING_PATH: &str = "/etc/modsecurity/unicode.mapping";

    // A system copy is preferred when the distro does ship one, but only if it
    // is real: an empty or truncated file is worse than no file, because it
    // looks installed.
    let usable_system_copy = std::fs::metadata(MAPPING_PATH)
        .map(|m| m.len() > 1024)
        .unwrap_or(false);

    if !usable_system_copy {
        let from_distro = ["/usr/share/modsecurity/unicode.mapping",
                           "/usr/share/modsecurity-crs/unicode.mapping",
                           "/etc/nginx/modsecurity/unicode.mapping"]
            .iter()
            .find(|p| std::fs::metadata(p).map(|m| m.len() > 1024).unwrap_or(false))
            .and_then(|p| std::fs::read_to_string(p).ok());

        let contents = from_distro.as_deref().unwrap_or(UNICODE_MAPPING);
        std::fs::write(MAPPING_PATH, contents).map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Write unicode.mapping: {e}"))
        })?;
    }

    // Assert the thing the later nginx reload depends on, rather than assuming
    // the write did what it said (#45: an installer that discards its results
    // hides every other bug in itself).
    match std::fs::read_to_string(MAPPING_PATH) {
        Ok(c) if c.contains("20127") => {}
        Ok(_) => {
            return Err(err(StatusCode::INTERNAL_SERVER_ERROR,
                "unicode.mapping is present but does not define code page 20127, \
                 which modsecurity.conf requires — the WAF would fail nginx -t \
                 the first time a site enabled it"));
        }
        Err(e) => {
            return Err(err(StatusCode::INTERNAL_SERVER_ERROR,
                &format!("unicode.mapping unreadable after install: {e}")));
        }
    }

    // 6. Verify nginx can load the module
    let test = tokio::time::timeout(
        Duration::from_secs(10),
        safe_command("nginx").args(["-t"]).output()
    ).await;

    let nginx_ok = test.ok()
        .and_then(|r| r.ok())
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !nginx_ok {
        tracing::warn!("nginx -t failed after WAF install — module may need manual load_module directive");
    }

    tracing::info!("WAF installed (ModSecurity3 + OWASP CRS)");
    Ok(ok("WAF installed: ModSecurity3 with the OWASP Core Rule Set"))
}

/// Replace the installed OWASP rule set with the one this release carries. The swap,
/// the nginx check and the rollback are `waf_rules::upgrade`'s; this is its door.
async fn upgrade_waf_rules() -> Result<Json<serde_json::Value>, ApiErr> {
    crate::services::waf_rules::upgrade()
        .await
        .map(|msg| ok(&msg))
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))
}

async fn uninstall_waf() -> Result<Json<serde_json::Value>, ApiErr> {
    clear_waf_avail_cache().await;
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing the WAF").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling WAF...");

    // Remove WAF directives from all nginx configs
    let sites_dir = crate::services::nginx::sites_dir();
    if let Ok(entries) = std::fs::read_dir(sites_dir) {
        for entry in entries.flatten() {
            if let Ok(content) = std::fs::read_to_string(entry.path()) {
                if content.contains("modsecurity") {
                    let cleaned: String = content.lines()
                        .filter(|l| !l.contains("modsecurity"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let _ = std::fs::write(entry.path(), cleaned);
                }
            }
        }
    }

    // Reload nginx to remove WAF from active configs
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        safe_command("nginx").args(["-s", "reload"]).output()
    ).await;

    // Purge packages. All three Debian spellings collapse onto the single RHEL
    // package, so `remove` is handed the same list `install` was given.
    pkg::remove(&[
        "libnginx-mod-http-modsecurity",
        "libmodsecurity3",
        "libmodsecurity3t64",
    ])
    .await
    .map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("WAF uninstall failed: {e}"))
    })?;

    // Clean up config files (preserve logs)
    let _ = std::fs::remove_dir_all("/etc/modsecurity");

    tracing::info!("WAF uninstalled");
    Ok(ok("WAF (ModSecurity3) uninstalled"))
}

// ── Cloudflare Tunnel (cloudflared) ─────────────────────────────────

async fn install_cloudflared() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Installing Cloudflare Tunnel").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Installing cloudflared...");

    // The codename lookup that used to live here — and hard-errored with
    // "Cannot detect OS codename" on every RHEL release, none of which carries
    // VERSION_CODENAME — now sits inside `pkg::add_repo`, on the apt branch
    // only. Cloudflare publishes a codename-keyed apt repo and a single flat
    // rpm repo, so on the RPM side the codename is not defaulted or guessed:
    // it is not part of the question. `add_repo` also removes a half-written
    // repo file on failure, which is what stops a partial install from breaking
    // every later transaction on the operator's box (Lesson #73C).
    pkg::add_repo(pkg::Repo::Cloudflared).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("cloudflared repository setup failed: {e}"))
    })?;
    pkg::install(&["cloudflared"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("cloudflared install failed: {e}"))
    })?;

    std::fs::create_dir_all("/etc/cloudflared").ok();

    let verify = tokio::time::timeout(
        Duration::from_secs(5),
        safe_command("cloudflared").args(["version"]).output()
    ).await;
    let version = verify.ok()
        .and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    tracing::info!("cloudflared installed: {version}");
    Ok(ok(&format!("cloudflared installed: {version}")))
}

async fn uninstall_cloudflared() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::services::pkg;

    if let Some(why) = pkg::no_installer_reason("Removing Cloudflare Tunnel").await {
        return Err(err(StatusCode::NOT_IMPLEMENTED, &why));
    }
    tracing::info!("Uninstalling cloudflared...");

    let _ = tokio::time::timeout(Duration::from_secs(30), safe_command("systemctl").args(["stop", "cloudflared"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(30), safe_command("systemctl").args(["disable", "cloudflared"]).output()).await;

    pkg::remove(&["cloudflared"]).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, &format!("cloudflared uninstall failed: {e}"))
    })?;

    // Drop the repo definition on whichever family added it, so an operator who
    // removes the tunnel is not left carrying Cloudflare's repo forever.
    pkg::remove_repo(pkg::Repo::Cloudflared).await;

    let _ = std::fs::remove_dir_all("/etc/cloudflared");
    tracing::info!("cloudflared uninstalled");
    Ok(ok("cloudflared uninstalled"))
}

/// POST /services/cloudflared/configure — Configure tunnel with token and ingress rules.
async fn configure_cloudflared(
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let token = body.get("token").and_then(|v| v.as_str()).unwrap_or("");
    if token.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Missing tunnel token"));
    }

    // Validate token format: must be base64-like, no newlines/specifiers/shell chars
    if token.len() < 50 || token.len() > 4096
        || token.contains('\n') || token.contains('\r') || token.contains('\0')
        || token.contains('%') || token.contains('\'') || token.contains('"')
        || token.contains(';') || token.contains('|') || token.contains('&')
        || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '=')
    {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid tunnel token format"));
    }

    std::fs::create_dir_all("/etc/cloudflared").ok();

    // Write the tunnel token to a root-only (0600) EnvironmentFile so it is NOT
    // world-readable in the unit file and NOT exposed on the process command line
    // (cloudflared reads TUNNEL_TOKEN from the environment for `tunnel run`).
    let token_env_path = "/etc/cloudflared/token.env";
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(token_env_path)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Write token file: {e}")))?;
        f.write_all(format!("TUNNEL_TOKEN={token}\n").as_bytes())
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Write token file: {e}")))?;
    }
    // Harden perms even if the file already existed with a looser mode.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(token_env_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Restrict token file: {e}")))?;
    }

    // Write systemd service. The token is supplied via the 0600 EnvironmentFile
    // (TUNNEL_TOKEN), never on the ExecStart command line.
    let service = format!(
        "[Unit]\n\
         Description=Cloudflare Tunnel\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         EnvironmentFile={token_env_path}\n\
         ExecStart=/usr/bin/cloudflared tunnel run\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         LimitNOFILE=65536\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );

    std::fs::write("/etc/systemd/system/cloudflared.service", &service)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Write service: {e}")))?;

    // Reload systemd and start
    let _ = tokio::time::timeout(Duration::from_secs(10), safe_command("systemctl").args(["daemon-reload"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), safe_command("systemctl").args(["enable", "cloudflared"]).output()).await;
    let _ = tokio::time::timeout(Duration::from_secs(15), safe_command("systemctl").args(["restart", "cloudflared"]).output()).await;

    // Check if running
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let running = is_active("cloudflared").await;

    tracing::info!("Cloudflare Tunnel configured, running: {running}");
    Ok(Json(serde_json::json!({
        "ok": true,
        "running": running,
    })))
}

/// GET /services/cloudflared/status — Get tunnel connection status.
async fn cloudflared_status() -> Result<Json<serde_json::Value>, ApiErr> {
    let installed = which("cloudflared").await;
    let running = is_active("cloudflared").await;

    let version = if installed {
        tokio::time::timeout(
            Duration::from_secs(5),
            safe_command("cloudflared").args(["version"]).output()
        ).await.ok()
            .and_then(|r| r.ok())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    } else {
        None
    };

    let has_service = std::path::Path::new("/etc/systemd/system/cloudflared.service").exists();

    Ok(Json(serde_json::json!({
        "installed": installed,
        "running": running,
        "version": version,
        "configured": has_service,
    })))
}

async fn detect_available_php() -> Option<String> {
    // The distro's own default first: `apt-cache depends php-fpm` names the
    // real package ("Depends: php8.5-fpm" on Ubuntu 26.04, php8.3-fpm on
    // 24.04, php8.4-fpm on Debian 13). The old fixed probe list topped out
    // at 8.3, so on any distro shipping a newer PHP it returned None and the
    // caller fell back to a php8.3 install that no repo could satisfy.
    if let Ok(Ok(o)) = tokio::time::timeout(
        Duration::from_secs(120),
        safe_command("apt-cache").args(["depends", "php-fpm"]).output()
    ).await {
        if o.status.success() {
            let out = String::from_utf8_lossy(&o.stdout);
            for line in out.lines() {
                if let Some(rest) = line.trim().strip_prefix("Depends: php") {
                    if let Some(v) = rest.strip_suffix("-fpm") {
                        if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.') {
                            return Some(v.to_string());
                        }
                    }
                }
            }
        }
    }
    // Fallback probe, newest first (covers boxes with a 3rd-party PHP repo
    // already configured but no php-fpm metapackage).
    for v in ["8.5", "8.4", "8.3", "8.2", "8.1"] {
        let output = tokio::time::timeout(
            Duration::from_secs(120),
            safe_command("apt-cache").args(["show", &format!("php{v}-fpm")]).output()
        ).await;
        if output.ok().and_then(|r| r.ok()).map(|o| o.status.success()).unwrap_or(false) {
            return Some(v.to_string());
        }
    }
    None
}

#[cfg(test)]
mod waf_availability_tests {
    use super::*;
    use crate::services::pkg::PkgMgr;

    #[test]
    fn waf_unavailable_reason_names_family_module_and_epel_on_rpm() {
        let rpm_no_epel = waf_unavailable_reason_for(PkgMgr::Rpm, false);
        let rpm_epel = waf_unavailable_reason_for(PkgMgr::Rpm, true);
        let dpkg = waf_unavailable_reason_for(PkgMgr::Dpkg, false);
        assert!(rpm_no_epel.contains("nginx-mod-modsecurity") && rpm_no_epel.contains("EPEL"));
        assert!(rpm_epel.contains("nginx-mod-modsecurity") && rpm_epel.contains("EPEL"));
        assert!(dpkg.contains("libnginx-mod-http-modsecurity"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdns_conf_dir_for_tracks_pkg_manager_family() {
        assert_eq!(pdns_conf_dir_for(true), "/etc/pdns");
        assert_eq!(pdns_conf_dir_for(false), "/etc/powerdns");
    }

    #[test]
    fn mysql_local_conf_path_tracks_pkg_manager_family() {
        assert_eq!(
            mysql_local_conf_path_for(true),
            "/etc/my.cnf.d/99-dockpanel-local.cnf"
        );
        assert_eq!(
            mysql_local_conf_path_for(false),
            "/etc/mysql/mysql.conf.d/99-dockpanel-local.cnf"
        );
    }

    #[test]
    fn local_mysql_bootstrap_sql_is_loopback_only_and_refuses_reserved_users() {
        let sql = local_mysql_bootstrap_sql("dockpanel_admin", "Dp1234-ABCD_7x").unwrap();
        assert!(sql.contains("'dockpanel_admin'@'127.0.0.1'"));
        assert!(sql.contains("CREATE USER IF NOT EXISTS"));
        assert!(sql.contains("GRANT ALL PRIVILEGES ON *.* TO 'dockpanel_admin'@'127.0.0.1' WITH GRANT OPTION;"));
        assert!(!sql.contains("@'%'"));

        for reserved in ["root", "ROOT", "mysql.sys", "debian-sys-maint"] {
            assert!(
                local_mysql_bootstrap_sql(reserved, "Dp1234-ABCD_7x").is_err(),
                "{reserved} must be refused"
            );
        }
        assert!(local_mysql_bootstrap_sql("-u", "Dp1234-ABCD_7x").is_err());
        assert!(local_mysql_bootstrap_sql("dockpanel_admin", "").is_err());
    }

    #[test]
    fn parses_mysql_runtime_info_row() {
        assert_eq!(
            parse_mysql_runtime_info("8.4.8-0ubuntu0.26.04.1\t3306\t127.0.0.1\n"),
            (Some("8.4.8".to_string()), Some(3306), Some("127.0.0.1".to_string()))
        );
        assert_eq!(
            parse_mysql_runtime_info("8.4.4\t3307\t*\n"),
            (Some("8.4.4".to_string()), Some(3307), Some("*".to_string()))
        );
        assert_eq!(parse_mysql_runtime_info(""), (None, None, None));
        assert_eq!(parse_mysql_runtime_info("8.4.4\t0\tNULL\n"), (Some("8.4.4".to_string()), None, None));
    }

    #[test]
    fn loopback_bind_and_ss_listener_checks() {
        assert!(is_loopback_bind_address("127.0.0.1"));
        assert!(is_loopback_bind_address("::1"));
        assert!(is_loopback_bind_address("127.0.0.1,::1,localhost"));
        assert!(!is_loopback_bind_address("*"));
        assert!(!is_loopback_bind_address("0.0.0.0"));
        assert!(!is_loopback_bind_address("::"));
        assert!(!is_loopback_bind_address("127.0.0.1,10.0.0.5"));
        assert!(!is_loopback_bind_address(""));

        let ss_ok = "LISTEN 0 151 127.0.0.1:33060 0.0.0.0:* users:((\"mysqld\",pid=1,fd=20))\n\
                     LISTEN 0 151 127.0.0.1:3307 0.0.0.0:* users:((\"mysqld\",pid=1,fd=21))\n\
                     LISTEN 0 151 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=2,fd=6))\n";
        let parsed = parse_ss_mysql_listeners(ss_ok);
        assert!(all_listeners_loopback(&parsed));
        assert_eq!(primary_endpoint_from_listeners(&parsed), (Some(3307), Some("127.0.0.1".to_string())));

        let ss_exposed = "LISTEN 0 151 127.0.0.1:3306 0.0.0.0:* users:((\"mysqld\",pid=1,fd=21))\n\
                          LISTEN 0 151 *:33060 *:* users:((\"mysqld\",pid=1,fd=22))\n";
        assert!(!all_listeners_loopback(&parse_ss_mysql_listeners(ss_exposed)));
    }
}
