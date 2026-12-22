use serde::Serialize;
use crate::safe_cmd::safe_command;

#[derive(Serialize, Clone)]
pub struct DiagnosticFinding {
    pub id: String,
    pub category: String,
    pub severity: String, // critical, warning, info
    pub title: String,
    pub description: String,
    pub fix_available: bool,
    pub fix_id: Option<String>,
}

#[derive(Serialize)]
pub struct DiagnosticReport {
    pub findings: Vec<DiagnosticFinding>,
    pub summary: DiagnosticSummary,
}

#[derive(Serialize)]
pub struct DiagnosticSummary {
    pub critical: usize,
    pub warning: usize,
    pub info: usize,
    pub total: usize,
}

/// Run all diagnostic checks and return a consolidated report.
pub async fn run_diagnostics() -> DiagnosticReport {
    let (nginx, resources, services, ssl, logs, security) = tokio::join!(
        check_nginx(),
        check_resources(),
        check_services(),
        check_ssl_expiry(),
        check_log_patterns(),
        check_security(),
    );

    let mut findings = Vec::new();
    findings.extend(nginx);
    findings.extend(resources);
    findings.extend(services);
    findings.extend(ssl);
    findings.extend(logs);
    findings.extend(security);

    let critical = findings.iter().filter(|f| f.severity == "critical").count();
    let warning = findings.iter().filter(|f| f.severity == "warning").count();
    let info = findings.iter().filter(|f| f.severity == "info").count();

    DiagnosticReport {
        summary: DiagnosticSummary {
            critical,
            warning,
            info,
            total: findings.len(),
        },
        findings,
    }
}

// ── Nginx Checks ─────────────────────────────────────────────────────────

async fn check_nginx() -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    // 1. nginx -t  (config validation)
    let test_output = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        safe_command("nginx").arg("-t").output(),
    )
    .await
    {
        Ok(Ok(o)) => Some(o),
        _ => {
            findings.push(DiagnosticFinding {
                id: "nginx-not-found".into(),
                category: "nginx".into(),
                severity: "critical".into(),
                title: "Nginx not installed or unreachable".into(),
                description: "Could not run nginx -t to validate configuration.".into(),
                fix_available: false,
                fix_id: None,
            });
            None
        }
    };

    if let Some(out) = test_output {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let has_fatal = stderr.contains("[emerg]") || stderr.contains("[error]")
            || stderr.contains("[crit]") || stderr.contains("[alert]");
        let warn_lines: Vec<&str> = stderr.lines().filter(|l| l.contains("[warn]")).collect();

        if has_fatal {
            // Real failure — nginx config is broken
            let error_lines: Vec<&str> = stderr.lines()
                .filter(|l| l.contains("[emerg]") || l.contains("[error]") || l.contains("[crit]"))
                .collect();
            findings.push(DiagnosticFinding {
                id: "nginx-config-invalid".into(),
                category: "nginx".into(),
                severity: "critical".into(),
                title: "Nginx configuration is invalid".into(),
                description: format!("nginx -t: {}", error_lines.iter().take(3).cloned().collect::<Vec<_>>().join(" ")),
                fix_available: false,
                fix_id: None,
            });
        } else if !warn_lines.is_empty() {
            // Warnings only — nginx works fine, cosmetic issues
            findings.push(DiagnosticFinding {
                id: "nginx-config-warnings".into(),
                category: "nginx".into(),
                severity: "info".into(),
                title: format!("Nginx has {} configuration warning{}", warn_lines.len(), if warn_lines.len() == 1 { "" } else { "s" }),
                description: warn_lines.iter().take(3).map(|w| {
                    w.split("[warn]").last().unwrap_or(w).trim().to_string()
                }).collect::<Vec<_>>().join("; "),
                fix_available: false,
                fix_id: None,
            });
        } else if !out.status.success() {
            // Unknown failure
            findings.push(DiagnosticFinding {
                id: "nginx-config-invalid".into(),
                category: "nginx".into(),
                severity: "critical".into(),
                title: "Nginx configuration is invalid".into(),
                description: format!("nginx -t exited with code {}: {}", out.status.code().unwrap_or(-1), stderr.lines().take(3).collect::<Vec<_>>().join(" ")),
                fix_available: false,
                fix_id: None,
            });
        }
    }

    // 2. Check for site configs without matching root directory
    if let Ok(mut entries) = tokio::fs::read_dir(super::nginx::sites_dir()).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            let filename = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            if filename == "default" || filename == "dockpanel-panel.conf" || filename == "dockpanel.dev.conf" {
                continue;
            }

            if let Ok(content) = tokio::fs::read_to_string(&path).await {
                // Extract root directive
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("root ") && !trimmed.starts_with("root /var/www/html") {
                        let root_path = trimmed
                            .strip_prefix("root ")
                            .unwrap_or("")
                            .trim_end_matches(';')
                            .trim();
                        if !root_path.is_empty() && !tokio::fs::metadata(root_path).await.is_ok() {
                            let domain = filename.trim_end_matches(".conf");
                            findings.push(DiagnosticFinding {
                                id: format!("nginx-missing-root-{domain}"),
                                category: "nginx".into(),
                                severity: "warning".into(),
                                title: format!("Missing document root for {domain}"),
                                description: format!("Root directory {root_path} does not exist"),
                                fix_available: true,
                                fix_id: Some(format!("create-root:{root_path}")),
                            });
                        }
                        break;
                    }
                }

                // Check for duplicate server_name across configs
                // (lightweight: just flag if server_name is "_")
                if content.lines().any(|l| {
                    let t = l.trim();
                    t.starts_with("server_name") && t.contains(" _ ")
                }) {
                    findings.push(DiagnosticFinding {
                        id: format!("nginx-default-server-{filename}"),
                        category: "nginx".into(),
                        severity: "info".into(),
                        title: format!("Default server block in {filename}"),
                        description: "Config uses catch-all server_name _".into(),
                        fix_available: false,
                        fix_id: None,
                    });
                }
            }
        }
    }

    findings
}

// ── Resource Checks ──────────────────────────────────────────────────────

async fn check_resources() -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    // Disk usage
    if let Ok(Ok(output)) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        safe_command("df").args(["--output=pcent", "/"]).output(),
    )
    .await
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(pct_line) = stdout.lines().nth(1) {
            if let Ok(pct) = pct_line.trim().trim_end_matches('%').parse::<u32>() {
                if pct >= 95 {
                    findings.push(DiagnosticFinding {
                        id: "disk-critical".into(),
                        category: "resources".into(),
                        severity: "critical".into(),
                        title: format!("Disk usage critical: {pct}%"),
                        description: "Root filesystem is almost full. Services may fail.".into(),
                        fix_available: true,
                        fix_id: Some("clean-logs".into()),
                    });
                } else if pct >= 85 {
                    findings.push(DiagnosticFinding {
                        id: "disk-warning".into(),
                        category: "resources".into(),
                        severity: "warning".into(),
                        title: format!("Disk usage high: {pct}%"),
                        description: "Root filesystem is getting full. Consider cleanup.".into(),
                        fix_available: true,
                        fix_id: Some("clean-logs".into()),
                    });
                }
            }
        }
    }

    // Memory usage
    if let Ok(Ok(output)) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        safe_command("free").args(["-m"]).output(),
    )
    .await
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(mem_line) = stdout.lines().find(|l| l.starts_with("Mem:")) {
            let parts: Vec<&str> = mem_line.split_whitespace().collect();
            if parts.len() >= 3 {
                let total: f64 = parts[1].parse().unwrap_or(1.0);
                let used: f64 = parts[2].parse().unwrap_or(0.0);
                let pct = (used / total * 100.0) as u32;
                if pct >= 95 {
                    findings.push(DiagnosticFinding {
                        id: "memory-critical".into(),
                        category: "resources".into(),
                        severity: "critical".into(),
                        title: format!("Memory usage critical: {pct}%"),
                        description: format!("{used:.0} MB used of {total:.0} MB. OOM killer may activate."),
                        fix_available: false,
                        fix_id: None,
                    });
                } else if pct >= 85 {
                    findings.push(DiagnosticFinding {
                        id: "memory-warning".into(),
                        category: "resources".into(),
                        severity: "warning".into(),
                        title: format!("Memory usage high: {pct}%"),
                        description: format!("{used:.0} MB used of {total:.0} MB"),
                        fix_available: false,
                        fix_id: None,
                    });
                }
            }
        }
    }

    // Swap usage
    if let Ok(Ok(output)) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        safe_command("free").args(["-m"]).output(),
    )
    .await
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(swap_line) = stdout.lines().find(|l| l.starts_with("Swap:")) {
            let parts: Vec<&str> = swap_line.split_whitespace().collect();
            if parts.len() >= 2 {
                let total: f64 = parts[1].parse().unwrap_or(0.0);
                if total == 0.0 {
                    findings.push(DiagnosticFinding {
                        id: "no-swap".into(),
                        category: "resources".into(),
                        severity: "info".into(),
                        title: "No swap configured".into(),
                        description: "System has no swap space. Low-memory situations may cause OOM kills.".into(),
                        fix_available: false,
                        fix_id: None,
                    });
                }
            }
        }
    }

    // Load average vs CPU count
    if let Ok(loadavg) = tokio::fs::read_to_string("/proc/loadavg").await {
        let parts: Vec<&str> = loadavg.split_whitespace().collect();
        if let (Some(load_str), Ok(cpus)) = (parts.first(), num_cpus()) {
            if let Ok(load) = load_str.parse::<f64>() {
                if load > cpus as f64 * 2.0 {
                    findings.push(DiagnosticFinding {
                        id: "load-critical".into(),
                        category: "resources".into(),
                        severity: "critical".into(),
                        title: format!("System load very high: {load:.1} (on {cpus} CPUs)"),
                        description: "Load average is more than 2x the CPU count.".into(),
                        fix_available: false,
                        fix_id: None,
                    });
                } else if load > cpus as f64 {
                    findings.push(DiagnosticFinding {
                        id: "load-warning".into(),
                        category: "resources".into(),
                        severity: "warning".into(),
                        title: format!("System load elevated: {load:.1} (on {cpus} CPUs)"),
                        description: "Load average exceeds CPU count.".into(),
                        fix_available: false,
                        fix_id: None,
                    });
                }
            }
        }
    }

    findings
}

fn num_cpus() -> Result<usize, String> {
    std::fs::read_to_string("/proc/cpuinfo")
        .map_err(|e| e.to_string())
        .map(|content| content.matches("processor\t:").count().max(1))
}

// ── Service Health Checks ────────────────────────────────────────────────

async fn check_services() -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    let critical_services = [
        ("nginx", "Web server"),
        ("docker", "Docker engine"),
    ];

    for (service, label) in &critical_services {
        let active = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            safe_command("systemctl")
                .args(["is-active", "--quiet", service])
                .status(),
        )
        .await
        {
            Ok(Ok(status)) => status.success(),
            _ => false,
        };

        if !active {
            findings.push(DiagnosticFinding {
                id: format!("service-down-{service}"),
                category: "services".into(),
                severity: "critical".into(),
                title: format!("{label} is not running"),
                description: format!("systemctl reports {service} is not active"),
                fix_available: true,
                fix_id: Some(format!("restart-service:{service}")),
            });
        }
    }

    // Check optional services — resolve the firewall unit dynamically so
    // firewalld hosts check `firewalld` instead of raising a bogus `ufw`
    // inactive warning.
    let firewall_unit = crate::services::firewall::host_firewall_unit().await;
    let optional_services = [
        ("fail2ban", "Intrusion prevention"),
        (firewall_unit, "Firewall"),
    ];

    for (service, label) in &optional_services {
        let active = if *service == "ufw" {
            crate::services::firewall::is_enforcing(service).await
        } else {
            match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                safe_command("systemctl")
                    .args(["is-active", "--quiet", service])
                    .status(),
            )
            .await
            {
                Ok(Ok(status)) => status.success(),
                _ => false,
            }
        };

        if !active {
            findings.push(DiagnosticFinding {
                id: format!("service-inactive-{service}"),
                category: "services".into(),
                severity: "info".into(),
                title: format!("{label} ({service}) is not active"),
                description: if *service == "ufw" {
                    "ufw is not enforcing. Allow your SSH port first (ufw allow <port>/tcp), then run: ufw enable".into()
                } else {
                    format!("{service} is not running — recommended for security")
                },
                // Restarting ufw.service does not enable a disabled ufw, so
                // there is no one-click fix to offer for it.
                fix_available: *service != "ufw",
                fix_id: (*service != "ufw").then(|| format!("restart-service:{service}")),
            });
        }
    }

    findings
}

// ── SSL Expiry Checks ────────────────────────────────────────────────────

async fn check_ssl_expiry() -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();
    let ssl_dir = "/etc/dockpanel/ssl";

    let mut entries = match tokio::fs::read_dir(ssl_dir).await {
        Ok(e) => e,
        Err(_) => return findings,
    };

    while let Ok(Some(entry)) = entries.next_entry().await {
        if !entry.file_type().await.map(|ft| ft.is_dir()).unwrap_or(false) {
            continue;
        }

        let domain = entry.file_name().to_string_lossy().to_string();
        let cert_path = format!("{ssl_dir}/{domain}/fullchain.pem");

        // Check if cert expires within 7 days
        let check_7d = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            safe_command("openssl")
                .args(["x509", "-checkend", "604800", "-noout", "-in", &cert_path])
                .output(),
        )
        .await
        {
            Ok(Ok(o)) => o,
            _ => continue,
        };

        if !check_7d.status.success() {
            // Get expiry date for the message
            let expiry = get_cert_expiry(&cert_path).await;
            findings.push(DiagnosticFinding {
                id: format!("ssl-expiring-{domain}"),
                category: "ssl".into(),
                severity: "critical".into(),
                title: format!("SSL certificate expiring soon: {domain}"),
                description: format!("Certificate expires {}", expiry.as_deref().unwrap_or("within 7 days")),
                fix_available: true,
                fix_id: Some(format!("renew-ssl:{domain}")),
            });
            continue;
        }

        // Check if cert expires within 30 days
        let check_30d = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            safe_command("openssl")
                .args(["x509", "-checkend", "2592000", "-noout", "-in", &cert_path])
                .output(),
        )
        .await
        {
            Ok(Ok(o)) => o,
            _ => continue,
        };

        if !check_30d.status.success() {
            let expiry = get_cert_expiry(&cert_path).await;
            findings.push(DiagnosticFinding {
                id: format!("ssl-expiring-{domain}"),
                category: "ssl".into(),
                severity: "warning".into(),
                title: format!("SSL certificate expiring: {domain}"),
                description: format!("Certificate expires {}", expiry.as_deref().unwrap_or("within 30 days")),
                fix_available: true,
                fix_id: Some(format!("renew-ssl:{domain}")),
            });
        }
    }

    findings
}

async fn get_cert_expiry(cert_path: &str) -> Option<String> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        safe_command("openssl")
            .args(["x509", "-enddate", "-noout", "-in", cert_path])
            .output(),
    )
    .await
    .ok()?
    .ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .trim()
        .strip_prefix("notAfter=")
        .map(|s| s.to_string())
}

// ── Log Pattern Analysis ─────────────────────────────────────────────────

async fn check_log_patterns() -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    // Check nginx error log for repeated errors (last 200 lines)
    if let Ok(Ok(output)) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        safe_command("tail")
            .args(["-n", "200", "/var/log/nginx/error.log"])
            .output(),
    )
    .await
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = stdout.lines().collect();

        // Count 502 Bad Gateway errors
        let bad_gateway = lines.iter().filter(|l| l.contains("connect() failed") || l.contains("upstream prematurely closed")).count();
        if bad_gateway >= 5 {
            findings.push(DiagnosticFinding {
                id: "log-502-errors".into(),
                category: "logs".into(),
                severity: "warning".into(),
                title: format!("{bad_gateway} upstream connection failures in recent logs"),
                description: "Nginx is having trouble connecting to upstream services (PHP-FPM, proxy targets).".into(),
                fix_available: false,
                fix_id: None,
            });
        }

        // Count permission denied errors
        let perm_denied = lines.iter().filter(|l| l.contains("Permission denied") || l.contains("forbidden")).count();
        if perm_denied >= 3 {
            findings.push(DiagnosticFinding {
                id: "log-permission-errors".into(),
                category: "logs".into(),
                severity: "warning".into(),
                title: format!("{perm_denied} permission errors in nginx logs"),
                description: "Check file permissions on site document roots.".into(),
                fix_available: false,
                fix_id: None,
            });
        }
    }

    // Check sshd's lines for brute force patterns (last 500, scored over
    // 15-minute and 1-hour windows), from the auth log or the journal.
    if let Ok(stdout) = crate::services::logs::ssh_source().await.tail(500).await {
        let counts = count_recent_ssh_failures(&stdout, chrono::Local::now().fixed_offset());
        if counts.last_1h >= 10 || counts.last_15m >= 10 {
            let sshd_jail_banned =
                crate::services::security::fail2ban_jail_banned_count("sshd").await;
            if let Some(finding) = classify_ssh_auth_findings(counts, sshd_jail_banned) {
                findings.push(finding);
            }
        }
    }

    // Check syslog for OOM killer activity
    if let Ok(stdout) = crate::services::logs::syslog_source().await.tail(500).await {
        let oom_count = stdout.lines().filter(|l| l.contains("oom-kill") || l.contains("Out of memory")).count();
        if oom_count > 0 {
            findings.push(DiagnosticFinding {
                id: "log-oom-kills".into(),
                category: "logs".into(),
                severity: "critical".into(),
                title: format!("{oom_count} OOM killer event(s) in recent syslog"),
                description: "The system ran out of memory and killed processes. Consider adding swap or upgrading RAM.".into(),
                fix_available: false,
                fix_id: None,
            });
        }
    }

    findings
}

// ── Security Checks ──────────────────────────────────────────────────────

async fn check_security() -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    // SSH password authentication enabled?
    if let Ok(content) = tokio::fs::read_to_string("/etc/ssh/sshd_config").await {
        let password_auth = content
            .lines()
            .filter(|l| !l.trim().starts_with('#'))
            .find(|l| l.trim().starts_with("PasswordAuthentication"))
            .map(|l| l.split_whitespace().nth(1).unwrap_or("yes"))
            .unwrap_or("yes");

        if password_auth.eq_ignore_ascii_case("yes") {
            findings.push(DiagnosticFinding {
                id: "ssh-password-auth".into(),
                category: "security".into(),
                severity: "warning".into(),
                title: "SSH password authentication is enabled".into(),
                description: "Key-based authentication is more secure. Consider disabling PasswordAuthentication.".into(),
                fix_available: false,
                fix_id: None,
            });
        }

        // SSH on default port 22?
        let port = content
            .lines()
            .filter(|l| !l.trim().starts_with('#'))
            .find(|l| l.trim().starts_with("Port "))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(22);

        if port == 22 {
            findings.push(DiagnosticFinding {
                id: "ssh-default-port".into(),
                category: "security".into(),
                severity: "info".into(),
                title: "SSH running on default port 22".into(),
                description: "Changing SSH port reduces automated scanning noise (not a security fix, but reduces log spam).".into(),
                fix_available: false,
                fix_id: None,
            });
        }
    }

    // Firewall active? This asked ufw specifically, so on the whole RHEL
    // family — where firewalld is running and ufw is usually not installed —
    // it raised "Firewall (ufw) is not active" on boxes that were firewalled
    // perfectly well, and named a tool the operator does not have (s265).
    if crate::services::firewall::detect().await == crate::services::firewall::Firewall::None {
        findings.push(DiagnosticFinding {
            id: "firewall-inactive".into(),
            category: "security".into(),
            severity: "warning".into(),
            title: "No firewall is active".into(),
            description: "Neither firewalld nor ufw is running — all ports are exposed to the internet.".into(),
            fix_available: false,
            fix_id: None,
        });
    }

    // Automatic security updates configured? Checking only the Debian file's
    // existence missed RPM hosts running dnf-automatic and falsely stayed green
    // on Debian after auto-updates were disabled (`Unattended-Upgrade "0"`).
    if !crate::services::host_env::is_auto_updates_enabled().await {
        let mgr = crate::services::pkg::manager().await;
        findings.push(DiagnosticFinding {
            id: "no-auto-updates".into(),
            category: "security".into(),
            severity: "info".into(),
            title: "Automatic security updates not configured".into(),
            description: no_auto_updates_description(mgr).into(),
            fix_available: false,
            fix_id: None,
        });
    }

    findings
}

fn no_auto_updates_description(mgr: crate::services::pkg::PkgMgr) -> &'static str {
    match mgr {
        crate::services::pkg::PkgMgr::Rpm => {
            "Consider enabling dnf-automatic (dnf-automatic-install.timer or dnf-automatic.timer with apply_updates = yes) for automatic security patches."
        }
        _ => "Consider enabling unattended-upgrades for automatic security patches.",
    }
}

// ── One-Click Fixes ──────────────────────────────────────────────────────

/// Apply a one-click fix by ID.
pub async fn apply_fix(fix_id: &str) -> Result<String, String> {
    let parts: Vec<&str> = fix_id.splitn(2, ':').collect();
    let action = parts[0];
    let target = parts.get(1).copied().unwrap_or("");

    match action {
        "restart-service" => {
            if target.is_empty() {
                return Err("No service specified".into());
            }
            // Validate service name. systemd unit names can legitimately contain
            // dots (php8.3-fpm, containerd.service, etc.) — the previous validator
            // rejected dots and silently broke every PHP-FPM restart on hosts
            // where the unit is named with a version (Debian / Ubuntu default).
            if !target.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
                return Err("Invalid service name".into());
            }

            // Resolve the actual systemd unit(s) to restart. The panel UI sends a
            // friendly name like "php-fpm" without a version because it can't know
            // which PHP version is installed on this host (and there can be more
            // than one). Expand version-less aliases here by enumerating loaded
            // units and matching the family.
            let services_to_restart: Vec<String> = if target == "php-fpm" {
                // Find every loaded `php<ver>-fpm.service` unit (Debian/Ubuntu) or
                // a plain `php-fpm.service` (some distros) and restart all of them.
                let list = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    safe_command("systemctl")
                        .args(["list-units", "--type=service", "--no-legend", "--plain", "--full"])
                        .output(),
                )
                .await
                .map_err(|_| "Failed to enumerate services: timed out")?
                .map_err(|e| format!("Failed to enumerate services: {e}"))?;

                let stdout = String::from_utf8_lossy(&list.stdout);
                let units: Vec<String> = stdout
                    .lines()
                    .filter_map(|l| l.split_whitespace().next())
                    .filter(|name| {
                        let n = name.trim_end_matches(".service");
                        n == "php-fpm" || (n.starts_with("php") && n.ends_with("-fpm"))
                    })
                    .map(|s| s.trim_end_matches(".service").to_string())
                    .collect();
                if units.is_empty() {
                    return Err("No PHP-FPM service installed on this host".into());
                }
                units
            } else {
                vec![target.to_string()]
            };

            let mut succeeded = Vec::new();
            for svc in &services_to_restart {
                let output = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    safe_command("systemctl")
                        .args(["restart", svc])
                        .output(),
                )
                .await
                .map_err(|_| format!("Restart of {svc} timed out"))?
                .map_err(|e| format!("Failed to run systemctl: {e}"))?;

                if output.status.success() {
                    succeeded.push(svc.clone());
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(format!("Failed to restart {svc}: {stderr}"));
                }
            }
            Ok(format!("Restarted: {}", succeeded.join(", ")))
        }
        "create-root" => {
            if target.is_empty() {
                return Err("No path specified".into());
            }
            // Validate path starts with expected prefix
            if (!target.starts_with("/var/www/") && !target.starts_with("/etc/dockpanel/sites/"))
                || std::path::Path::new(target)
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_) | std::path::Component::RootDir))
            {
                // `/var/www/../etc` starts with the prefix too, and gets chowned below.
                return Err("Path must be under /var/www/ or /etc/dockpanel/sites/".into());
            }
            tokio::fs::create_dir_all(target)
                .await
                .map_err(|e| format!("Failed to create directory: {e}"))?;

            // Create a default index.html
            let index = format!("{target}/index.html");
            if !tokio::fs::metadata(&index).await.is_ok() {
                tokio::fs::write(&index, "<h1>Site coming soon</h1>\n")
                    .await
                    .ok();
            }

            // Hand it to the site's user
            let _held = crate::services::site_user::hold_path(std::path::Path::new(target)).await;
            if let Some(user) = crate::services::site_user::of_path(std::path::Path::new(target)) {
                let out = safe_command("chown")
                    .args(["-R", &user.owner(), target])
                    .output()
                    .await
                    .map_err(|e| format!("chown could not run: {e}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "Created {target} but could not hand it to the site's user: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
            }

            Ok(format!("Created document root: {target}"))
        }
        "clean-logs" => {
            // Truncate large log files to free disk
            let log_files = [
                "/var/log/nginx/access.log",
                "/var/log/nginx/error.log",
                "/var/log/syslog",
            ];
            let mut freed = 0u64;
            for log in &log_files {
                if let Ok(meta) = tokio::fs::metadata(log).await {
                    if meta.len() > 100 * 1024 * 1024 {
                        // > 100MB
                        freed += meta.len();
                        tokio::fs::write(log, "").await.ok();
                    }
                }
            }

            // GAP 36: Also truncate any log file > 500MB anywhere in /var/log
            if let Ok(output) = safe_command("find")
                .args(["/var/log", "-name", "*.log", "-size", "+500M", "-type", "f"])
                .output()
                .await
            {
                let paths = String::from_utf8_lossy(&output.stdout);
                for path in paths.lines() {
                    let path = path.trim();
                    if !path.is_empty() {
                        if let Ok(meta) = tokio::fs::metadata(path).await {
                            freed += meta.len();
                            tokio::fs::write(path, "").await.ok();
                            tracing::info!("Truncated oversized log: {path} ({:.0} MB)", meta.len() as f64 / 1024.0 / 1024.0);
                        }
                    }
                }
            }

            // Also clean up old journal entries
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                safe_command("journalctl")
                    .args(["--vacuum-size=100M"])
                    .output(),
            )
            .await;

            if freed > 0 {
                Ok(format!(
                    "Cleaned {:.0} MB of log files",
                    freed as f64 / 1024.0 / 1024.0
                ))
            } else {
                Ok("No oversized log files found. Ran journal vacuum.".into())
            }
        }
        // GAP 35: Clean /tmp files older than 7 days
        "clean-tmp" => {
            let output = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                safe_command("find")
                    .args(["/tmp", "-type", "f", "-mtime", "+7", "-delete"])
                    .output(),
            )
            .await
            .map_err(|_| "Tmp cleanup timed out".to_string())?
            .map_err(|e| format!("Failed to clean /tmp: {e}"))?;

            if output.status.success() {
                Ok("Cleaned /tmp files older than 7 days".into())
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Ok(format!("Tmp cleanup completed with warnings: {}", stderr.chars().take(200).collect::<String>()))
            }
        }
        // Reclaim only what DockPanel does NOT manage.
        //
        // This replaces `docker system prune -af --volumes`, which removed every
        // stopped container, every image not held by a RUNNING container, and
        // every unattached volume. Three things made that catastrophic rather
        // than merely aggressive:
        //   * a container the panel had put to SLEEP is a stopped container, so
        //     the panel deleted the app it intended to wake — and `wake` only
        //     issues `docker start` on an id that no longer exists;
        //   * removing that container detached its volumes, which the same
        //     command then reclaimed, so the tenant's data went with it;
        //   * a locally built image (git deploys, and every rollback target) has
        //     no registry to be pulled back from.
        // `dockpanel.managed=true` is the label the panel puts on everything it
        // creates, and is the same evidence `services::ownership` uses elsewhere.
        // `docker-prune` is the OLD id and is deliberately routed here, so an
        // older panel pointed at a newer agent cannot get the destructive
        // behaviour back by name.
        "docker-reclaim" | "docker-prune" => {
            if action == "docker-prune" {
                tracing::warn!(
                    "docker-prune is deprecated and now performs a SCOPED reclaim; \
                     the caller is an older panel. Upgrade the panel to use docker-reclaim."
                );
            }
            let mut freed: Vec<String> = Vec::new();

            // Dangling images only: never `-a`, so an image backing a stopped
            // (slept, or merely crashed) container is untouched.
            if let Ok(out) = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                safe_command("docker")
                    .args(["image", "prune", "-f", "--filter", "label!=dockpanel.managed=true"])
                    .output(),
            ).await.map_err(|_| "Docker image prune timed out".to_string())? {
                if out.status.success() {
                    if let Some(l) = String::from_utf8_lossy(&out.stdout).lines()
                        .find(|l| l.contains("reclaimed")) { freed.push(l.to_string()); }
                }
            }

            // Build cache is never a live resource — safe to reclaim in full.
            if let Ok(out) = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                safe_command("docker").args(["builder", "prune", "-f"]).output(),
            ).await.map_err(|_| "Docker builder prune timed out".to_string())? {
                if out.status.success() {
                    if let Some(l) = String::from_utf8_lossy(&out.stdout).lines()
                        .find(|l| l.contains("reclaimed")) { freed.push(format!("build cache: {l}")); }
                }
            }

            // Networks the panel did not create and nothing is attached to.
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                safe_command("docker")
                    .args(["network", "prune", "-f", "--filter", "label!=dockpanel.managed=true"])
                    .output(),
            ).await;

            // NOTE: volumes are deliberately NOT reclaimed. An unattached volume
            // is indistinguishable from a volume whose container is stopped, and
            // the panel stops containers on purpose. Volume reclamation belongs
            // to an explicit, itemised operator action, not to a disk alert.
            Ok(if freed.is_empty() {
                "Reclaimed unmanaged Docker resources (nothing to free)".into()
            } else {
                format!("Reclaimed unmanaged Docker resources — {}", freed.join("; "))
            })
        }
        "clean-cache" => {
            // Clear nginx fastcgi/proxy cache for a specific domain or all
            if target.is_empty() {
                return Err("No domain specified for cache purge".into());
            }
            // Validate target is a safe domain name (alphanumeric, dots, hyphens)
            if !target.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
                return Err("Invalid domain name for cache purge".into());
            }

            let mut cleaned = 0u64;
            // Common nginx cache directories
            let cache_dirs = [
                format!("/var/cache/nginx/{target}"),
                format!("/var/cache/nginx/fastcgi/{target}"),
                format!("/tmp/nginx-cache/{target}"),
            ];
            for dir in &cache_dirs {
                if tokio::fs::metadata(dir).await.is_ok() {
                    if let Ok(mut entries) = tokio::fs::read_dir(dir).await {
                        while let Ok(Some(entry)) = entries.next_entry().await {
                            if let Ok(meta) = entry.metadata().await {
                                cleaned += meta.len();
                            }
                        }
                    }
                    let _ = tokio::fs::remove_dir_all(dir).await;
                    let _ = tokio::fs::create_dir_all(dir).await;
                }
            }

            if cleaned > 0 {
                Ok(format!("Purged {:.0} KB of cache for {target}", cleaned as f64 / 1024.0))
            } else {
                Ok(format!("No cache found for {target} (directories checked: /var/cache/nginx/)"))
            }
        }
        _ => Err(format!("Unknown fix action: {action}")),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SshFailureCounts {
    last_15m: usize,
    last_1h: usize,
}

/// Parse either RFC 3339 / ISO 8601 (Debian 12+/Ubuntu 24.04 default rsyslog)
/// or traditional BSD syslog (`Dec 12 21:03:02` / `Dec  3 08:05:01`, RHEL
/// family) timestamps from the start of an auth-log line.
fn parse_syslog_timestamp(
    line: &str,
    now: chrono::DateTime<chrono::FixedOffset>,
) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    use chrono::{Datelike, Duration, NaiveDateTime, TimeZone};

    let mut tokens = line.split_whitespace();
    let first = tokens.next()?;
    if let Some(dt) = crate::services::logs::parse_iso_timestamp(first) {
        return Some(dt);
    }

    let day = tokens.next()?;
    let hms = tokens.next()?;
    let year = now.year();
    let parse_for_year = |y: i32| {
        let candidate = format!("{y} {first} {day} {hms}");
        NaiveDateTime::parse_from_str(&candidate, "%Y %b %d %H:%M:%S")
            .ok()
            .and_then(|ndt| now.offset().from_local_datetime(&ndt).single())
    };

    if let Some(dt) = parse_for_year(year) {
        // Handle Dec -> Jan rollover when reading entries logged before midnight on Jan 1.
        if dt.signed_duration_since(now) > Duration::hours(24) {
            return parse_for_year(year - 1);
        }
        return Some(dt);
    }
    // Leap-day entry (Feb 29) read during the following non-leap year.
    parse_for_year(year - 1)
}

/// Count failed SSH auth lines falling inside the last 15 minutes and last 1 hour.
///
/// Lines whose timestamp format is unrecognized are counted conservatively in
/// `last_1h` so non-standard syslog templates never blind brute-force detection.
fn count_recent_ssh_failures(
    log: &str,
    now: chrono::DateTime<chrono::FixedOffset>,
) -> SshFailureCounts {
    use chrono::Duration;

    // A wrong password for a user that does not exist writes two lines, `Invalid
    // user` and `Failed password`, under one process id. Count the attempt once.
    // Where passwords are off, `Invalid user` is the only line there is.
    let process = |line: &str| {
        let after = &line[line.find("sshd")?..];
        Some(after.split_once('[')?.1.split_once(']')?.0.to_string())
    };
    let tried_password: std::collections::HashSet<String> = log
        .lines()
        .filter(|line| line.contains("Failed password"))
        .filter_map(process)
        .collect();

    let mut counts = SshFailureCounts::default();
    for line in log.lines() {
        let failed = line.contains("Failed password");
        if !failed && !line.contains("Invalid user") {
            continue;
        }
        if !failed && process(line).is_some_and(|id| tried_password.contains(&id)) {
            continue;
        }
        match parse_syslog_timestamp(line, now) {
            Some(ts) => {
                let age = now.signed_duration_since(ts);
                if age < Duration::minutes(-5) {
                    continue;
                }
                if age <= Duration::minutes(15) {
                    counts.last_15m += 1;
                    counts.last_1h += 1;
                } else if age <= Duration::hours(1) {
                    counts.last_1h += 1;
                }
            }
            None => {
                counts.last_1h += 1;
            }
        }
    }
    counts
}

/// Classify recent SSH auth failures given whether the `fail2ban` `sshd` jail
/// is actively running (`Some(currently_banned)`) or not (`None`, fail-safe).
fn classify_ssh_auth_findings(
    counts: SshFailureCounts,
    sshd_jail_banned: Option<u32>,
) -> Option<DiagnosticFinding> {
    let last_15m = counts.last_15m;
    let last_1h = counts.last_1h.max(last_15m);
    if last_1h < 10 {
        return None;
    }

    match sshd_jail_banned {
        None => {
            if last_15m >= 25 || last_1h >= 50 {
                let title = if last_15m >= 25 {
                    format!(
                        "{last_15m} failed SSH login attempts in the last 15 minutes ({last_1h} in the last hour)"
                    )
                } else {
                    format!("{last_1h} failed SSH login attempts in the last hour")
                };
                Some(DiagnosticFinding {
                    id: "log-ssh-bruteforce".into(),
                    category: "logs".into(),
                    severity: "critical".into(),
                    title,
                    description: "Possible brute force attack. Ensure fail2ban is active and its sshd jail is enabled.".into(),
                    fix_available: true,
                    fix_id: Some("restart-service:fail2ban".into()),
                })
            } else {
                Some(DiagnosticFinding {
                    id: "log-ssh-failures".into(),
                    category: "logs".into(),
                    severity: "warning".into(),
                    title: format!("{last_1h} failed SSH login attempts in the last hour"),
                    description: "Monitor for brute force patterns and consider enabling fail2ban.".into(),
                    fix_available: false,
                    fix_id: None,
                })
            }
        }
        Some(banned) => {
            if last_15m >= 50 {
                Some(DiagnosticFinding {
                    id: "log-ssh-bruteforce".into(),
                    category: "logs".into(),
                    severity: "warning".into(),
                    title: format!(
                        "{last_15m} failed SSH login attempts in the last 15 minutes ({last_1h} in the last hour)"
                    ),
                    description: format!(
                        "High-rate SSH brute force burst despite active fail2ban sshd jail ({banned} currently banned). Consider restricting SSH access or moving off port 22."
                    ),
                    fix_available: false,
                    fix_id: None,
                })
            } else {
                Some(DiagnosticFinding {
                    id: "log-ssh-failures".into(),
                    category: "logs".into(),
                    severity: "info".into(),
                    title: format!("{last_1h} failed SSH login attempts in the last hour"),
                    description: format!(
                        "fail2ban sshd jail is active ({banned} currently banned)."
                    ),
                    fix_available: false,
                    fix_id: None,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::no_auto_updates_description;
    use crate::services::pkg::PkgMgr;

    #[test]
    fn no_auto_updates_description_matches_package_manager_family() {
        let rpm = no_auto_updates_description(PkgMgr::Rpm);
        assert!(rpm.contains("dnf-automatic"));
        assert!(!rpm.contains("unattended-upgrades"));

        let dpkg = no_auto_updates_description(PkgMgr::Dpkg);
        assert!(dpkg.contains("unattended-upgrades"));
    }
}

#[cfg(test)]
mod ssh_bruteforce_tests {
    use super::{SshFailureCounts, classify_ssh_auth_findings, count_recent_ssh_failures};
    use chrono::DateTime;

    #[test]
    fn one_ssh_attempt_is_counted_once() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-12T21:10:00+00:00").unwrap();
        let log = "\
2026-12-12T21:05:00+0000 host sshd-session[7]: Invalid user bob from 198.51.100.1 port 1\n\
2026-12-12T21:05:01+0000 host sshd-session[7]: Failed password for invalid user bob from 198.51.100.1 port 1 ssh2\n\
2026-12-12T21:05:02+0000 host sshd-session[7]: Failed password for invalid user bob from 198.51.100.1 port 1 ssh2\n\
2026-12-12T21:06:00+0000 host sshd-session[8]: Invalid user eve from 198.51.100.2 port 2\n";
        // two passwords tried on one connection, one key-only knock on another
        assert_eq!(count_recent_ssh_failures(log, now).last_15m, 3);
    }

    #[test]
    fn count_recent_ssh_failures_buckets_rfc3339_bsd_rollover_and_unparseable() {
        let now = DateTime::parse_from_rfc3339("2026-12-12T21:10:00+01:00").unwrap();
        let log = "\
2026-12-12T21:05:00.123456+01:00 host sshd[1]: Failed password for root from 198.51.100.1 port 1\n\
2026-12-12T19:50:00Z host sshd[2]: Failed password for root from 198.51.100.2 port 2\n\
Dec 12 21:02:00 host sshd-session[3]: Invalid user bob from 198.51.100.3 port 3\n\
Dec 12 20:30:00 host sshd-session[4]: Invalid user alice from 198.51.100.4 port 4\n\
Dec 12 18:00:00 host sshd-session[5]: Invalid user stale from 198.51.100.5 port 5\n\
Dec  3 08:05:01 host sshd[6]: Failed password for root from 198.51.100.6 port 6\n\
Dec 12 21:09:00 host sshd[7]: Accepted publickey for root from 198.51.100.7 port 7\n\
unformatted sshd[8]: Failed password for root from 198.51.100.8 port 8\n";

        // Line 1: 5m ago (15m + 1h)
        // Line 2: 20m ago (19:50Z == 20:50+01:00 -> 1h only)
        // Line 3: 8m ago (15m + 1h)
        // Line 4: 40m ago (1h only)
        // Line 5: 3h10m ago (stale, excluded)
        // Line 6: 9 days ago, double-space single-digit day (stale, excluded)
        // Line 7: Accepted (ignored)
        // Line 8: unparseable timestamp (fail-safe -> 1h)
        let counts = count_recent_ssh_failures(log, now);
        assert_eq!(counts, SshFailureCounts { last_15m: 2, last_1h: 5 });
    }

    #[test]
    fn count_recent_ssh_failures_handles_new_year_and_leap_day_rollover() {
        let jan1 = DateTime::parse_from_rfc3339("2025-01-01T00:05:00+00:00").unwrap();
        let log = "\
Dec 31 23:58:00 host sshd[1]: Failed password for root from 198.51.100.1 port 1\n\
Feb 29 12:00:00 host sshd[2]: Failed password for root from 198.51.100.2 port 2\n";
        // Dec 31 23:58 is 7m before Jan 1 00:05 (in 15m + 1h); Feb 29 2024 is stale.
        let counts = count_recent_ssh_failures(log, jan1);
        assert_eq!(counts, SshFailureCounts { last_15m: 1, last_1h: 1 });
    }

    #[test]
    fn classify_ssh_auth_findings_preserves_fail_safe_without_fail2ban() {
        assert!(classify_ssh_auth_findings(SshFailureCounts { last_15m: 9, last_1h: 9 }, None).is_none());

        let warn = classify_ssh_auth_findings(SshFailureCounts { last_15m: 5, last_1h: 20 }, None).unwrap();
        assert_eq!(warn.id, "log-ssh-failures");
        assert_eq!(warn.severity, "warning");
        assert!(!warn.fix_available);

        let crit_burst = classify_ssh_auth_findings(SshFailureCounts { last_15m: 25, last_1h: 25 }, None).unwrap();
        assert_eq!(crit_burst.id, "log-ssh-bruteforce");
        assert_eq!(crit_burst.severity, "critical");
        assert!(crit_burst.fix_available);
        assert_eq!(crit_burst.fix_id.as_deref(), Some("restart-service:fail2ban"));

        let crit_hour = classify_ssh_auth_findings(SshFailureCounts { last_15m: 10, last_1h: 55 }, None).unwrap();
        assert_eq!(crit_hour.id, "log-ssh-bruteforce");
        assert_eq!(crit_hour.severity, "critical");
        assert!(crit_hour.fix_available);
    }

    #[test]
    fn classify_ssh_auth_findings_downgrades_noise_and_warns_on_burst_when_fail2ban_active() {
        assert!(classify_ssh_auth_findings(SshFailureCounts { last_15m: 4, last_1h: 9 }, Some(1)).is_none());

        // Ordinary port-22 noise over 1h with active sshd jail -> info, no restart fix.
        let info = classify_ssh_auth_findings(SshFailureCounts { last_15m: 6, last_1h: 22 }, Some(1)).unwrap();
        assert_eq!(info.id, "log-ssh-failures");
        assert_eq!(info.severity, "info");
        assert!(!info.fix_available);
        assert!(info.fix_id.is_none());
        assert!(info.description.contains("1 currently banned"));

        // Sustained 1h total (>=50) without a 15m burst stays info when fail2ban is active.
        let steady = classify_ssh_auth_findings(SshFailureCounts { last_15m: 15, last_1h: 60 }, Some(4)).unwrap();
        assert_eq!(steady.severity, "info");
        assert!(!steady.fix_available);

        // Acute high-rate burst (>=50 in 15m) still surfaces as warning even with fail2ban active.
        let burst = classify_ssh_auth_findings(SshFailureCounts { last_15m: 50, last_1h: 60 }, Some(12)).unwrap();
        assert_eq!(burst.id, "log-ssh-bruteforce");
        assert_eq!(burst.severity, "warning");
        assert!(!burst.fix_available);
        assert!(burst.fix_id.is_none());
        assert!(burst.description.contains("12 currently banned"));
    }
}
