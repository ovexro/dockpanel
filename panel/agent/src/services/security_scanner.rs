use serde::Serialize;
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use crate::safe_cmd::safe_command;

#[derive(Serialize)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub file_hashes: Vec<FileHash>,
}

#[derive(Serialize, Clone)]
pub struct Finding {
    pub check_type: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub file_path: Option<String>,
    pub remediation: Option<String>,
}

#[derive(Serialize)]
pub struct FileHash {
    pub path: String,
    pub hash: String,
    pub size: u64,
}

/// Critical system files to track for integrity changes.
const INTEGRITY_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/etc/hosts",
    "/etc/crontab",
    "/etc/nginx/nginx.conf",
];

/// Common malware patterns in PHP files (POSIX ERE for `grep -E`).
///
/// User input means a PHP superglobal, named in full: `$_type` or `$_timeout` is
/// an ordinary variable, and flagging it marked clean PHPUnit files critical.
const MALWARE_PATTERNS: &[(&str, &str)] = &[
    (r"eval\s*\(\s*base64_decode", "eval(base64_decode()) — obfuscated code execution"),
    (r"eval\s*\(\s*gzinflate", "eval(gzinflate()) — compressed payload execution"),
    (r"eval\s*\(\s*str_rot13", "eval(str_rot13()) — obfuscated code"),
    (r"eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)([^A-Za-z0-9_]|$)", "eval() with user input — remote code execution"),
    (r#"preg_replace[[:space:]]*\([[:space:]]*['"](/[^'"]*/|#[^'"]*#|~[^'"]*~|![^'"]*!)[imsxuADSUXJ]*e[imsxuADSUXJ]*['"][[:space:]]*,"#, "preg_replace with /e modifier — code execution"),
    (r"assert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)([^A-Za-z0-9_]|$)", "assert() with user input — code injection"),
    (r"system\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)([^A-Za-z0-9_]|$)", "system() with user input — command injection"),
    (r"passthru\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)([^A-Za-z0-9_]|$)", "passthru() with user input — command injection"),
    (r"shell_exec\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)([^A-Za-z0-9_]|$)", "shell_exec() with user input — command injection"),
    (r"exec\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)([^A-Za-z0-9_]|$)", "exec() with user input — command injection"),
];

/// Narrow directory exclusions for [`scan_malware`]: VCS metadata only.
/// NEVER exclude dependency trees (`vendor`, `node_modules`) or writable runtime trees
/// (`storage`, `cache`, `.cache`, `var`, `dist`, `build`) — compromised packages and
/// upload/cache dirs are prime webshell locations.
const MALWARE_EXCLUDE_DIRS: &[&str] = &[".git", ".svn"];

/// Suspicious filenames that indicate web shells.
const SUSPICIOUS_FILES: &[&str] = &[
    "c99.php", "r57.php", "wso.php", "b374k.php", "alfa.php",
    "webshell.php", "shell.php", "cmd.php", "backdoor.php",
    ".htaccess.bak", "wp-config.php.bak",
];

/// A hardcoded-secret detection pattern for [`scan_secrets`]. `pattern` is a POSIX ERE
/// (matched by `grep -E`, whose DFA engine has no backtracking — so no ReDoS risk even on
/// adversarial input); `ci` runs it case-insensitively. The matched secret VALUE is
/// deliberately never copied into a Finding — only the file, line, and label are recorded —
/// so a scan result cannot itself leak (or, once backed up, archive) a live credential.
struct SecretPattern {
    pattern: &'static str,
    label: &'static str,
    severity: &'static str,
    ci: bool,
    filter_assignment: bool,
}

/// High-precision hardcoded-credential signatures. Curated for low false-positive rate:
/// vendor-prefixed key formats plus a labeled `key = "value"` heuristic that only fires on
/// a quoted literal from a secret-shaped alphabet (so `password = getenv(...)` / `"${VAR}"`
/// interpolations don't match).
const SECRET_PATTERNS: &[SecretPattern] = &[
    SecretPattern { pattern: r#"-----BEGIN [A-Z ]*PRIVATE KEY"#, label: "private key (PEM)", severity: "critical", ci: false, filter_assignment: false },
    SecretPattern { pattern: r#"AKIA[0-9A-Z]{16}"#, label: "AWS access key ID", severity: "critical", ci: false, filter_assignment: false },
    SecretPattern { pattern: r#"AIza[0-9A-Za-z_-]{35}"#, label: "Google API key", severity: "critical", ci: false, filter_assignment: false },
    SecretPattern { pattern: r#"sk_live_[0-9a-zA-Z]{24,}"#, label: "Stripe live secret key", severity: "critical", ci: false, filter_assignment: false },
    SecretPattern { pattern: r#"gh[pousr]_[0-9A-Za-z]{36,}"#, label: "GitHub token", severity: "critical", ci: false, filter_assignment: false },
    SecretPattern { pattern: r#"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"#, label: "SendGrid API key", severity: "critical", ci: false, filter_assignment: false },
    SecretPattern { pattern: r#"xox[baprs]-[0-9A-Za-z-]{10,}"#, label: "Slack token", severity: "warning", ci: false, filter_assignment: false },
    SecretPattern { pattern: r#"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"#, label: "hardcoded JWT", severity: "warning", ci: false, filter_assignment: false },
    SecretPattern { pattern: r#"(mysql|postgres|postgresql|mongodb|redis|amqp)://[^:@/[:space:]]*:[^@/[:space:]]+@"#, label: "database URI with embedded password", severity: "warning", ci: true, filter_assignment: false },
    SecretPattern { pattern: r#"(api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|passwd|password)['"]?[[:space:]]*(=>?|:)[[:space:]]*['"][A-Za-z0-9_./+=-]{8,}['"]"#, label: "hardcoded credential assignment", severity: "warning", ci: true, filter_assignment: true },
];

/// File types scanned for secrets — source + config where credentials get hardcoded.
/// `.env*` is deliberately NOT included: an env file is the CORRECT home for a secret (and
/// DockPanel's nginx blocks dotfiles from being served), so flagging one would be pure noise.
const SECRET_INCLUDE_GLOBS: &[&str] = &[
    "*.php", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.py", "*.rb",
    "*.go", "*.java", "*.cs", "*.yml", "*.yaml", "*.json", "*.xml", "*.ini",
    "*.conf", "*.properties", "*.sh", "*.inc", "*.pem", "*.key",
];

/// Additional directories skipped only when scanning for hardcoded secrets — third-party
/// dependencies, build output, caches, translations, test fixtures, docs, and framework
/// bundles. Combined with [`MALWARE_EXCLUDE_DIRS`] (VCS metadata) at scan time.
const SECRET_EXCLUDE_DIRS: &[&str] = &[
    "node_modules", "vendor", "bower_components",
    "cache", ".cache", "dist", "build",
    "storage", "logs", "translations", "lang", "locales", "locale", "i18n",
    "tests", "test", "__tests__", "spec", "fixtures", "mocks", "stubs",
    ".next", ".nuxt", ".svelte-kit", "__pycache__", ".venv", "venv",
    "migrations", "bundles", "docs",
];

/// Individual files skipped — machine-generated lockfiles, minified bundles, test files,
/// type definitions, source maps, and Symfony/framework translation catalogs.
const SECRET_EXCLUDE_FILES: &[&str] = &[
    "package-lock.json", "yarn.lock", "composer.lock", "*.min.js", "*.min.css",
    "*.test.*", "*.spec.*", "*.d.ts", "*.map",
    "messages.*.yml", "messages.*.yaml", "validators.*.yml", "validators.*.yaml",
];

/// Run a full security scan: file integrity, malware, ports, SSL, container vulns, security
/// headers, and hardcoded webroot secrets.
pub async fn run_full_scan() -> ScanResult {
    let (integrity, malware, ports, ssl, container_vulns, headers, secrets) = tokio::join!(
        scan_file_integrity(),
        scan_malware(),
        scan_open_ports(),
        scan_ssl_expiry(),
        scan_container_vulnerabilities(),
        scan_security_headers(),
        scan_secrets(),
    );

    let mut findings = Vec::new();
    findings.extend(malware);
    findings.extend(ports);
    findings.extend(ssl);
    findings.extend(container_vulns);
    findings.extend(headers);
    findings.extend(secrets);

    ScanResult {
        findings,
        file_hashes: integrity,
    }
}

/// Compute SHA-256 hashes of critical system files.
async fn scan_file_integrity() -> Vec<FileHash> {
    let mut hashes = Vec::new();

    for path in INTEGRITY_FILES {
        match tokio::fs::metadata(path).await {
            Ok(meta) => {
                if let Ok(contents) = tokio::fs::read(path).await {
                    let mut hasher = sha2::Sha256::new();
                    hasher.update(&contents);
                    let hash = hex::encode(hasher.finalize());
                    hashes.push(FileHash {
                        path: path.to_string(),
                        hash,
                        size: meta.len(),
                    });
                }
            }
            Err(_) => {} // File doesn't exist, skip
        }
    }

    hashes
}

/// Scan web directories for malware patterns and suspicious files.
async fn scan_malware() -> Vec<Finding> {
    scan_malware_in(&["/var/www", "/etc/dockpanel/sites"]).await
}

/// Core of [`scan_malware`], parameterized on roots so unit tests can exercise real
/// `find`/`grep` behavior against fixture trees.
async fn scan_malware_in(roots: &[&str]) -> Vec<Finding> {
    let mut findings = Vec::new();

    for root in roots {
        if !Path::new(root).is_dir() {
            continue;
        }

        // Scan site directories for suspicious filenames, pruning only VCS metadata dirs.
        let mut find_cmd = safe_command("find");
        find_cmd.args([*root, "-maxdepth", "5", "-type", "d", "("]);
        for (i, dir) in MALWARE_EXCLUDE_DIRS.iter().enumerate() {
            if i > 0 {
                find_cmd.arg("-o");
            }
            find_cmd.args(["-name", dir]);
        }
        find_cmd.args([
            ")", "-prune", "-o", "-type", "f", "-name", "*.php", "-print",
        ]);
        find_cmd.kill_on_drop(true);

        if let Ok(Ok(out)) =
            tokio::time::timeout(std::time::Duration::from_secs(60), find_cmd.output()).await
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let filename = line.rsplit('/').next().unwrap_or("");

                // Check suspicious filenames
                if SUSPICIOUS_FILES.contains(&filename) {
                    findings.push(Finding {
                        check_type: "malware".into(),
                        severity: "critical".into(),
                        title: format!("Suspicious file: {filename}"),
                        description: format!("Known web shell filename detected at {line}"),
                        file_path: Some(line.to_string()),
                        remediation: Some("Inspect and remove this file immediately".into()),
                    });
                }
            }
        }

        // Scan for malware patterns with grep
        for (pattern, desc) in MALWARE_PATTERNS {
            let mut grep_cmd = safe_command("grep");
            grep_cmd.args(["-rlE", "--include=*.php"]);
            grep_cmd.kill_on_drop(true);
            for exc in MALWARE_EXCLUDE_DIRS {
                grep_cmd.arg(format!("--exclude-dir={exc}"));
            }
            grep_cmd.arg("-e").arg(pattern).arg(root);

            if let Ok(Ok(out)) =
                tokio::time::timeout(std::time::Duration::from_secs(30), grep_cmd.output()).await
            {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for file in stdout.lines().take(10) {
                    // Limit to 10 matches per pattern
                    if !file.is_empty() {
                        findings.push(Finding {
                            check_type: "malware".into(),
                            severity: "critical".into(),
                            title: desc.to_string(),
                            description: format!("Malware pattern found in {file}"),
                            file_path: Some(file.to_string()),
                            remediation: Some("Review this file for malicious code".into()),
                        });
                    }
                }
            }
        }
    }

    findings
}

async fn is_systemd_service_active(unit: &str) -> bool {
    let mut cmd = safe_command("systemctl");
    cmd.args(["is-active", "--quiet", unit]);
    cmd.kill_on_drop(true);
    tokio::time::timeout(std::time::Duration::from_secs(5), cmd.status())
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|s| s.success())
        .unwrap_or(false)
}

async fn any_service_active(units: &[&str]) -> bool {
    for unit in units {
        if is_systemd_service_active(unit).await {
            return true;
        }
    }
    false
}

/// Build the set of expected listening TCP ports for this host based on DockPanel's
/// base services, configured SSH port, and active mail/DNS daemons.
///
/// Port `9090` is deliberately EXCLUDED (s305 invariant): 9090 was dropped with the
/// loopback command-forwarding listener that bound it. Anything answering on 9090 now is
/// genuinely not ours and gets the warning it should.
fn build_expected_ports(
    ssh_port: u16,
    postfix_active: bool,
    dovecot_active: bool,
    dns_active: bool,
) -> HashSet<u16> {
    let mut expected: HashSet<u16> = [22, 80, 443, 3080, 5432, 5450].into_iter().collect();
    if ssh_port != 0 {
        expected.insert(ssh_port);
    }
    if postfix_active {
        expected.extend([25, 465, 587]);
    }
    if dovecot_active {
        expected.extend([110, 143, 993, 995, 4190]);
    }
    if dns_active {
        expected.insert(53);
    }
    expected
}

/// Parse `ss -tlnp` output and flag unexpected public listening ports.
fn parse_ss_open_ports(
    stdout: &str,
    expected_ports: &HashSet<u16>,
    fw: super::firewall::Firewall,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen_ports = HashSet::new();

    for line in stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }

        // Local address is at index 3: *:port, 0.0.0.0:port, [::]:port, 127.0.0.1:port
        let local_addr = parts[3];
        let port_str = local_addr.rsplit(':').next().unwrap_or("");
        let port: u16 = match port_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        // Skip expected and ephemeral ports first.
        if expected_ports.contains(&port) || port >= 32768 {
            continue;
        }

        // Skip loopback-only listeners (127.x / [::1] / ::1:) BEFORE recording in
        // `seen_ports`, so a loopback binding on the same port cannot hide a public one.
        if local_addr.starts_with("127.")
            || local_addr.starts_with("[::1]")
            || local_addr.starts_with("::1:")
        {
            continue;
        }

        // Skip Docker-managed ports BEFORE recording in `seen_ports` for the same reason.
        let process = parts.last().unwrap_or(&"");
        if process.contains("docker-proxy") || process.contains("containerd") {
            continue;
        }

        if !seen_ports.insert(port) {
            continue;
        }

        findings.push(Finding {
            check_type: "open_port".into(),
            severity: "warning".into(),
            title: format!("Unexpected open port: {port}"),
            description: format!("Port {port} is listening ({process})"),
            file_path: None,
            remediation: Some(super::firewall::deny_port_hint(port, fw)),
        });
    }

    findings
}

/// Scan open ports and flag unexpected services.
async fn scan_open_ports() -> Vec<Finding> {
    let mut ss_cmd = safe_command("ss");
    ss_cmd.args(["-tlnp"]);
    ss_cmd.kill_on_drop(true);

    let (ssh_cfg, postfix_active, dovecot_active, dns_active, fw, ss_result) = tokio::join!(
        super::security::parse_ssh_config(),
        is_systemd_service_active("postfix"),
        is_systemd_service_active("dovecot"),
        any_service_active(&["pdns", "named", "bind9", "unbound", "dnsmasq"]),
        super::firewall::detect(),
        tokio::time::timeout(std::time::Duration::from_secs(10), ss_cmd.output()),
    );

    let output = match ss_result {
        Ok(Ok(o)) => o,
        _ => return Vec::new(),
    };

    let expected_ports =
        build_expected_ports(ssh_cfg.0, postfix_active, dovecot_active, dns_active);
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ss_open_ports(&stdout, &expected_ports, fw)
}

/// Check SSL certificates for approaching expiry.
async fn scan_ssl_expiry() -> Vec<Finding> {
    let mut findings = Vec::new();

    let ssl_dir = "/etc/dockpanel/ssl";
    let mut entries = match tokio::fs::read_dir(ssl_dir).await {
        Ok(e) => e,
        Err(_) => return findings,
    };

    while let Ok(Some(entry)) = entries.next_entry().await {
        let ft = match entry.file_type().await {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if !ft.is_dir() {
            continue;
        }

        let domain = entry.file_name().to_string_lossy().to_string();
        let cert_path = format!("{ssl_dir}/{domain}/fullchain.pem");

        // Use openssl to check expiry
        let output = match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            safe_command("openssl")
                .args(["x509", "-enddate", "-noout", "-in", &cert_path])
                .output(),
        )
        .await
        {
            Ok(Ok(o)) if o.status.success() => o,
            _ => continue,
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        // Output format: notAfter=Mar 15 12:00:00 2026 GMT
        let date_str = match stdout.trim().strip_prefix("notAfter=") {
            Some(d) => d,
            None => continue,
        };

        // Parse expiry date and check if within 30 days
        let check_output = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            safe_command("openssl")
                .args([
                    "x509", "-checkend", "2592000", // 30 days in seconds
                    "-noout", "-in", &cert_path,
                ])
                .output(),
        )
        .await
        {
            Ok(Ok(o)) => o,
            _ => continue,
        };

        if !check_output.status.success() {
            // Certificate will expire within 30 days
            let check_7d = match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                safe_command("openssl")
                    .args([
                        "x509", "-checkend", "604800", // 7 days
                        "-noout", "-in", &cert_path,
                    ])
                    .output(),
            )
            .await
            {
                Ok(Ok(o)) => o,
                _ => continue,
            };

            let severity = if !check_7d.status.success() {
                "critical"
            } else {
                "warning"
            };

            findings.push(Finding {
                check_type: "ssl_expiry".into(),
                severity: severity.into(),
                title: format!("SSL certificate expiring: {domain}"),
                description: format!("Certificate expires {date_str}"),
                file_path: Some(cert_path),
                remediation: Some("Renew the SSL certificate from the panel".into()),
            });
        }
    }

    findings
}

/// Scan Docker images for known vulnerabilities.
/// Tries `grype` first (if installed), falls back to `docker scout` (if available).
async fn scan_container_vulnerabilities() -> Vec<Finding> {
    let docker = match bollard::Docker::connect_with_local_defaults() {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };

    // List DockPanel-managed containers
    let containers = docker
        .list_containers(Some(bollard::container::ListContainersOptions::<String> {
            all: false,
            filters: {
                let mut f = HashMap::new();
                f.insert(
                    "label".to_string(),
                    vec!["dockpanel.managed=true".to_string()],
                );
                f
            },
            ..Default::default()
        }))
        .await
        .unwrap_or_default();

    let mut findings = Vec::new();
    let mut scanned_images = std::collections::HashSet::new();

    for container in &containers {
        let image = match &container.image {
            Some(img) => img.clone(),
            None => continue,
        };

        if scanned_images.contains(&image) {
            continue;
        }
        scanned_images.insert(image.clone());

        // Try grype first
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            safe_command("grype")
                .args([&image, "-o", "json", "--only-fixed"])
                .output(),
        )
        .await;

        match result {
            Ok(Ok(output)) if output.status.success() => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Ok(report) = serde_json::from_str::<serde_json::Value>(&stdout) {
                    if let Some(matches) = report.get("matches").and_then(|m| m.as_array()) {
                        let critical = matches
                            .iter()
                            .filter(|m| {
                                m.get("vulnerability")
                                    .and_then(|v| v.get("severity"))
                                    .and_then(|s| s.as_str())
                                    == Some("Critical")
                            })
                            .count();
                        let high = matches
                            .iter()
                            .filter(|m| {
                                m.get("vulnerability")
                                    .and_then(|v| v.get("severity"))
                                    .and_then(|s| s.as_str())
                                    == Some("High")
                            })
                            .count();
                        let total = matches.len();

                        if critical > 0 || high > 0 {
                            findings.push(Finding {
                                check_type: "container_vuln".to_string(),
                                severity: if critical > 0 {
                                    "critical"
                                } else {
                                    "warning"
                                }
                                .to_string(),
                                title: format!(
                                    "Image {}: {} vulnerabilities ({} critical, {} high)",
                                    image, total, critical, high
                                ),
                                description: format!(
                                    "{total} known vulnerabilities with fixes available"
                                ),
                                file_path: Some(image.clone()),
                                remediation: Some(
                                    "Update the base image to the latest version and rebuild"
                                        .to_string(),
                                ),
                            });
                        }
                    }
                }
                continue; // grype worked, skip docker scout
            }
            _ => {} // grype not available or failed, try docker scout
        }

        // Fallback: docker scout (simpler output)
        let scout_result = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            safe_command("docker")
                .args(["scout", "quickview", &image])
                .output(),
        )
        .await;

        if let Ok(Ok(output)) = scout_result {
            let stdout = String::from_utf8_lossy(&output.stdout);
            // Parse "X critical, Y high, Z medium" from output
            let has_critical = stdout.contains("critical") && !stdout.contains("0C");
            let has_high = stdout.contains("high") && !stdout.contains("0H");

            if has_critical || has_high {
                findings.push(Finding {
                    check_type: "container_vuln".to_string(),
                    severity: if has_critical {
                        "critical"
                    } else {
                        "warning"
                    }
                    .to_string(),
                    title: format!("Image {} has known vulnerabilities", image),
                    description: stdout
                        .lines()
                        .find(|l| l.contains("critical") || l.contains("high"))
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                    file_path: Some(image.clone()),
                    remediation: Some("Update the base image and rebuild".to_string()),
                });
            }
        }
    }

    findings
}

/// Strip an unquoted `# ...` comment from a single nginx config line.
fn strip_nginx_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_single || in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Non-site nginx config filenames skipped by the security-header scanner.
fn is_skipped_nginx_config(filename: &str) -> bool {
    !filename.ends_with(".conf")
        || filename == "dockpanel.dev.conf"
        || filename == "php-fpm.conf"
        || filename == "default.conf"
        || filename.starts_with("00-")
}

/// Evaluate one nginx config file for missing security headers.
///
/// Skips non-site configs (`00-*.conf`, `default.conf`, `php-fpm.conf`, `dockpanel.dev.conf`),
/// configs without an active `server {` block, reject/catch-all/disabled stubs, and
/// redirect/ACME-only vhosts. Requires `Strict-Transport-Security` only when an active
/// `listen` directive carries the `ssl` token.
fn check_nginx_config_headers(filename: &str, path: &Path, content: &str) -> Vec<Finding> {
    if is_skipped_nginx_config(filename) {
        return Vec::new();
    }

    let active_lines: Vec<&str> = content
        .lines()
        .map(|l| strip_nginx_comment(l).trim())
        .filter(|l| !l.is_empty())
        .collect();

    if active_lines.is_empty() {
        return Vec::new();
    }

    let mut has_server_block = false;
    let mut has_ssl = false;
    let mut has_serving = false;
    let mut has_return_444 = false;
    let mut has_return_503 = false;
    let mut has_ssl_reject_handshake = false;
    let mut has_redirect = false;
    let mut has_acme_location = false;

    let mut depth: usize = 0;
    let mut acme_depth: Option<usize> = None;
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for line in &active_lines {
        if !current.is_empty() {
            current.push(' ');
        }
        for ch in line.chars() {
            if escaped {
                current.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' && (in_single || in_double) {
                current.push(ch);
                escaped = true;
                continue;
            }
            if ch == '\'' && !in_double {
                in_single = !in_single;
                current.push(ch);
                continue;
            }
            if ch == '"' && !in_single {
                in_double = !in_double;
                current.push(ch);
                continue;
            }
            if !in_single && !in_double && matches!(ch, '{' | '}' | ';') {
                let stmt = current.trim();
                match ch {
                    '{' => {
                        let mut tokens = stmt.split_whitespace();
                        if let Some(first) = tokens.next() {
                            if first == "server" && tokens.next().is_none() {
                                has_server_block = true;
                            } else if first == "location"
                                && stmt.contains("/.well-known/acme-challenge")
                            {
                                has_acme_location = true;
                                if acme_depth.is_none() {
                                    acme_depth = Some(depth + 1);
                                }
                            }
                        }
                        depth += 1;
                    }
                    ';' => {
                        let mut tokens = stmt.split_whitespace();
                        if let Some(first) = tokens.next() {
                            match first {
                                "listen" => {
                                    if tokens.any(|t| t == "ssl") {
                                        has_ssl = true;
                                    }
                                }
                                "proxy_pass" | "fastcgi_pass" | "uwsgi_pass" | "try_files" => {
                                    has_serving = true;
                                }
                                "alias" => {
                                    if acme_depth.is_none() {
                                        has_serving = true;
                                    }
                                }
                                "root" => {
                                    if acme_depth.is_none() {
                                        let arg = tokens.next().unwrap_or("").to_ascii_lowercase();
                                        let is_acme_root = arg.ends_with("/acme")
                                            || arg.contains("/acme/")
                                            || arg.contains("acme-challenge")
                                            || arg.contains("certbot");
                                        if !is_acme_root {
                                            has_serving = true;
                                        }
                                    }
                                }
                                "return" => match tokens.next() {
                                    Some("444") => has_return_444 = true,
                                    Some("503") => has_return_503 = true,
                                    Some("301" | "302") => has_redirect = true,
                                    _ => {}
                                },
                                "ssl_reject_handshake"
                                    if tokens
                                        .next()
                                        .is_some_and(|v| v.eq_ignore_ascii_case("on")) =>
                                {
                                    has_ssl_reject_handshake = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if acme_depth.is_some_and(|d| depth < d) {
                            acme_depth = None;
                        }
                    }
                    _ => {}
                }
                current.clear();
            } else {
                current.push(ch);
            }
        }
    }

    if !has_server_block {
        return Vec::new();
    }

    if !has_serving
        && (has_return_444
            || has_ssl_reject_handshake
            || has_return_503
            || has_redirect
            || has_acme_location)
    {
        return Vec::new();
    }

    let required_headers: &[(&str, &str)] = &[
        (
            "Strict-Transport-Security",
            "HSTS protects against protocol downgrade attacks",
        ),
        (
            "X-Content-Type-Options",
            "Prevents MIME-type sniffing",
        ),
        (
            "X-Frame-Options",
            "Prevents clickjacking attacks",
        ),
        (
            "Content-Security-Policy",
            "Prevents XSS and data injection attacks",
        ),
    ];

    let domain = filename.trim_end_matches(".conf");
    let active_lower = active_lines.join("\n").to_ascii_lowercase();
    let mut findings = Vec::new();

    for (header, description) in required_headers {
        if *header == "Strict-Transport-Security" && !has_ssl {
            continue;
        }
        if !active_lower.contains(&header.to_ascii_lowercase()) {
            findings.push(Finding {
                check_type: "security_headers".to_string(),
                severity: "info".to_string(),
                title: format!("Missing {} header on {}", header, domain),
                description: description.to_string(),
                file_path: Some(path.to_string_lossy().to_string()),
                remediation: Some(format!(
                    "Add 'add_header {} \"...\" always;' to the nginx config",
                    header
                )),
            });
        }
    }

    findings
}

/// Core of [`scan_security_headers`], parameterized on the sites directory for unit testing.
async fn scan_security_headers_in(dir: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();

    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(e) => e,
        Err(_) => return findings,
    };

    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        if tokio::fs::metadata(&path)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(true)
        {
            continue;
        }
        let filename = path.file_name().and_then(|f| f.to_str()).unwrap_or("");
        if is_skipped_nginx_config(filename) {
            continue;
        }

        let content = tokio::fs::read_to_string(&path).await.unwrap_or_default();
        findings.extend(check_nginx_config_headers(filename, &path, &content));
    }

    findings
}

/// Check security headers on nginx-served sites.
async fn scan_security_headers() -> Vec<Finding> {
    scan_security_headers_in(Path::new(super::nginx::sites_dir())).await
}

/// Scan every site's webroot for hardcoded secrets (API keys, tokens, private keys,
/// credentials) that belong in an environment variable instead. Findings surface in the
/// existing Security tab; the offending secret VALUE is never recorded (see [`SecretPattern`]).
async fn scan_secrets() -> Vec<Finding> {
    scan_secrets_in(&["/var/www"]).await
}

/// Core of [`scan_secrets`], parameterized on the roots so it is unit-testable against a
/// fixture directory. Runs one bounded `grep` per pattern; `-r` (not `-R`) means grep does
/// NOT descend into symlinked directories, so a tenant-planted symlink cannot redirect the
/// scan outside its webroot (cf. the s247 sandbox-escape class).
async fn scan_secrets_in(roots: &[&str]) -> Vec<Finding> {
    let mut findings = Vec::new();

    for root in roots {
        if !Path::new(root).is_dir() {
            continue;
        }

        for pat in SECRET_PATTERNS {
            let mut cmd = safe_command("grep");
            // `-m 1` for high-precision vendor signatures; `-m 10` for the generic credential
            // assignment heuristic so early comments/placeholders in a file don't mask a real
            // secret later in the same file, while still bounding grep's buffered stdout.
            // `kill_on_drop`: kill a timed-out grep when the future is dropped, since
            // `safe_command` sets none (Lesson #76 — no orphaned child on timeout).
            let max_per_file = if pat.filter_assignment { "10" } else { "1" };
            cmd.args(["-rnE", "-m", max_per_file]);
            cmd.kill_on_drop(true);
            if pat.ci {
                cmd.arg("-i");
            }
            for inc in SECRET_INCLUDE_GLOBS {
                cmd.arg(format!("--include={inc}"));
            }
            for exc in MALWARE_EXCLUDE_DIRS
                .iter()
                .chain(SECRET_EXCLUDE_DIRS.iter())
            {
                cmd.arg(format!("--exclude-dir={exc}"));
            }
            for exf in SECRET_EXCLUDE_FILES {
                cmd.arg(format!("--exclude={exf}"));
            }
            // `-e` marks the pattern explicitly so a leading `-` (the PEM header) is never
            // mistaken for a grep flag.
            cmd.arg("-e").arg(pat.pattern).arg(root);

            let output = match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                cmd.output(),
            )
            .await
            {
                Ok(Ok(o)) => o,
                _ => continue, // timed out, grep missing, or spawn failure — skip this pattern
            };

            // grep exits 1 on "no matches" (empty stdout) and 2 on error; both yield nothing
            // to parse. Matched line content is inspected ONLY in memory for false-positive
            // filtering and is NEVER copied into a Finding.
            let stdout = String::from_utf8_lossy(&output.stdout);
            let raw_cap = if pat.filter_assignment { 500 } else { 50 };
            let mut seen_files: HashSet<String> = HashSet::new();
            for line in stdout.lines().take(raw_cap) {
                if seen_files.len() >= 50 {
                    break;
                }
                if let Some((file, lineno, content)) = parse_grep_line(line) {
                    if pat.filter_assignment && !is_likely_credential_assignment(content) {
                        continue;
                    }
                    if !seen_files.insert(file.clone()) {
                        continue;
                    }
                    findings.push(Finding {
                        check_type: "secret_leak".into(),
                        severity: pat.severity.into(),
                        title: format!("Exposed secret: {}", pat.label),
                        description: format!(
                            "A {} was found in {file} at line {lineno}. \
                             The secret value itself is intentionally not recorded by the scanner.",
                            pat.label
                        ),
                        file_path: Some(file),
                        remediation: Some(
                            "Move the secret out of the webroot into an environment variable \
                             (a .env file is not served by DockPanel's nginx) and rotate the \
                             exposed credential."
                                .into(),
                        ),
                    });
                }
            }
        }
    }

    findings
}

/// Parse one `grep -rn` output line (`<path>:<lineno>:<content>`) into `(path, lineno, content)`.
/// Splits at the first `:<digits>:` separator; returns None if the line has none.
/// An overflowing line number saturates to `u32::MAX` rather than skipping forward into CONTENT
/// (the redaction-leak fix). Callers MUST NEVER copy `content` into a [`Finding`].
fn parse_grep_line(line: &str) -> Option<(String, u32, &str)> {
    let mut search_from = 0;
    while let Some(rel) = line[search_from..].find(':') {
        let colon = search_from + rel;
        let after = &line[colon + 1..];
        let digit_len = after.chars().take_while(|c| c.is_ascii_digit()).count();
        if digit_len > 0 && after[digit_len..].starts_with(':') {
            // This IS grep's `PATH:LINENO:` separator (the leftmost `:<digits>:` boundary is
            // always at or before the true separator, so `line[..colon]` is always a prefix of
            // the path — never CONTENT). COMMIT to it and stop: never continue scanning past a
            // real separator, or a `:<digits>:` inside CONTENT could pull the matched secret
            // into the returned path.
            let lineno = after[..digit_len].parse::<u32>().unwrap_or(u32::MAX);
            let content = &after[digit_len + 1..];
            return Some((line[..colon].to_string(), lineno, content));
        }
        search_from = colon + 1;
    }
    None
}

/// Parse one `grep -rn` output line (`<path>:<lineno>:<content>`) into `(path, lineno)`,
/// DISCARDING the content so a matched secret value can never propagate into a Finding.
#[allow(dead_code)]
fn parse_grep_match(line: &str) -> Option<(String, u32)> {
    parse_grep_line(line).map(|(path, lineno, _)| (path, lineno))
}

const CREDENTIAL_KEY_TOKENS: &[&str] = &[
    "api_key",
    "api-key",
    "apikey",
    "api_secret",
    "api-secret",
    "apisecret",
    "secret_key",
    "secret-key",
    "secretkey",
    "access_token",
    "access-token",
    "accesstoken",
    "auth_token",
    "auth-token",
    "authtoken",
    "client_secret",
    "client-secret",
    "clientsecret",
    "passwd",
    "password",
];

const PLACEHOLDER_TOKENS: &[&str] = &[
    "password",
    "passwort",
    "encrypted",
    "hashed",
    "confirmed",
    "required",
    "nullable",
    "argon2id",
    "plaintext",
    "needstochange",
    "superneedstochange",
    "changeme",
    "placeholder",
    "current-password",
    "new-password",
    "your_",
    "example",
    "dummy",
    "fake",
    "xxx",
];

fn is_php_enum_case(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("case ") else {
        return false;
    };
    let rest = rest.trim_start();
    let ident_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if ident_len == 0 {
        return false;
    }
    let after_ident = rest[ident_len..].trim_start();
    after_ident.starts_with('=') && !after_ident.starts_with("=>") && !after_ident.starts_with("==")
}

fn is_likely_secret_value(val: &str) -> bool {
    if val.len() < 8 {
        return false;
    }
    if val.starts_with('/') || val.starts_with("./") || val.starts_with("../") {
        return false;
    }
    let mut chars = val.chars();
    if let Some(first) = chars.next()
        && chars.all(|c| c == first)
    {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    if PLACEHOLDER_TOKENS.iter().any(|tok| lower.contains(tok)) {
        return false;
    }
    // Reject pure alphabetic/kebab/snake/dot identifiers with no digits or secret symbols.
    if val
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-' | b'.'))
    {
        return false;
    }
    true
}

/// Pure-Rust false-positive filter for the generic `"hardcoded credential assignment"` pattern.
/// Rejects comments, PHP enum cases, filesystem paths, single-character repeats, known
/// labels/casts/placeholders, and pure alphabetic/kebab/snake/dot identifiers, while keeping
/// real hardcoded credentials flagged.
fn is_likely_credential_assignment(content: &str) -> bool {
    let trimmed = content.trim_start();
    if trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with('*')
        || trimmed.starts_with("/*")
        || trimmed.starts_with("--")
        || trimmed.starts_with("<!--")
    {
        return false;
    }
    if is_php_enum_case(trimmed) {
        return false;
    }

    // ASCII-only lowercasing preserves byte indices 1:1 with `content`.
    let lower = content.to_ascii_lowercase();
    for token in CREDENTIAL_KEY_TOKENS {
        for (pos, _) in lower.match_indices(token) {
            let mut rest = &content[pos + token.len()..];
            if let Some(stripped) = rest.strip_prefix('\'').or_else(|| rest.strip_prefix('"')) {
                rest = stripped;
            }
            rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
            let Some(after_op) = rest
                .strip_prefix("=>")
                .or_else(|| rest.strip_prefix('='))
                .or_else(|| rest.strip_prefix(':'))
            else {
                continue;
            };
            let after_ws = after_op.trim_start_matches(|c: char| c.is_ascii_whitespace());
            let Some(after_open_quote) = after_ws
                .strip_prefix('\'')
                .or_else(|| after_ws.strip_prefix('"'))
            else {
                continue;
            };
            let val_len = after_open_quote
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'.' | b'/' | b'+' | b'=' | b'-')
                })
                .count();
            if val_len < 8 {
                continue;
            }
            let after_val = &after_open_quote[val_len..];
            if !(after_val.starts_with('\'') || after_val.starts_with('"')) {
                continue;
            }
            let val = &after_open_quote[..val_len];
            if is_likely_secret_value(val) {
                return true;
            }
        }
    }

    false
}

#[cfg(test)]
mod secret_scan_tests {
    use super::*;

    #[test]
    fn parse_grep_match_extracts_path_and_line() {
        assert_eq!(
            parse_grep_match("/var/www/a.php:42:$key = \"AKIA...\";"),
            Some(("/var/www/a.php".to_string(), 42))
        );
        // Content after the line number may itself contain colons — still parsed correctly.
        assert_eq!(
            parse_grep_match("/var/www/b.js:7:const u = \"redis://x:y@h\";"),
            Some(("/var/www/b.js".to_string(), 7))
        );
        // No `:<digits>:` separator anywhere.
        assert_eq!(parse_grep_match("no separator here"), None);
        assert_eq!(parse_grep_match("/path/no/lineno:notdigits:x"), None);
        // REDACTION REGRESSION: an overflowing line number (>u32::MAX, i.e. a >4GB file) must
        // NOT make the parser skip the true separator and walk into CONTENT — that would pull
        // the matched secret into the returned "path". It must saturate and stop.
        let overflow =
            parse_grep_match("/var/www/a.php:4294967296:$k=\"AKIA1234567890ABCDEF\":1:x");
        assert_eq!(overflow, Some(("/var/www/a.php".to_string(), u32::MAX)));
        assert!(
            !overflow.unwrap().0.contains("AKIA"),
            "a secret value must never appear in the parsed path"
        );
        // A colon INSIDE the path is handled — the separator is the first `:<digits>:`.
        assert_eq!(
            parse_grep_match("/var/www/od:d.php:12:secret"),
            Some(("/var/www/od:d.php".to_string(), 12))
        );
    }

    /// `$_name` is an ordinary PHP variable name (PHPUnit, sebastian/type); only
    /// the superglobals carry what a visitor sent.
    #[tokio::test]
    async fn malware_scan_tells_superglobals_from_underscore_variables() {
        let site = format!("/tmp/dockpanel-maltest-{}", uuid::Uuid::new_v4());
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(
            format!("{site}/clean.php"),
            "<?php\n\
             assert($_type instanceof ReflectionNamedType);\n\
             assert($_timeout > 0);\n\
             curl_exec($_curl);\n\
             system($_command);\n\
             eval($_POSTFIX_template);\n",
        )
        .unwrap();
        let hostile = [
            ("assert.php", "<?php assert($_GET['x']);"),
            ("exec.php", "<?php exec($_REQUEST['c']);"),
            ("eval.php", "<?php eval($_SERVER['HTTP_X']);"),
            ("bare.php", "<?php passthru($_COOKIE);"),
            ("session.php", "<?php shell_exec($_SESSION['c']);"),
        ];
        for (name, body) in hostile {
            std::fs::write(format!("{site}/{name}"), body).unwrap();
        }

        let findings = scan_malware_in(&[site.as_str()]).await;
        std::fs::remove_dir_all(&site).ok();

        let flagged = |name: &str| {
            findings.iter().any(|f| f.file_path.as_deref().is_some_and(|p| p.ends_with(name)))
        };
        assert!(!flagged("clean.php"), "an underscore variable is not user input");
        for (name, _) in hostile {
            assert!(flagged(name), "{name} must be flagged");
        }
    }

    #[tokio::test]
    async fn scan_secrets_flags_and_redacts() {
        // Secret VALUES planted in the fixture — every one must be ABSENT from the findings.
        const AWS_ID: &str = "AKIA1234567890ABCDEF";
        const PW_VAL: &str = "Sup3rSecretValue123";

        let base = format!("/tmp/dockpanel-sectest-{}", uuid::Uuid::new_v4());
        let site = format!("{base}/site");
        let node_modules = format!("{site}/node_modules/pkg");
        std::fs::create_dir_all(&node_modules).unwrap();

        // The one file that should produce findings.
        std::fs::write(
            format!("{site}/app.php"),
            format!(
                "<?php\n\
                 $aws = \"{AWS_ID}\";\n\
                 $config = ['password' => '{PW_VAL}'];\n\
                 $dsn = \"mysql://appuser:{PW_VAL}@db.example.com/app\";\n\
                 // -----BEGIN RSA PRIVATE KEY-----\n"
            ),
        )
        .unwrap();
        // A .env file is the CORRECT home for a secret — must NOT be scanned.
        std::fs::write(format!("{site}/.env"), format!("AWS_KEY={AWS_ID}\n")).unwrap();
        // Third-party code under node_modules — must be skipped by --exclude-dir.
        std::fs::write(format!("{node_modules}/evil.php"), format!("<?php $k=\"{AWS_ID}\";")).unwrap();

        let findings = scan_secrets_in(&[site.as_str()]).await;
        std::fs::remove_dir_all(&base).ok();

        // Every finding is a secret_leak pointing only into app.php.
        assert!(!findings.is_empty(), "expected secret findings, got none");
        assert!(findings.iter().all(|f| f.check_type == "secret_leak"));
        assert!(
            findings.iter().all(|f| f.file_path.as_deref().is_some_and(|p| p.ends_with("app.php"))),
            ".env and node_modules must not be scanned"
        );

        // The four distinct signatures in app.php were all detected.
        let labels: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        for expect in [
            "AWS access key ID",
            "hardcoded credential assignment",
            "database URI with embedded password",
            "private key (PEM)",
        ] {
            assert!(labels.iter().any(|l| l.contains(expect)), "missing finding: {expect}");
        }

        // REDACTION INVARIANT: no secret value appears anywhere in any finding.
        for f in &findings {
            assert!(!f.title.contains(AWS_ID) && !f.title.contains(PW_VAL));
            assert!(!f.description.contains(AWS_ID) && !f.description.contains(PW_VAL));
            let fp = f.file_path.clone().unwrap_or_default();
            assert!(!fp.contains(AWS_ID) && !fp.contains(PW_VAL));
        }
    }

    #[test]
    fn credential_assignment_filter_rejects_false_positives_and_keeps_real_secrets() {
        let false_positives = [
            "// $password = 'Sup3rSecretValue123';",
            "   # api_key = 'Sup3rSecretValue123'",
            " * password: 'Sup3rSecretValue123'",
            "/* auth_token = 'Sup3rSecretValue123' */",
            "-- password = 'Sup3rSecretValue123'",
            "<!-- api_key = 'Sup3rSecretValue123' -->",
            "case PasswordReset = 'password_reset_123';",
            "$password = '/etc/secrets/db_v1.key';",
            "$password = './config/secret_1.php';",
            "$password = '../shared/secret_2.key';",
            "$password = 'aaaaaaaa';",
            "$password = '11111111';",
            "'password' => 'argon2id',",
            "'password' => 'hashed',",
            "'password' => 'encrypted',",
            "'password' => 'confirmed',",
            "'password' => 'required',",
            "'password' => 'nullable',",
            "'password' => 'plaintext',",
            "'password' => 'NeedsToChange',",
            "'password' => 'SuperNeedsToChange',",
            "'password' => 'changeme123',",
            "'password' => 'placeholder_123',", // gitleaks:allow (invented test fixture)
            "'password' => 'current-password',",
            "'password' => 'new-password',",
            "$api_key = 'your_api_key_1234';",
            "$api_key = 'example_token_99';",
            "$api_key = 'dummy_secret_42';", // gitleaks:allow (invented test fixture)
            "$api_key = 'fake_credential_7';",
            "$api_key = 'xxx_12345678';",
            "$password = 'Passwort_V2';",
            "$password = 'user_password_v2';",
            "$password = 'form.label.user_login';",
            "$api_key = 'some-kebab-identifier';",
            "$secret_key = 'pureAlphabeticIdent';",
        ];
        for line in false_positives {
            assert!(
                !is_likely_credential_assignment(line),
                "expected false positive to be rejected: {line}"
            );
        }

        let true_positives = [
            "$config = ['password' => 'Sup3rSecretValue123'];",
            "const api_key = \"prod_9f8a7b6c5d4e3f2a\";",
            "client_secret: \"dGhpcyBpcyBhIHNlY3JldA==\"",
            "auth-token = 'live9876543210xyz'", // gitleaks:allow (invented test fixture)
            "case 'x': $password = 'Sup3rSecretValue123';",
        ];
        for line in true_positives {
            assert!(
                is_likely_credential_assignment(line),
                "expected real credential to be flagged: {line}"
            );
        }
    }

    #[tokio::test]
    async fn scan_secrets_skips_noise_dirs_and_dedups_filtered_matches() {
        const REAL_SECRET: &str = "Pr0dCred_9f8a7b6c";
        const SECOND_SECRET: &str = "An0therCred_1a2b3c";

        let base = format!("/tmp/dockpanel-secfp-{}", uuid::Uuid::new_v4());
        let site = format!("{base}/site");
        std::fs::create_dir_all(format!("{site}/translations")).unwrap();
        std::fs::create_dir_all(format!("{site}/tests")).unwrap();
        std::fs::create_dir_all(format!("{site}/src")).unwrap();

        // Noise files & excluded dirs must be skipped.
        std::fs::write(
            format!("{site}/translations/messages.en.yaml"),
            format!("password: \"{REAL_SECRET}\"\n"),
        )
        .unwrap();
        std::fs::write(
            format!("{site}/tests/auth.php"),
            format!("<?php $password = '{REAL_SECRET}';\n"),
        )
        .unwrap();
        std::fs::write(
            format!("{site}/src/messages.de.yaml"),
            format!("password: \"{REAL_SECRET}\"\n"),
        )
        .unwrap();
        std::fs::write(
            format!("{site}/src/auth.spec.ts"),
            format!("const password = '{REAL_SECRET}';\n"),
        )
        .unwrap();

        // File with false positives on lines 1-3 and TWO real credentials on lines 4-5:
        // `-m 10` must reach line 4, and dedup must emit exactly ONE finding for the file.
        std::fs::write(
            format!("{site}/src/config.php"),
            format!(
                "<?php\n\
                 // password = 'Sup3rSecretValue123'\n\
                 $casts = ['password' => 'argon2id'];\n\
                 $label = ['password' => 'NeedsToChange'];\n\
                 $real1 = ['password' => '{REAL_SECRET}'];\n\
                 $real2 = ['api_key' => '{SECOND_SECRET}'];\n"
            ),
        )
        .unwrap();

        let findings = scan_secrets_in(&[site.as_str()]).await;
        std::fs::remove_dir_all(&base).ok();

        let cred_findings: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.title.contains("hardcoded credential assignment"))
            .collect();
        assert_eq!(
            cred_findings.len(),
            1,
            "expected exactly 1 deduped finding for src/config.php, got {}",
            cred_findings.len()
        );
        assert!(
            cred_findings[0]
                .file_path
                .as_deref()
                .is_some_and(|p| p.ends_with("src/config.php"))
        );
        for f in &findings {
            assert!(!f.title.contains(REAL_SECRET) && !f.description.contains(REAL_SECRET));
            assert!(!f.title.contains(SECOND_SECRET) && !f.description.contains(SECOND_SECRET));
        }
    }

    #[tokio::test]
    async fn scan_malware_scans_dependencies_fixes_preg_replace_and_catches_webshells() {
        let base = format!("/tmp/dockpanel-maltest-{}", uuid::Uuid::new_v4());
        let site = format!("{base}/site");
        std::fs::create_dir_all(format!("{site}/vendor/symfony/http-kernel/HttpCache")).unwrap();
        std::fs::create_dir_all(format!("{site}/node_modules/evil-pkg")).unwrap();
        std::fs::create_dir_all(format!("{site}/.git/hooks")).unwrap();
        std::fs::create_dir_all(format!("{site}/app/HttpCache")).unwrap();
        std::fs::create_dir_all(format!("{site}/storage")).unwrap();
        std::fs::create_dir_all(format!("{site}/cache")).unwrap();

        // Real Symfony Esi.php snippet: MUST NOT trigger in vendor/ or app/ (fixed preg_replace ERE).
        let esi_code = "<?php\n$content = preg_replace('#<esi\\:remove>.*?</esi\\:remove>#s', '', $content);\n";
        std::fs::write(
            format!("{site}/vendor/symfony/http-kernel/HttpCache/Esi.php"),
            esi_code,
        )
        .unwrap();
        std::fs::write(format!("{site}/app/HttpCache/Esi.php"), esi_code).unwrap();

        // Compromised Composer / npm dependency backdoors MUST STILL be flagged!
        std::fs::write(
            format!("{site}/vendor/symfony/shell.php"),
            "<?php eval($_POST['x']);\n",
        )
        .unwrap();
        std::fs::write(
            format!("{site}/node_modules/evil-pkg/backdoor.php"),
            "<?php system($_GET['c']);\n",
        )
        .unwrap();

        // VCS metadata (.git) IS pruned.
        std::fs::write(
            format!("{site}/.git/hooks/shell.php"),
            "<?php eval($_POST['x']);\n",
        )
        .unwrap();

        // Real preg_replace /e exploit MUST be flagged.
        std::fs::write(
            format!("{site}/app/exploit.php"),
            "<?php preg_replace('/.*/e', $_POST['x'], '');\n",
        )
        .unwrap();

        // Real eval($_POST...) MUST be flagged (verifies POSIX ERE fix).
        std::fs::write(
            format!("{site}/app/rce.php"),
            "<?php eval($_POST['cmd']);\n",
        )
        .unwrap();

        // Planted webshell inside storage/ and cache/ MUST STILL be flagged!
        std::fs::write(
            format!("{site}/storage/shell.php"),
            "<?php system($_GET['c']);\n",
        )
        .unwrap();
        std::fs::write(
            format!("{site}/cache/backdoor.php"),
            "<?php passthru($_REQUEST['c']);\n",
        )
        .unwrap();

        let findings = scan_malware_in(&[site.as_str(), "/nonexistent/dockpanel/path"]).await;
        std::fs::remove_dir_all(&base).ok();

        assert!(
            !findings.iter().any(|f| {
                f.file_path
                    .as_deref()
                    .is_some_and(|p| p.contains("Esi.php") || p.contains("/.git/"))
            }),
            "Symfony Esi.php and .git/ files must not be flagged"
        );
        assert!(
            findings.iter().any(|f| {
                f.file_path
                    .as_deref()
                    .is_some_and(|p| p.ends_with("vendor/symfony/shell.php"))
            }),
            "backdoor inside vendor/ must be flagged"
        );
        assert!(
            findings.iter().any(|f| {
                f.file_path
                    .as_deref()
                    .is_some_and(|p| p.ends_with("node_modules/evil-pkg/backdoor.php"))
            }),
            "backdoor inside node_modules/ must be flagged"
        );
        assert!(
            findings.iter().any(|f| {
                f.file_path
                    .as_deref()
                    .is_some_and(|p| p.ends_with("app/exploit.php"))
                    && f.title.contains("preg_replace")
            }),
            "real preg_replace /e exploit must be flagged"
        );
        assert!(
            findings.iter().any(|f| {
                f.file_path
                    .as_deref()
                    .is_some_and(|p| p.ends_with("app/rce.php"))
                    && f.title.contains("eval() with user input")
            }),
            "real eval($_POST) must be flagged"
        );
        assert!(
            findings.iter().any(|f| {
                f.file_path
                    .as_deref()
                    .is_some_and(|p| p.ends_with("storage/shell.php"))
            }),
            "webshell in storage/ must still be flagged"
        );
        assert!(
            findings.iter().any(|f| {
                f.file_path
                    .as_deref()
                    .is_some_and(|p| p.ends_with("cache/backdoor.php"))
            }),
            "webshell in cache/ must still be flagged"
        );
    }

    #[test]
    fn open_ports_parser_handles_expected_services_loopback_order_9090_and_firewall_hints() {
        use super::super::firewall::Firewall;

        let ss_output = "\
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      128    0.0.0.0:2222       0.0.0.0:*         users:((\"sshd\",pid=100,fd=3))
LISTEN 0      128    0.0.0.0:25         0.0.0.0:*         users:((\"master\",pid=101,fd=3))
LISTEN 0      128    0.0.0.0:587        0.0.0.0:*         users:((\"master\",pid=101,fd=4))
LISTEN 0      128    0.0.0.0:993        0.0.0.0:*         users:((\"dovecot\",pid=102,fd=3))
LISTEN 0      128    0.0.0.0:4190       0.0.0.0:*         users:((\"dovecot\",pid=102,fd=4))
LISTEN 0      128    0.0.0.0:53         0.0.0.0:*         users:((\"pdns_server\",pid=103,fd=3))
LISTEN 0      128    127.0.0.1:8080     0.0.0.0:*         users:((\"local\",pid=104,fd=3))
LISTEN 0      128    0.0.0.0:8080       0.0.0.0:*         users:((\"public\",pid=105,fd=3))
LISTEN 0      128    127.0.0.1:8081     0.0.0.0:*         users:((\"localonly\",pid=106,fd=3))
LISTEN 0      128    0.0.0.0:8082       0.0.0.0:*         users:((\"docker-proxy\",pid=107,fd=3))
LISTEN 0      128    [::]:8082          [::]:*            users:((\"rogue\",pid=108,fd=3))
LISTEN 0      128    0.0.0.0:9090       0.0.0.0:*         users:((\"prometheus\",pid=109,fd=3))
LISTEN 0      128    [::]:9090          [::]:*            users:((\"prometheus\",pid=109,fd=4))
";

        // All optional services active + custom SSH port 2222.
        let expected_all = build_expected_ports(2222, true, true, true);
        assert!(
            !expected_all.contains(&9090),
            "9090 must never be in expected_ports (s305)"
        );

        let fw_findings = parse_ss_open_ports(ss_output, &expected_all, Firewall::Firewalld);
        let titles: Vec<&str> = fw_findings.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "Unexpected open port: 8080",
                "Unexpected open port: 8082",
                "Unexpected open port: 9090",
            ],
            "loopback-before-public, docker-before-public, and 9090 must all be flagged once; mail/dns/ssh must be suppressed"
        );
        assert_eq!(
            fw_findings[2].remediation.as_deref(),
            Some(
                "If this port is not needed, close it with: firewall-cmd --permanent --remove-port=9090/tcp && firewall-cmd --reload"
            )
        );

        let ufw_findings = parse_ss_open_ports(ss_output, &expected_all, Firewall::Ufw);
        assert_eq!(
            ufw_findings[2].remediation.as_deref(),
            Some("If this port is not needed, close it with: ufw deny 9090/tcp")
        );

        let none_findings = parse_ss_open_ports(ss_output, &expected_all, Firewall::None);
        assert_eq!(
            none_findings[2].remediation.as_deref(),
            Some(
                "If this port is not needed, stop the service listening on port 9090/tcp or block it in your firewall"
            )
        );

        // When postfix/dovecot/dns are NOT active, mail & DNS ports ARE flagged.
        let expected_base = build_expected_ports(22, false, false, false);
        let base_findings = parse_ss_open_ports(ss_output, &expected_base, Firewall::Ufw);
        for port in [2222, 25, 587, 993, 4190, 53, 8080, 9090] {
            assert!(
                base_findings
                    .iter()
                    .any(|f| f.title == format!("Unexpected open port: {port}")),
                "expected port {port} to be flagged when its service is inactive"
            );
        }
    }

    #[tokio::test]
    async fn security_headers_skips_stubs_and_scopes_hsts_to_ssl() {
        let base = format!("/tmp/dockpanel-hdrtest-{}", uuid::Uuid::new_v4());
        std::fs::create_dir_all(format!("{base}/subdir.conf")).unwrap();

        // Skipped by filename: 00-* catch-all, php-fpm.conf, default.conf, dockpanel.dev.conf, non-.conf
        std::fs::write(
            format!("{base}/00-dockpanel-default.conf"),
            "server { listen 80 default_server; return 444; }\n\
             server { listen 443 ssl default_server; ssl_reject_handshake on; }\n",
        )
        .unwrap();
        std::fs::write(
            format!("{base}/php-fpm.conf"),
            "upstream php-fpm { server unix:/run/php-fpm/www.sock; }\n",
        )
        .unwrap();
        std::fs::write(
            format!("{base}/default.conf"),
            "server { listen 80; root /usr/share/nginx/html; }\n",
        )
        .unwrap();
        std::fs::write(
            format!("{base}/dockpanel.dev.conf"),
            "server { listen 443 ssl; proxy_pass http://127.0.0.1:3080; }\n",
        )
        .unwrap();
        std::fs::write(format!("{base}/notes.txt"), "not a conf\n").unwrap();

        // Skipped by content: no server block, catch-all reject, disabled 503, redirect/ACME-only
        std::fs::write(
            format!("{base}/upstreams.conf"),
            "upstream app { server 127.0.0.1:8000; }\n",
        )
        .unwrap();
        std::fs::write(
            format!("{base}/catchall.conf"),
            "server { listen 80; return 444; }\nserver { listen 443 ssl; ssl_reject_handshake on; }\n",
        )
        .unwrap();
        std::fs::write(
            format!("{base}/disabled.example.com.conf"),
            "server {\n  listen 80;\n  server_name disabled.example.com;\n  return 503;\n}\n",
        )
        .unwrap();
        std::fs::write(
            format!("{base}/redirect.example.com.conf"),
            "server {\n\
               listen 80;\n\
               server_name redirect.example.com;\n\
               location /.well-known/acme-challenge/ {\n\
                 root /var/www/html;\n\
               }\n\
               location / {\n\
                 return 301 https://$host$request_uri;\n\
               }\n\
             }\n",
        )
        .unwrap();

        // Plain HTTP site: must flag 3 headers, NOT Strict-Transport-Security.
        std::fs::write(
            format!("{base}/plain.example.com.conf"),
            "server {\n\
               listen 80;\n\
               # listen 443 ssl;\n\
               server_name plain.example.com;\n\
               root /var/www/plain.example.com;\n\
               location / { try_files $uri $uri/ =404; }\n\
             }\n",
        )
        .unwrap();

        // HTTPS site with commented-out headers: must flag all 4 headers including HSTS.
        std::fs::write(
            format!("{base}/https-missing.example.com.conf"),
            "server {\n\
               listen 443 ssl http2;\n\
               server_name https-missing.example.com;\n\
               # add_header Strict-Transport-Security \"max-age=31536000\";\n\
               # add_header X-Frame-Options \"SAMEORIGIN\";\n\
               location / { proxy_pass http://127.0.0.1:3000; }\n\
             }\n",
        )
        .unwrap();

        // Complete HTTPS site (including mixed-case header names): 0 findings.
        std::fs::write(
            format!("{base}/https-ok.example.com.conf"),
            "server {\n\
               listen 443 ssl http2;\n\
               server_name https-ok.example.com;\n\
               add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n\
               add_header x-content-type-options \"nosniff\" always;\n\
               add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
               add_header Content-Security-Policy \"default-src 'self'\" always;\n\
               location / { proxy_pass http://127.0.0.1:3001; }\n\
             }\n",
        )
        .unwrap();

        let findings = scan_security_headers_in(Path::new(&base)).await;
        std::fs::remove_dir_all(&base).ok();

        let plain: Vec<&str> = findings
            .iter()
            .filter(|f| f.title.ends_with(" on plain.example.com"))
            .map(|f| f.title.as_str())
            .collect();
        assert_eq!(
            plain.len(),
            3,
            "plain HTTP site should miss 3 headers: {plain:?}"
        );
        assert!(
            !plain
                .iter()
                .any(|t| t.contains("Strict-Transport-Security")),
            "plain HTTP site must not require HSTS"
        );

        let https_missing: Vec<&str> = findings
            .iter()
            .filter(|f| f.title.ends_with(" on https-missing.example.com"))
            .map(|f| f.title.as_str())
            .collect();
        assert_eq!(
            https_missing.len(),
            4,
            "HTTPS site with commented headers must miss all 4 headers: {https_missing:?}"
        );
        assert!(
            https_missing
                .iter()
                .any(|t| t.contains("Strict-Transport-Security"))
        );

        // No other file should have emitted any finding.
        assert_eq!(
            findings.len(),
            7,
            "unexpected extra header findings: {:?}",
            findings.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
    }

    #[test]
    fn security_headers_does_not_skip_static_site_with_acme_in_domain_name() {
        let conf = "\
server {
    listen 80;
    server_name acme.com;
    root /var/www/acme.com/public;
    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }
}
";
        let findings = check_nginx_config_headers(
            "acme.com.conf",
            Path::new("/etc/nginx/conf.d/acme.com.conf"),
            conf,
        );
        assert_eq!(
            findings.len(),
            3,
            "pure-static site with 'acme' in domain name must still be checked: {:?}",
            findings.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.title.contains("Strict-Transport-Security")),
            "plain HTTP acme.com must not require HSTS"
        );
    }
}
