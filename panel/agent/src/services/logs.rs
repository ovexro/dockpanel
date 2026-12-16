use std::path::Path;
use crate::safe_cmd::safe_command;

/// The text files a syslog daemon writes, Debian name first, RHEL family second.
const AUTH_FILES: &[&str] = &["/var/log/auth.log", "/var/log/secure"];
const SYSLOG_FILES: &[&str] = &["/var/log/syslog", "/var/log/messages"];
const MAIL_FILES: &[&str] = &["/var/log/mail.log", "/var/log/maillog"];

/// The same events as journalctl matches, for a box whose files nobody writes.
/// Matches on one field are alternatives, matches on different fields must all
/// hold. Facilities 4 and 10 are auth and authpriv, what `auth.log` holds.
const JOURNAL_AUTH: &[&str] = &["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"];
const JOURNAL_SYSLOG: &[&str] = &[];
const JOURNAL_MAIL: &[&str] = &["SYSLOG_FACILITY=2"];
/// sshd's own lines. OpenSSH 9.8+ logs logins as `sshd-session`. `_UID` is set
/// by journald, not by the sender, so a site user running `logger -t sshd`
/// cannot invent a login.
const JOURNAL_SSH: &[&str] = &[
    "SYSLOG_IDENTIFIER=sshd",
    "SYSLOG_IDENTIFIER=sshd-session",
    "SYSLOG_IDENTIFIER=sshd-auth",
    "_UID=0",
];

/// How far back a search of the journal looks, in entries.
const JOURNAL_SEARCH_WINDOW: usize = 100_000;

/// Where a log is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogSource {
    File(String),
    Journal(&'static [&'static str]),
}

impl LogSource {
    /// The command that prints the newest `lines` entries, oldest first, and
    /// with `follow` keeps printing new ones.
    pub fn command(&self, lines: usize, follow: bool) -> tokio::process::Command {
        let lines = lines.to_string();
        let mut cmd = match self {
            LogSource::File(_) => safe_command("tail"),
            LogSource::Journal(_) => safe_command("journalctl"),
        };
        if follow {
            cmd.arg("-f");
        }
        cmd.args(["-n", &lines]);
        match self {
            LogSource::File(path) => {
                cmd.arg(path);
            }
            LogSource::Journal(matches) => {
                cmd.args(["--quiet", "--no-pager", "-o", "short-iso"]);
                cmd.args(*matches);
            }
        }
        cmd
    }

    /// The newest `lines` entries. A source that cannot be read is an error,
    /// never an empty log: empty reads as a quiet server.
    pub async fn tail(&self, lines: usize) -> Result<String, String> {
        if let LogSource::File(path) = self {
            if !Path::new(path).exists() {
                return Err(format!("Log file not found: {path}"));
            }
        }
        let mut cmd = self.command(lines, false);
        cmd.kill_on_drop(true);
        let output = tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output())
            .await
            .map_err(|_| "Log read timed out".to_string())?
            .map_err(|e| format!("Failed to read log: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("Failed to read log: {}", stderr.trim()));
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Whether something is writing the text files. Debian 13 installs no syslog
/// daemon, so `auth.log` and friends never appear; a box that removed one keeps
/// files that stopped growing.
async fn syslog_daemon_active() -> bool {
    let mut cmd = safe_command("systemctl");
    cmd.args(["is-active", "--quiet", "rsyslog.service", "syslog-ng.service"]);
    cmd.kill_on_drop(true);
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(10), cmd.status()).await,
        Ok(Ok(status)) if status.success()
    )
}

fn pick_source(files: &[&str], daemon: bool, journal: &'static [&'static str]) -> LogSource {
    files
        .iter()
        .find(|path| daemon && Path::new(path).exists())
        .map(|path| LogSource::File((*path).to_string()))
        .unwrap_or(LogSource::Journal(journal))
}

/// What the Auth Log viewer shows.
pub async fn auth_source() -> LogSource {
    pick_source(AUTH_FILES, syslog_daemon_active().await, JOURNAL_AUTH)
}

/// Where sshd's login lines are, for the login audit and brute-force check.
pub async fn ssh_source() -> LogSource {
    pick_source(AUTH_FILES, syslog_daemon_active().await, JOURNAL_SSH)
}

pub async fn syslog_source() -> LogSource {
    pick_source(SYSLOG_FILES, syslog_daemon_active().await, JOURNAL_SYSLOG)
}

pub async fn mail_source() -> LogSource {
    pick_source(MAIL_FILES, syslog_daemon_active().await, JOURNAL_MAIL)
}

/// The auth log FILE, for listing its size. Reading goes through
/// [`auth_source`] or [`ssh_source`].
pub fn resolve_auth_log_path() -> &'static str {
    if Path::new("/var/log/auth.log").exists() {
        "/var/log/auth.log"
    } else {
        "/var/log/secure"
    }
}

/// An ISO 8601 stamp, with the offset written `+02:00` (rsyslog) or `+0200`
/// (journalctl before systemd 255).
pub fn parse_iso_timestamp(token: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(token)
        .or_else(|_| chrono::DateTime::parse_from_str(token, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .ok()
}

/// Split a log line into its timestamp and the rest: ISO 8601 (one word) or
/// traditional syslog (`Mar 18 12:34:56`, 15 bytes).
pub fn split_timestamp(line: &str) -> (&str, &str) {
    if let Some((first, rest)) = line.split_once(' ') {
        if parse_iso_timestamp(first).is_some() {
            return (first, rest);
        }
    }
    match (line.get(..15), line.get(15..)) {
        (Some(time), Some(rest)) => (time, rest.trim_start()),
        _ => ("", line),
    }
}

/// Resolve a log type string to where it is read from.
/// Validates domain names to prevent path traversal.
pub async fn resolve_log_source(log_type: &str) -> Result<LogSource, String> {
    let file = |path: String| Ok(LogSource::File(path));

    // Check for site-specific log types: "nginx_access:{domain}" or "nginx_error:{domain}"
    if let Some(domain) = log_type.strip_prefix("nginx_access:") {
        validate_domain(domain)?;
        return file(format!("/var/log/nginx/{domain}.access.log"));
    }
    if let Some(domain) = log_type.strip_prefix("nginx_error:") {
        validate_domain(domain)?;
        return file(format!("/var/log/nginx/{domain}.error.log"));
    }

    // Site-specific PHP-FPM error logs
    if let Some(domain) = log_type.strip_prefix("php_error:") {
        validate_domain(domain)?;
        // PHP-FPM site errors land in the nginx error log by default
        return file(format!("/var/log/nginx/{domain}.error.log"));
    }

    match log_type {
        "nginx_access" => file("/var/log/nginx/access.log".into()),
        "nginx_error" => file("/var/log/nginx/error.log".into()),
        "syslog" => Ok(syslog_source().await),
        "auth" => Ok(auth_source().await),
        "php_fpm" => {
            // Find the active PHP-FPM log
            if let Ok(entries) = std::fs::read_dir("/var/log") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with("php") && name.ends_with("-fpm.log") {
                        return file(format!("/var/log/{name}"));
                    }
                }
            }
            file("/var/log/php-fpm.log".into())
        }
        _ => Err(format!("Unknown log type: {log_type}")),
    }
}

/// Case-insensitive fixed-string match keeping the newest `max` lines.
fn newest_matches(content: &str, pattern: &str, max: usize) -> Vec<String> {
    let needle = pattern.to_lowercase();
    let mut found: Vec<String> = content
        .lines()
        .rev()
        .filter(|line| line.to_lowercase().contains(&needle))
        .take(max)
        .map(String::from)
        .collect();
    found.reverse();
    found
}

/// Validate a domain name — no slashes, no `..`, only alphanumeric, hyphens, dots.
fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() {
        return Err("Domain cannot be empty".into());
    }
    if domain.contains('/') || domain.contains('\\') || domain.contains("..") {
        return Err("Invalid domain: path traversal denied".into());
    }
    if !domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err("Invalid domain: only alphanumeric, hyphens, and dots allowed".into());
    }
    Ok(())
}

/// Read the last N lines from a log file, with an optional case-insensitive text filter.
pub async fn read_log(
    log_type: &str,
    lines: usize,
    filter: Option<&str>,
) -> Result<Vec<String>, String> {
    let source = resolve_log_source(log_type).await?;

    // Cap lines to a reasonable maximum
    let content = source.tail(lines.min(10_000)).await?;

    let result: Vec<String> = if let Some(filter_str) = filter {
        if filter_str.is_empty() {
            content.lines().map(String::from).collect()
        } else {
            let filter_lower = filter_str.to_lowercase();
            content
                .lines()
                .filter(|line| line.to_lowercase().contains(&filter_lower))
                .map(String::from)
                .collect()
        }
    } else {
        content.lines().map(String::from).collect()
    };

    Ok(result)
}

/// Search a log file with grep (supports regex).
/// Returns matching lines, capped at `max_results`.
pub async fn search_log(
    log_type: &str,
    pattern: &str,
    max_results: usize,
) -> Result<Vec<String>, String> {
    // Validate pattern: length limit to prevent ReDoS, reject null bytes
    if pattern.len() > 500 {
        return Err("Pattern too long (max 500 characters)".into());
    }
    if pattern.contains('\0') {
        return Err("Pattern contains invalid characters".into());
    }

    let max_results = max_results.min(5000);

    let path = match resolve_log_source(log_type).await? {
        LogSource::File(path) => path,
        journal => {
            let content = journal.tail(JOURNAL_SEARCH_WINDOW).await?;
            return Ok(newest_matches(&content, pattern, max_results));
        }
    };

    if !Path::new(&path).exists() {
        return Err(format!("Log file not found: {path}"));
    }

    // Use grep -iF for case-insensitive fixed-string matching (no regex).
    // Fixed-string matching eliminates ReDoS risk from user-supplied patterns.
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        safe_command("grep")
            .args([
                "-iF",
                pattern,
                &path,
                "-m",
                &max_results.to_string(),
            ])
            .output(),
    )
    .await
    .map_err(|_| "Search timed out".to_string())?
    .map_err(|e| format!("grep failed: {e}"))?;

    // grep returns exit code 1 for "no matches" — not an error
    if !output.status.success() && output.status.code() != Some(1) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("grep error: {stderr}"));
    }

    let content = String::from_utf8_lossy(&output.stdout);
    Ok(content.lines().map(String::from).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_the_source_only_while_a_daemon_writes_it() {
        let present: &[&str] = &["/nonexistent/auth.log", "/dev/null"];
        assert_eq!(
            pick_source(present, true, JOURNAL_AUTH),
            LogSource::File("/dev/null".into())
        );
        // A leftover file without a daemon would read as a quiet server.
        assert_eq!(
            pick_source(present, false, JOURNAL_AUTH),
            LogSource::Journal(JOURNAL_AUTH)
        );
        assert_eq!(
            pick_source(&["/nonexistent/auth.log"], true, JOURNAL_AUTH),
            LogSource::Journal(JOURNAL_AUTH)
        );
    }

    #[test]
    fn journal_command_carries_the_matches() {
        let cmd = LogSource::Journal(JOURNAL_SSH).command(50, true);
        let std = cmd.as_std();
        assert_eq!(std.get_program(), "journalctl");
        let args: Vec<_> = std.get_args().map(|a| a.to_string_lossy()).collect();
        assert_eq!(&args[..3], ["-f", "-n", "50"]);
        assert!(args.iter().any(|a| a == "SYSLOG_IDENTIFIER=sshd-session"));
        assert!(args.iter().any(|a| a == "_UID=0"));
    }

    #[test]
    fn splits_both_timestamp_styles() {
        for stamp in [
            "2026-12-16T16:35:51+02:00",
            "2026-12-16T16:35:51+0200",
            "2026-12-16T16:35:51.123456+02:00",
            "Mar  8 12:34:56",
        ] {
            let line = format!("{stamp} host sshd[1]: hello");
            assert_eq!(split_timestamp(&line), (stamp, "host sshd[1]: hello"), "{stamp}");
        }
        // Too short, or a multi-byte character across byte 15: no panic.
        assert_eq!(split_timestamp("short"), ("", "short"));
        let odd = "abcdefghijklmn\u{e9}xyz";
        assert_eq!(split_timestamp(odd), ("", odd));
    }

    #[test]
    fn journal_search_keeps_the_newest_matches_in_order() {
        let log = "a Fail 1\nb ok\nc fail 2\nd FAIL 3";
        assert_eq!(newest_matches(log, "fail", 2), ["c fail 2", "d FAIL 3"]);
    }
}
