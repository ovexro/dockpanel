use crate::safe_cmd::{safe_command, safe_command_sync};

/// msmtp's own default config path is `/etc/msmtprc` — a BARE FILE at the top of
/// `/etc`, which `ProtectSystem=strict` makes read-only. `ReadWritePaths` names
/// `/etc/postfix`, `/etc/dovecot`, `/etc/php` and a dozen more, and it cannot
/// help here: marking a file that does not exist yet is inert, and CREATING it
/// would need `/etc` itself writable, which is the whole point of the sandbox.
///
/// So `POST /smtp/configure` answered
/// `Failed to write /etc/msmtprc: Read-only file system (os error 30)` on every
/// install running the shipped unit — the SMTP relay could never be configured,
/// and v2.123.0's permission hardening below was hardening a path that never ran.
///
/// This is the same shape as `/etc/opendkim.conf`, and takes the same cure the
/// mail installer already took (`routes/mail.rs`): write into `/etc/dockpanel/`,
/// which IS in `ReadWritePaths`, and point every reader at it explicitly. Widening
/// the sandbox to a bare `/etc` file was rejected there for the same reason.
const MSMTP_CONFIG: &str = "/etc/dockpanel/msmtprc";

/// Named so the route can answer it as a precondition rather than a fault.
///
/// Test Email spawned msmtp and reported a failed spawn as a 5xx, which the
/// panel replaces with an incident id — so an operator whose host simply has no
/// msmtp concluded their credentials or their relay were wrong and went to debug
/// the mail provider. Because `ensure_msmtp` runs only during `configure`, a
/// fleet member that was offline when SMTP was saved (or an EL9/EL10 host
/// without EPEL enabled yet) may not have `msmtp` installed while the panel's
/// global SMTP setting still passes its own precondition check.
pub const MSMTP_MISSING: &str = "This server has no msmtp binary, so it cannot send mail yet — your SMTP \
     settings are not the problem. Save the SMTP settings again while this server \
     is online to install and configure it (on EL9/EL10 ensure EPEL is enabled), \
     or install msmtp with your package manager.";

async fn has_bin(name: &str) -> bool {
    for dir in [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        if std::path::Path::new(dir).join(name).is_file() {
            return true;
        }
    }
    safe_command("which")
        .arg(name)
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// What the relay needs: the `msmtp` client, and nothing else.
///
/// NOT `msmtp-mta`. It declares `Conflicts: mail-transport-agent`, so on a Debian
/// or Ubuntu host running Postfix, `apt-get install -y` resolved the conflict by
/// REMOVING the mail server: saving the notification settings took ports 25, 465
/// and 587 down (GH #193). All it adds is a `sendmail` link to msmtp, which reads
/// `/etc/msmtprc`, a file this agent cannot write, so nothing here ever used it.
const RELAY_PACKAGES: &[&str] = &["msmtp"];

/// Install msmtp if not already present, routed through `services::pkg::install`
/// so it acquires the agent's package-manager serialization lock and supports
/// both Debian/Ubuntu (`apt-get`) and RHEL-family (`dnf`/`yum`) hosts.
async fn ensure_msmtp() -> Result<(), String> {
    if has_bin("msmtp").await {
        return Ok(());
    }
    tracing::info!("Installing msmtp...");
    crate::services::pkg::install(RELAY_PACKAGES)
        .await
        .map_err(|e| format!("msmtp installation failed: {e}"))?;
    Ok(())
}

/// The PHP drop-in earlier agents wrote to send `mail()` through the relay.
///
/// It never could: the unquoted second `=` is a PHP ini syntax error, which cut
/// the command off at `--file`, and the config it names is `root`-only inside a
/// directory PHP's user cannot enter. What it did do was replace the system
/// `sendmail`, so on a host with its own mail server every site's `mail()` failed.
const LEGACY_PHP_DROPIN: &str = "99-msmtp.ini";

fn legacy_php_dropin_content() -> String {
    format!("sendmail_path = /usr/bin/msmtp -t --file={MSMTP_CONFIG}\n")
}

/// Give PHP back the system `sendmail`. Removes only the exact file written by
/// DockPanel, so a hand-edited one stays. Runs at agent start and on each save.
pub async fn remove_php_sendmail_override() {
    let removed = crate::services::host_env::remove_php_ini_dropin(
        LEGACY_PHP_DROPIN,
        &legacy_php_dropin_content(),
    )
    .await;
    if removed == 0 {
        return;
    }
    tracing::info!("Removed the broken PHP sendmail override from {removed} director(ies)");
    // `reload` of a pattern touches only the PHP-FPM units that are running.
    match safe_command("systemctl").args(["reload", "php*fpm*"]).output().await {
        Ok(o) if o.status.success() => {}
        Ok(o) => tracing::warn!(
            "PHP-FPM reload failed, the change applies on its next restart: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => tracing::warn!("Could not reload PHP-FPM: {e}"),
    }
}

/// Check that a config value does not contain newlines or control characters
/// that could allow SMTP header injection or config file manipulation.
fn is_safe_config_value(s: &str) -> bool {
    !s.contains('\n') && !s.contains('\r') && !s.contains('\0')
}

/// Configure msmtp for the panel's own outgoing mail.
pub async fn configure(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    from: &str,
    from_name: &str,
    encryption: &str,
) -> Result<(), String> {
    // Validate all string inputs against newline/control character injection
    for (name, value) in [
        ("host", host),
        ("username", username),
        ("password", password),
        ("from", from),
        ("from_name", from_name),
    ] {
        if !is_safe_config_value(value) {
            return Err(format!("Invalid {name}: contains newline or control characters"));
        }
    }

    ensure_msmtp().await?;

    let tls = match encryption {
        "none" => "off",
        _ => "on", // tls, starttls
    };
    let tls_starttls = match encryption {
        "starttls" => "on",
        "none" => "off",
        _ => "off", // "tls" means implicit TLS, not STARTTLS
    };

    // `from_full_name` is the only thing that makes msmtp put a display
    // name on the `From:` header it auto-adds to outgoing mail (msmtp's
    // `from` command is envelope-from only — a bare address, never a
    // display name). Omitted entirely when blank rather than emitted as
    // `from_full_name ` with nothing after it, since msmtp's own argument
    // grammar reads "the rest of the line" for this directive and an
    // absent line is the least surprising way to mean "no display name."
    let from_name_line = if from_name.is_empty() {
        String::new()
    } else {
        format!("from_full_name  {from_name}\n")
    };

    let ca_bundle = crate::services::host_env::detect_ca_bundle();
    let config = format!(
        r#"# DockPanel SMTP configuration — managed automatically
defaults
auth           on
tls            {tls}
tls_starttls   {tls_starttls}
tls_trust_file {ca_bundle}
logfile        /var/log/msmtp.log

account        default
host           {host}
port           {port}
from           {from}
{from_name_line}user           {username}
password       {password}
"#
    );

    // Create the file 0600 from the outset. `fs::write` creates under the umask —
    // 0644 on every distro the installer supports — and line 6 of what is being
    // written is the SMTP password, so create-then-chmod published the password to
    // every local account for the length of the write. The old
    // `set_permissions(...).ok()` also discarded its own failure, in which case
    // the file simply stayed 0644 with a password in it and nothing said so.
    #[cfg(unix)]
    let written = {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(MSMTP_CONFIG)
            .and_then(|mut f| f.write_all(config.as_bytes()))
    };
    #[cfg(not(unix))]
    let written = std::fs::write(MSMTP_CONFIG, &config);

    written.map_err(|e| format!("Failed to write {MSMTP_CONFIG}: {e}"))?;

    // `.mode()` applies only when the file is CREATED, so a config already on disk
    // keeps whatever mode it has — including a 0644 left by a pre-v2.123.0 agent,
    // which is the case an upgrade has to repair. Asserted explicitly, and this
    // time the failure is returned rather than swallowed: there is no sensible way
    // to carry on having failed to protect a stored password.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(MSMTP_CONFIG, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| format!("Failed to restrict {MSMTP_CONFIG}, which holds the SMTP password: {e}"),
        )?;
    }

    // PHP is deliberately NOT pointed at this relay: see LEGACY_PHP_DROPIN.
    remove_php_sendmail_override().await;

    // Create the relay log named by `logfile` above. msmtp writes it as whoever
    // sent the mail: root for the panel's own Test Email, or the web group for
    // anything an operator points at this relay themselves. 0666 was the shortest way to let both — and it also made the log
    // world-READABLE, which is envelope metadata (who mailed whom, when), and
    // world-WRITABLE, so any local account could forge entries or fill the disk.
    //
    // 0660 owned by root:www-data covers both writers and nobody else. The chown
    // is attempted FIRST and the mode only follows if it succeeded: on a host with
    // no www-data group, tightening the mode regardless would take the log away
    // from msmtp-as-www-data and break relaying to fix a disclosure. Repairing a
    // loud problem must not manufacture a silent one, so that case keeps the old
    // mode and says why.
    // Only CREATE it here — never truncate an existing one. `configure()`
    // runs on every SMTP settings save (the frontend always re-PUTs all 7
    // `smtp_*` keys, even on an unrelated field edit, and the backend then
    // pushes this to every online fleet member), so an unconditional
    // `fs::write(path, "")` was wiping the real mail relay history on every
    // save — including the save an operator makes WHILE debugging a mail
    // problem using this exact log.
    if !std::path::Path::new("/var/log/msmtp.log").exists() {
        std::fs::write("/var/log/msmtp.log", "").ok();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let log_group = crate::services::host_env::web_log_group();
        let owner_spec = format!("root:{log_group}");
        let grouped = safe_command_sync("chown")
            .args([&owner_spec, "/var/log/msmtp.log"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if grouped {
            std::fs::set_permissions("/var/log/msmtp.log", std::fs::Permissions::from_mode(0o660))
                .ok();
        } else {
            tracing::warn!(
                "SMTP: no {log_group} group to own /var/log/msmtp.log, so it keeps its \
                 existing permissions — PHP relays keep logging, but envelope metadata in \
                 it may be readable by other local accounts on this host."
            );
        }
    }

    tracing::info!("SMTP configured: {host}:{port} from={from}");
    Ok(())
}

/// Send a test email via msmtp.
pub async fn send_test(to: &str, from: &str, from_name: &str) -> Result<String, String> {
    // Reject CRLF injection in email headers
    for (label, val) in [("to", to), ("from", from), ("from_name", from_name)] {
        if val.contains('\r') || val.contains('\n') || val.contains('\0') {
            return Err(format!("{label} must not contain newlines or null bytes"));
        }
    }
    let subject = "DockPanel SMTP Test";
    let body = format!(
        "From: {from_name} <{from}>\r\n\
         To: {to}\r\n\
         Subject: {subject}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         This is a test email from DockPanel.\r\n\
         If you received this, your SMTP configuration is working correctly.\r\n"
    );

    // `--file` is not optional: the config is no longer at msmtp's default path,
    // so without it Test Email reads a file that does not exist and reports the
    // operator's credentials as wrong — a message about the wrong thing, which is
    // exactly what MSMTP_MISSING above exists to avoid.
    let mut child = safe_command("msmtp")
        .args(["--file", MSMTP_CONFIG, "--read-envelope-from", to])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                MSMTP_MISSING.to_string()
            } else {
                format!("Failed to spawn msmtp: {e}")
            }
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        stdin.write_all(body.as_bytes()).await.ok();
        drop(stdin);
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("msmtp failed: {e}"))?;

    if output.status.success() {
        Ok(format!("Test email sent to {to}"))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("msmtp failed: {stderr}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_never_installs_a_mail_transport_agent() {
        // msmtp-mta conflicts with Postfix, and `apt-get install -y` removes it (#193).
        assert_eq!(RELAY_PACKAGES, ["msmtp"]);
    }

    #[test]
    fn the_removed_override_is_byte_for_byte_what_earlier_agents_wrote() {
        assert_eq!(
            legacy_php_dropin_content(),
            "sendmail_path = /usr/bin/msmtp -t --file=/etc/dockpanel/msmtprc\n"
        );
    }
}
