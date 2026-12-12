//! Opening ports in the firewall this box is actually enforcing with.
//!
//! The agent only ever spoke `ufw`. On the RHEL family the running firewall is
//! **firewalld**, so every `ufw allow` was either a no-op or landed in a
//! rule set nothing was consulting — while the caller logged success anyway
//! (s265). `setup.sh` has the same distinction as `FW_MGR`; this is its
//! agent-side counterpart.

use crate::safe_cmd::safe_command;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Firewall {
    Firewalld,
    Ufw,
    /// No firewall is running. Opening a port is vacuously fine — the port is
    /// already reachable — so callers should treat this as success, not
    /// failure, or they will warn about a problem the box does not have.
    None,
}

/// Which firewall is enforcing right now.
///
/// Probed on every call, never cached. This used to be a process-wide
/// `OnceCell`: on a fresh Debian install the agent starts before `ufw` is
/// installed, the first call stored `None`, and every later call (mail install,
/// the Security page, Diagnostics) kept answering "no firewall" until the agent
/// was restarted, so installers opened no ports. A probe is one or two short
/// subprocesses and the callers are installers and admin pages, not hot paths.
pub async fn detect() -> Firewall {
    let firewalld = run("firewall-cmd", &["--state"]).await;
    // ufw only matters when firewalld is not running: skip its probe otherwise.
    let ufw = !firewalld && run("ufw", &["status"]).await;
    classify(firewalld, ufw)
}

/// firewalld first: when both are present it is the one whose nftables rules
/// the kernel is actually consulting on these distros.
fn classify(firewalld_running: bool, ufw_answers: bool) -> Firewall {
    if firewalld_running {
        Firewall::Firewalld
    } else if ufw_answers {
        Firewall::Ufw
    } else {
        Firewall::None
    }
}

/// True when `firewalld` binaries are installed on this host.
pub fn is_firewalld_installed() -> bool {
    std::path::Path::new("/usr/bin/firewall-cmd").exists()
        || std::path::Path::new("/usr/sbin/firewalld").exists()
}

/// True when `ufw status` reports a loaded, enforcing ruleset.
fn ufw_status_is_active(status: &str) -> bool {
    status.lines().any(|l| l.trim() == "Status: active")
}

/// True when the named host firewall (`"firewalld"` or `"ufw"`) is enforcing.
///
/// ufw is asked itself, not systemd: `ufw enable` loads the rules without
/// starting `ufw.service`, so on a fresh Debian install the unit stays
/// `inactive` until the first reboot while the firewall is already up.
pub async fn is_enforcing(unit: &str) -> bool {
    if unit == "ufw" {
        return tokio::time::timeout(
            std::time::Duration::from_secs(10),
            safe_command("ufw").arg("status").output(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .is_some_and(|o| ufw_status_is_active(&String::from_utf8_lossy(&o.stdout)));
    }
    run("systemctl", &["is-active", "--quiet", unit]).await
}

/// Return the systemd unit name of the firewall this host uses (`"firewalld"`
/// or `"ufw"`).
///
/// Unlike [`detect`], which only reports an actively enforcing firewall, this
/// probes live state (active or installed) and
/// falls back to the package-manager family default — so Diagnostics,
/// Telemetry, and Services status inspect the host's real firewall even when
/// it is currently stopped.
pub async fn host_firewall_unit() -> &'static str {
    let firewalld_installed = is_firewalld_installed();
    // Only spawn firewalld probes when its binaries are present so Debian/Ubuntu
    // hosts avoid two extra subprocesses per call.
    if firewalld_installed
        && (run("firewall-cmd", &["--state"]).await
            || run("systemctl", &["is-active", "--quiet", "firewalld"]).await)
    {
        return "firewalld";
    }
    let ufw_installed = std::path::Path::new("/usr/sbin/ufw").exists()
        || std::path::Path::new("/sbin/ufw").exists();
    if ufw_installed && is_enforcing("ufw").await {
        return "ufw";
    }
    if firewalld_installed {
        return "firewalld";
    }
    if ufw_installed || run("ufw", &["status"]).await {
        return "ufw";
    }
    if crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm {
        "firewalld"
    } else {
        "ufw"
    }
}

/// Open `port`/tcp. Returns whether the port is now allowed.
///
/// Unlike the code this replaces, the result is **returned** rather than
/// discarded — a caller that logs "ports opened" without checking is stating
/// something it does not know.
pub async fn allow_tcp(port: &str) -> bool {
    match detect().await {
        Firewall::Firewalld => {
            let spec = format!("{port}/tcp");
            // --permanent survives reboots but does nothing until reloaded;
            // the plain call applies now but is lost on restart. Both, then.
            let permanent = run("firewall-cmd", &["--permanent", "--add-port", &spec]).await;
            let runtime = run("firewall-cmd", &["--add-port", &spec]).await;
            permanent && runtime
        }
        Firewall::Ufw => run("ufw", &["allow", &format!("{port}/tcp")]).await,
        Firewall::None => true,
    }
}

/// Apply staged firewalld rules. No-op elsewhere.
pub async fn reload() {
    if detect().await == Firewall::Firewalld {
        let _ = run("firewall-cmd", &["--reload"]).await;
    }
}

/// Open `port`/`proto` — like [`allow_tcp`] but not tcp-only, for the
/// Security page's own "add rule" feature rather than a service installer.
pub async fn add_port(port: &str, proto: &str) -> bool {
    match detect().await {
        Firewall::Firewalld => {
            let spec = format!("{port}/{proto}");
            let permanent = run("firewall-cmd", &["--permanent", "--add-port", &spec]).await;
            let runtime = run("firewall-cmd", &["--add-port", &spec]).await;
            permanent && runtime
        }
        Firewall::Ufw => run("ufw", &["allow", &format!("{port}/{proto}")]).await,
        Firewall::None => true,
    }
}

/// Close a `port`/`proto` previously opened with [`add_port`].
pub async fn remove_port(port: &str, proto: &str) -> bool {
    match detect().await {
        Firewall::Firewalld => {
            let spec = format!("{port}/{proto}");
            let permanent = run("firewall-cmd", &["--permanent", "--remove-port", &spec]).await;
            let runtime = run("firewall-cmd", &["--remove-port", &spec]).await;
            permanent && runtime
        }
        Firewall::Ufw => run("ufw", &["delete", "allow", &format!("{port}/{proto}")]).await,
        Firewall::None => true,
    }
}

/// Remove a firewalld service entry (e.g. `ssh`, `http`) from the default zone.
pub async fn remove_service(name: &str) -> bool {
    if detect().await != Firewall::Firewalld {
        return false;
    }
    let permanent = run("firewall-cmd", &["--permanent", "--remove-service", name]).await;
    let runtime = run("firewall-cmd", &["--remove-service", name]).await;
    permanent && runtime
}

/// The canonical `firewall-cmd` rich-rule spec for a port-scoped allow/deny,
/// optionally source-restricted — firewalld's equivalent of a ufw rule with
/// a `deny` action or a `from <source>` clause, neither of which a plain
/// `--add-port` can express. Family is inferred from whether `from` looks
/// like an IPv6 address (contains `:`) — the same shape `security.rs`'s own
/// source-address validator already accepts for both address families.
pub fn rich_rule_spec(port: &str, proto: &str, action: &str, from: Option<&str>) -> String {
    let verdict = if action.eq_ignore_ascii_case("deny") {
        "reject"
    } else {
        "accept"
    };
    match from {
        Some(src) => {
            let family = if src.contains(':') { "ipv6" } else { "ipv4" };
            format!(
                r#"rule family="{family}" source address="{src}" port port="{port}" protocol="{proto}" {verdict}"#
            )
        }
        None => format!(r#"rule family="ipv4" port port="{port}" protocol="{proto}" {verdict}"#),
    }
}

/// Add a rich rule built from [`rich_rule_spec`]. `--permanent` + runtime,
/// same belt-and-suspenders as every other mutation in this module.
pub async fn add_rich_rule(port: &str, proto: &str, action: &str, from: Option<&str>) -> bool {
    add_rich_rule_raw(&rich_rule_spec(port, proto, action, from)).await
}

pub async fn add_rich_rule_raw(spec: &str) -> bool {
    if detect().await != Firewall::Firewalld {
        return false;
    }
    let permanent = run("firewall-cmd", &["--permanent", "--add-rich-rule", spec]).await;
    let runtime = run("firewall-cmd", &["--add-rich-rule", spec]).await;
    permanent && runtime
}

/// Remove a rich rule by its exact spec string — pass back the line
/// `--list-rich-rules` itself reported (not a rebuilt string) when removing
/// an existing rule, since firewalld's rich-rule parser must resolve the
/// text to the same internal rule it stored.
pub async fn remove_rich_rule_raw(spec: &str) -> bool {
    if detect().await != Firewall::Firewalld {
        return false;
    }
    let permanent = run("firewall-cmd", &["--permanent", "--remove-rich-rule", spec]).await;
    let runtime = run("firewall-cmd", &["--remove-rich-rule", spec]).await;
    permanent && runtime
}

/// Open several ports and report which ones failed, so the caller can say
/// something true about the outcome.
pub async fn allow_tcp_ports(ports: &[&str]) -> Vec<String> {
    let mut failed = Vec::new();
    for p in ports {
        if !allow_tcp(p).await {
            failed.push((*p).to_string());
        }
    }
    reload().await;
    failed
}

/// Operator-facing remediation hint for closing an unexpected TCP port,
/// tailored to whichever firewall is actually enforcing on this host.
pub fn deny_port_hint(port: u16, fw: Firewall) -> String {
    match fw {
        Firewall::Firewalld => format!(
            "If this port is not needed, close it with: firewall-cmd --permanent --remove-port={port}/tcp && firewall-cmd --reload"
        ),
        Firewall::Ufw => format!("If this port is not needed, close it with: ufw deny {port}/tcp"),
        Firewall::None => format!(
            "If this port is not needed, stop the service listening on port {port}/tcp or block it in your firewall"
        ),
    }
}

async fn run(bin: &str, args: &[&str]) -> bool {
    tokio::time::timeout(
        Duration::from_secs(60),
        safe_command(bin).args(args).output(),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
    .map(|o| o.status.success())
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::{classify, Firewall};

    #[test]
    fn classify_prefers_firewalld_then_ufw_then_none() {
        assert_eq!(classify(true, true), Firewall::Firewalld);
        assert_eq!(classify(true, false), Firewall::Firewalld);
        assert_eq!(classify(false, true), Firewall::Ufw);
        assert_eq!(classify(false, false), Firewall::None);
    }

    #[test]
    fn ufw_status_decides_whether_ufw_is_enforcing() {
        assert!(super::ufw_status_is_active("Status: active\n\nTo  Action  From\n"));
        assert!(!super::ufw_status_is_active("Status: inactive\n"));
        assert!(!super::ufw_status_is_active(""));
    }
}
