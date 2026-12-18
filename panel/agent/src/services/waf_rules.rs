//! The OWASP Core Rule Set that per-site WAF configs include.
//!
//! The rules live in a directory only DockPanel writes. They used to go to
//! `/etc/modsecurity/crs`, which the distro's `modsecurity-crs` package (pulled
//! in as a recommendation of the nginx module) also owns: it ships a
//! `crs-setup.conf` there and keeps its rules under `/usr/share`. The installer
//! took that file as "already downloaded" and every site config then included a
//! `rules/` directory that did not exist (GH #204).

use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::safe_cmd::safe_command_unsandboxed;

pub const CRS_VERSION: &str = "4.25.2";
const CRS_SHA256: &str = "a3ecf5d5b0f8001e2eaf2006448fc8e22d6b645d7fc1c71268be5b99a7395a2d";

const OWN_DIR: &str = "/etc/modsecurity/dockpanel-crs";
/// Where earlier releases downloaded to. Still used when it really holds rules.
const LEGACY_DIR: &str = "/etc/modsecurity/crs";
const STAGING_DIR: &str = "/etc/modsecurity/.dockpanel-crs-staging";
/// Where the rule set being replaced waits while its successor is tested.
const PREV_DIR: &str = "/etc/modsecurity/.dockpanel-crs-prev";
/// The per-site configs; each one `Include`s the rule set directory by path.
const SITES_DIR: &str = "/etc/modsecurity/sites";

/// Without these ModSecurity does not parse JSON or XML bodies, so no rule sees
/// what is in them. From upstream's `modsecurity.conf-recommended`; the last one
/// refuses a body that claims to be one of those and does not parse.
pub const BODY_PARSERS: &str = r#"SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2"
"#;

static FETCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A directory is a rule set only with BOTH the setup file and the rules.
fn is_rule_set(dir: &Path) -> bool {
    dir.join("crs-setup.conf").is_file()
        && std::fs::read_dir(dir.join("rules")).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|e| e.path().extension().is_some_and(|x| x == "conf"))
        })
}

fn first_rule_set(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(PathBuf::from).find(|d| is_rule_set(d))
}

/// Remove rule 901181 from `REQUEST-901-INITIALIZATION.conf`.
///
/// Its `ctl:ruleRemoveTargetByTag=…;XML://@*` actions parse only on
/// libmodsecurity 3.0.16 or newer, and an unparsable rule stops nginx from
/// loading the whole set (Ubuntu 24.04 ships 3.0.12). The rule's only job is to
/// switch XML attribute inspection OFF, so without it that inspection stays on.
fn without_rule_901181(conf: &str) -> Option<String> {
    let lines: Vec<&str> = conf.split_inclusive('\n').collect();
    let id = lines.iter().position(|l| l.contains("\"id:901181,"))?;
    let start = lines[..id].iter().rposition(|l| l.starts_with("SecRule "))?;
    // The action list is a quoted string; its last line closes the quote.
    let end = id + lines[id..].iter().position(|l| l.trim_end().ends_with('"'))?;
    Some(
        lines[..start]
            .iter()
            .chain(&lines[end + 1..])
            .copied()
            .collect(),
    )
}

async fn run(binary: &str, args: &[&str]) -> Result<(), String> {
    let out = tokio::time::timeout(
        Duration::from_secs(45),
        safe_command_unsandboxed(binary, &[]).args(args).output(),
    )
    .await
    .map_err(|_| format!("{binary} timed out"))?
    .map_err(|e| format!("{binary}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{binary} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

async fn fetch_into(staging: &Path) -> Result<(), String> {
    let archive = staging.join("crs.tar.gz");
    let tree = staging.join("tree");
    std::fs::create_dir_all(&tree).map_err(|e| format!("create {}: {e}", tree.display()))?;
    let archive_s = archive.to_string_lossy().into_owned();
    let tree_s = tree.to_string_lossy().into_owned();

    let url = format!(
        "https://github.com/coreruleset/coreruleset/archive/refs/tags/v{CRS_VERSION}.tar.gz"
    );
    run("curl", &["-fsSL", "--max-time", "40", "-o", &archive_s, &url]).await?;

    let bytes = std::fs::read(&archive).map_err(|e| format!("read download: {e}"))?;
    if hex::encode(Sha256::digest(&bytes)) != CRS_SHA256 {
        return Err("the downloaded archive does not match its expected checksum".into());
    }

    run("tar", &["xzf", &archive_s, "-C", &tree_s, "--strip-components=1"]).await?;

    let init = tree.join("rules/REQUEST-901-INITIALIZATION.conf");
    let conf = std::fs::read_to_string(&init).map_err(|e| format!("read {}: {e}", init.display()))?;
    let conf = without_rule_901181(&conf).ok_or("rule 901181 is not where it was expected")?;
    std::fs::write(&init, conf).map_err(|e| format!("write {}: {e}", init.display()))?;

    std::fs::copy(tree.join("crs-setup.conf.example"), tree.join("crs-setup.conf"))
        .map_err(|e| format!("create crs-setup.conf: {e}"))?;
    Ok(())
}

/// `x.y.z` from the rule set's own `SecComponentSignature "OWASP_CRS/x.y.z"` line.
///
/// Read from the rules themselves, not from a file of ours: that is the only place a
/// rule set DockPanel did not write (the older `/etc/modsecurity/crs` download) says
/// what it is. Matching the directive and not the bare text matters: the same file
/// has a comment naming `OWASP_CRS/3.1.0` as the producer of an old format.
fn version_in(conf: &str) -> Option<String> {
    let line = conf
        .lines()
        .find(|l| l.trim_start().starts_with("SecComponentSignature"))?;
    let rest = &line[line.find("OWASP_CRS/")? + "OWASP_CRS/".len()..];
    let v: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let v = v.trim_end_matches('.').to_string();
    (!v.is_empty()).then_some(v)
}

/// The version of the rule set in `dir`, if it says one.
pub fn installed_version(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join("rules/REQUEST-901-INITIALIZATION.conf"))
        .ok()
        .and_then(|c| version_in(&c))
}

fn parse_version(v: &str) -> Option<Vec<u64>> {
    v.split('.').map(|p| p.parse().ok()).collect()
}

/// Strictly older, numerically (4.9.0 is older than 4.25.2). Anything that does not
/// parse is not "older": an unreadable version never triggers a swap by itself.
fn is_older(installed: &str, bundled: &str) -> bool {
    matches!((parse_version(installed), parse_version(bundled)), (Some(a), Some(b)) if a < b)
}

/// Whether the rule set in `dir`, reading as `version`, is one an upgrade replaces:
/// an older one, or a rule set of unknown version in the old download location (it
/// is moved to the directory only DockPanel writes, so it stops being a guess).
fn needs_upgrade(dir: &Path, version: Option<&str>) -> bool {
    match version {
        Some(v) => is_older(v, CRS_VERSION),
        None => dir != Path::new(OWN_DIR),
    }
}

#[derive(Debug, serde::Serialize)]
pub struct RulesStatus {
    pub installed: Option<String>,
    pub bundled: &'static str,
    pub upgrade_available: bool,
}

/// What is installed against what this release carries. No rule set at all is not an
/// upgrade: the WAF installer fetches it.
pub fn status() -> RulesStatus {
    let dir = first_rule_set(&[OWN_DIR, LEGACY_DIR]);
    let installed = dir.as_deref().and_then(installed_version);
    let upgrade_available = dir
        .as_deref()
        .is_some_and(|d| needs_upgrade(d, installed.as_deref()));
    RulesStatus { installed, bundled: CRS_VERSION, upgrade_available }
}

/// `conf` with every `Include <from>/...` pointed at `to`.
fn repointed(conf: &str, from: &str, to: &str) -> String {
    conf.replace(&format!("Include {from}/"), &format!("Include {to}/"))
}

/// Write `body` over `path` without a moment where the file is half there.
fn write_atomic(path: &Path, body: &str) -> Result<(), String> {
    let tmp = path.with_extension("conf.tmp");
    std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("replace {}: {e}", path.display()))
}

/// nginx loads every site's rules when it parses its configuration, so a rule the
/// installed libmodsecurity cannot parse (rule 901181 was one) shows up here and
/// nowhere sooner. Parse, then reload; either failing means "put the old rules back".
async fn nginx_accepts() -> Result<(), String> {
    let test = crate::services::nginx::test_config()
        .await
        .map_err(|e| format!("nginx -t did not run: {e}"))?;
    if !test.success {
        let tail: Vec<&str> = test.stderr.lines().rev().take(4).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        return Err(format!("nginx rejected the new rules: {}", tail.join(" | ")));
    }
    crate::services::nginx::reload().await
}

/// Replace the installed rule set with the one this release carries.
///
/// The old rules are never deleted before the new ones are proven: the new tree is
/// staged and checked against its checksum, swapped in, and nginx must parse and
/// reload it, otherwise the old rules and the old site configs are put back. A rule
/// set in the old download location is left where it is and the site configs are
/// pointed at the new directory, so a failed upgrade needs no copy back.
pub async fn upgrade() -> Result<String, String> {
    let _one_at_a_time = FETCH.lock().await;
    let Some(current) = first_rule_set(&[OWN_DIR, LEGACY_DIR]) else {
        return Err("No OWASP rule set is installed; install the WAF first.".into());
    };
    let before = installed_version(&current);
    if !needs_upgrade(&current, before.as_deref()) {
        return Ok(format!(
            "The rules are already OWASP CRS {}; nothing to update.",
            before.as_deref().unwrap_or(CRS_VERSION)
        ));
    }
    let in_place = current == Path::new(OWN_DIR);

    let staging = Path::new(STAGING_DIR);
    let _ = std::fs::remove_dir_all(staging);
    let staged = match fetch_into(staging).await {
        Ok(()) if installed_version(&staging.join("tree")).as_deref() == Some(CRS_VERSION) => Ok(()),
        Ok(()) => Err(format!("the downloaded rules do not report CRS {CRS_VERSION}")),
        Err(e) => Err(e),
    };
    if let Err(e) = staged {
        let _ = std::fs::remove_dir_all(staging);
        return Err(format!("Could not download OWASP CRS {CRS_VERSION}: {e}"));
    }

    // The site configs that name the directory being left. In place, none change.
    let from = current.display().to_string();
    let mut originals: Vec<(PathBuf, String)> = Vec::new();
    if !in_place {
        let include = format!("Include {from}/");
        for entry in std::fs::read_dir(SITES_DIR).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|x| x != "conf") {
                continue;
            }
            match std::fs::read_to_string(&path) {
                Ok(body) if body.contains(&include) => originals.push((path, body)),
                _ => {}
            }
        }
    }

    let _ = std::fs::remove_dir_all(PREV_DIR);
    let swapped = if in_place {
        std::fs::rename(OWN_DIR, PREV_DIR)
            .map_err(|e| format!("set the old rules aside: {e}"))
            .and_then(|()| {
                std::fs::rename(staging.join("tree"), OWN_DIR).map_err(|e| {
                    let _ = std::fs::rename(PREV_DIR, OWN_DIR);
                    format!("move the new rules into {OWN_DIR}: {e}")
                })
            })
    } else {
        // Not a rule set (or `first_rule_set` would have found it): free the name.
        let _ = std::fs::remove_dir_all(OWN_DIR);
        std::fs::rename(staging.join("tree"), OWN_DIR)
            .map_err(|e| format!("move the new rules into {OWN_DIR}: {e}"))
            .and_then(|()| {
                originals.iter().try_for_each(|(path, body)| {
                    write_atomic(path, &repointed(body, &from, OWN_DIR))
                })
            })
    };

    let verdict = match swapped {
        Ok(()) => nginx_accepts().await,
        Err(e) => Err(e),
    };

    if let Err(e) = verdict {
        if in_place {
            let _ = std::fs::remove_dir_all(OWN_DIR);
            let _ = std::fs::rename(PREV_DIR, OWN_DIR);
        } else {
            for (path, body) in &originals {
                let _ = write_atomic(path, body);
            }
            let _ = std::fs::remove_dir_all(OWN_DIR);
        }
        // The reload may be what failed: leave nginx on the restored rules.
        let _ = crate::services::nginx::reload().await;
        let _ = std::fs::remove_dir_all(staging);
        return Err(format!("The rules were not changed. {e}"));
    }

    let _ = std::fs::remove_dir_all(PREV_DIR);
    let _ = std::fs::remove_dir_all(staging);
    let was = before.as_deref().map_or_else(|| "an unknown version".to_string(), |v| format!("CRS {v}"));
    tracing::info!("OWASP CRS upgraded from {was} to {CRS_VERSION}");
    Ok(format!("Updated the rules from {was} to OWASP CRS {CRS_VERSION}; nginx reloaded."))
}

/// The directory to include, downloading the rule set if there is none yet.
pub async fn ensure() -> Result<PathBuf, String> {
    let _one_at_a_time = FETCH.lock().await;
    if let Some(dir) = first_rule_set(&[OWN_DIR, LEGACY_DIR]) {
        return Ok(dir);
    }

    let staging = Path::new(STAGING_DIR);
    // Left behind only if an earlier attempt was interrupted.
    let _ = std::fs::remove_dir_all(staging);
    let result = match fetch_into(staging).await {
        Ok(()) => {
            // Not a rule set, or `first_rule_set` would have returned it.
            let _ = std::fs::remove_dir_all(OWN_DIR);
            std::fs::rename(staging.join("tree"), OWN_DIR)
                .map_err(|e| format!("move rules into {OWN_DIR}: {e}"))
        }
        Err(e) => Err(e),
    };
    let _ = std::fs::remove_dir_all(staging);
    result.map_err(|e| format!("Could not install OWASP CRS {CRS_VERSION}: {e}"))?;

    tracing::info!("OWASP CRS v{CRS_VERSION} installed in {OWN_DIR}");
    Ok(PathBuf::from(OWN_DIR))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setup_file_alone_is_not_a_rule_set() {
        let tmp = std::env::temp_dir().join(format!("dp-crs-{}", uuid::Uuid::new_v4()));
        let packaged = tmp.join("packaged");
        std::fs::create_dir_all(&packaged).unwrap();
        std::fs::write(packaged.join("crs-setup.conf"), "").unwrap();
        assert!(!is_rule_set(&packaged));

        std::fs::create_dir_all(packaged.join("rules")).unwrap();
        assert!(!is_rule_set(&packaged));
        std::fs::write(packaged.join("rules/a.conf"), "").unwrap();
        assert!(is_rule_set(&packaged));
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn reads_the_version_from_the_signature_not_the_comment() {
        let conf = "# - Producer: ModSecurity for Apache/2.9.1; OWASP_CRS/3.1.0.\n\
                    SecComponentSignature \"OWASP_CRS/4.25.0\"\n\
                    SecRule X \"y\" \"id:1,ver:'OWASP_CRS/9.9.9'\"\n";
        assert_eq!(version_in(conf).as_deref(), Some("4.25.0"));
        assert_eq!(version_in("# OWASP_CRS/4.1.0 only in a comment\n"), None);
        assert_eq!(version_in("SecComponentSignature \"other\"\n"), None);
    }

    #[test]
    fn versions_compare_numerically_and_unreadable_ones_never_win() {
        assert!(is_older("4.25.0", "4.25.2"));
        assert!(is_older("4.9.0", "4.25.2"));
        assert!(!is_older("4.25.2", "4.25.2"));
        assert!(!is_older("4.31.0", "4.25.2"));
        assert!(!is_older("4.x", "4.25.2"));
    }

    #[test]
    fn only_an_older_or_unlabelled_legacy_set_is_replaced() {
        let own = Path::new(OWN_DIR);
        let legacy = Path::new(LEGACY_DIR);
        assert!(needs_upgrade(own, Some("4.25.0")));
        assert!(!needs_upgrade(own, Some(CRS_VERSION)));
        assert!(!needs_upgrade(own, Some("99.0.0")));
        assert!(!needs_upgrade(own, None), "our own directory with no readable version is left alone");
        assert!(needs_upgrade(legacy, None), "an unlabelled set in the old location moves to ours");
        assert!(!needs_upgrade(legacy, Some(CRS_VERSION)));
    }

    #[test]
    fn a_site_config_follows_the_move_and_only_the_includes() {
        let conf = "Include /etc/modsecurity/modsecurity.conf\n\
                    Include /etc/modsecurity/crs/crs-setup.conf\n\
                    Include /etc/modsecurity/crs/rules/*.conf\n\
                    # a note about /etc/modsecurity/crs/ stays\n";
        let moved = repointed(conf, "/etc/modsecurity/crs", OWN_DIR);
        assert!(moved.contains(&format!("Include {OWN_DIR}/crs-setup.conf\n")));
        assert!(moved.contains(&format!("Include {OWN_DIR}/rules/*.conf\n")));
        assert!(moved.contains("Include /etc/modsecurity/modsecurity.conf\n"));
        assert!(moved.contains("# a note about /etc/modsecurity/crs/ stays\n"));
        assert_eq!(repointed(&moved, OWN_DIR, "/etc/modsecurity/crs"), conf);
    }

    #[test]
    fn drops_rule_901181_and_nothing_else() {
        let before = "SecRule A \"@eq 0\" \\\n    \"id:901180,\\\n    setvar:'x=0'\"\n\n";
        let target = "SecRule TX:a \"@eq 0\" \\\n    \"id:901181,\\\n    ctl:ruleRemoveTargetByTag=t;XML://@*,\\\n    ver:'v'\"\n";
        let after = "\nSecAction \\\n    \"id:901200,\\\n    nolog\"\n";
        let conf = format!("{before}{target}{after}");
        assert_eq!(without_rule_901181(&conf), Some(format!("{before}{after}")));
        assert_eq!(without_rule_901181(before), None);
    }
}
