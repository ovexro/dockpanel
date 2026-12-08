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
    fn drops_rule_901181_and_nothing_else() {
        let before = "SecRule A \"@eq 0\" \\\n    \"id:901180,\\\n    setvar:'x=0'\"\n\n";
        let target = "SecRule TX:a \"@eq 0\" \\\n    \"id:901181,\\\n    ctl:ruleRemoveTargetByTag=t;XML://@*,\\\n    ver:'v'\"\n";
        let after = "\nSecAction \\\n    \"id:901200,\\\n    nolog\"\n";
        let conf = format!("{before}{target}{after}");
        assert_eq!(without_rule_901181(&conf), Some(format!("{before}{after}")));
        assert_eq!(without_rule_901181(before), None);
    }
}
