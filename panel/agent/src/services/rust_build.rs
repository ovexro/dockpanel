//! Cargo executes repository code (including dependency build scripts). Treat the
//! entire compiler tree as untrusted, before linking the site's shared data.
mod egress;
mod gate;
pub(crate) use gate::Gate;
mod quota;

use super::{command_filter::rust_binary_relpath, files::PinnedDir};
use crate::safe_cmd::safe_command;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use uuid::Uuid;

pub(crate) const FLAG: &str = "--rust-build";
const MAX_BINARY: u64 = 256 * 1024 * 1024;
const LOG_BYTES: u64 = 16 * 1024;

#[derive(serde::Deserialize)]
pub(crate) struct Build {
    owner_id: String,
    cpu_quota: u32,
    app_command: String,
    bin: Option<String>,
    #[serde(skip)]
    pub(crate) gate: Gate,
}

fn valid_target(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

impl Build {
    fn target(&self) -> Result<(Uuid, String, String), String> {
        let owner = Uuid::parse_str(&self.owner_id).map_err(|_| "Invalid build owner")?;
        if owner.is_nil() || !(1..=800).contains(&self.cpu_quota) {
            return Err("Missing owner or invalid Rust build CPU quota".into());
        }
        let rel = rust_binary_relpath(&self.app_command)?;
        if rel.split('/').any(|s| s.starts_with('.')) || rel.split('/').next() == Some("storage") {
            return Err("Rust executable cannot replace hidden or shared paths".into());
        }
        let target = self
            .bin
            .as_deref()
            .unwrap_or_else(|| rel.rsplit('/').next().unwrap_or_default());
        if !valid_target(target) {
            return Err("Invalid Cargo binary target".into());
        }
        Ok((owner, target.to_owned(), rel))
    }

    pub(crate) async fn compile(&self, source: &Path) -> Result<String, String> {
        let (owner, target, rel) = self.target()?;
        for name in ["Cargo.toml", "Cargo.lock"] {
            if !fs::symlink_metadata(source.join(name)).is_ok_and(|m| m.is_file()) {
                return Err(format!("Rust builds require {name} at the repository root"));
            }
        }
        // Never expose the Git remote or deploy credentials to build scripts.
        fs::set_permissions(source.join(".git"), fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Cannot protect Git metadata: {e}"))?;
        let output = Staging::new(Path::new("/var/lib/dockpanel"))
            .map_err(|e| format!("Cannot prepare build output: {e}"))?;
        let log = output.0.join("cargo.log");
        let binary = output.0.join("binary");
        let socket = output.0.join("registry.sock");
        let listener = egress::listen(&socket).map_err(|e| format!("Registry socket: {e}"))?;
        let host_net = fs::metadata("/proc/self/ns/net")
            .map_err(|e| e.to_string())?
            .ino();
        let mut cmd = safe_command("systemd-run");
        // PID 1 reserves this name atomically. Two sites of one owner cannot
        // multiply the allowance, even across concurrent agent processes.
        cmd.args(["--wait", "--collect", "--quiet", "--service-type=exec"])
            .arg(format!("--unit=dockpanel-build-{}", owner.simple()))
            .arg(format!("-pCPUQuota={}%", self.cpu_quota))
            .args([
                "-pDynamicUser=yes",
                "-pNoNewPrivileges=yes",
                "-pCapabilityBoundingSet=",
                "-pProtectSystem=strict",
                "-pProtectHome=yes",
                "-pPrivateDevices=yes",
                "-pProtectProc=invisible",
                "-pProtectControlGroups=yes",
                "-pTemporaryFileSystem=/tmp:rw,size=512M,mode=1777",
                "-pPrivateNetwork=yes",
                "-pRestrictAddressFamilies=AF_INET AF_UNIX",
                "-pRestrictNamespaces=yes",
                "-pRestrictSUIDSGID=yes",
                "-pProtectKernelTunables=yes",
                "-pInaccessiblePaths=-/etc/dockpanel -/opt -/srv -/mnt -/media",
                "-pTemporaryFileSystem=/var:ro",
                "-pTemporaryFileSystem=/run:rw,size=4G,mode=1777",
                "-pMemoryMax=4G",
                "-pTasksMax=256",
                "-pLimitFSIZE=512M",
                "-pKillMode=control-group",
                "-pRuntimeMaxSec=1800",
                "-pTimeoutStopSec=10",
                "--working-directory=/run/src",
            ])
            .arg(format!("-pBindReadOnlyPaths={}:/run/src", source.display()))
            .arg(format!(
                "-pBindReadOnlyPaths={}:/run/registry.sock",
                socket.display()
            ))
            .arg(format!("-pStandardOutput=file:{}", binary.display()))
            .arg(format!("-pStandardError=file:{}", log.display()))
            .args([
                "--",
                "/usr/bin/env",
                "-i",
                "PATH=/usr/bin:/bin",
                "HOME=/run",
                "LANG=C.UTF-8",
                "CARGO_HOME=/run/cargo",
                "TMPDIR=/run",
                "/usr/local/bin/dockpanel-agent",
                FLAG,
            ])
            .arg(self.cpu_quota.to_string())
            .arg(&target)
            .arg(host_net.to_string())
            .kill_on_drop(true);
        self.gate.confirm("compile").await?;
        // The unit lifetime, not the client process, is the hard deadline.
        let result = tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(1840), cmd.output()) => result,
            _ = egress::serve(listener) => return Err("Registry proxy stopped".into()),
        }
        .map_err(|_| "Timed out waiting for Rust build unit")?
        .map_err(|e| format!("Cannot start CPU-limited build: {e}"))?;
        if !result.status.success() {
            let reason = log_tail(&log)
                .unwrap_or_else(|_| String::from_utf8_lossy(&result.stderr).into_owned());
            return Err(format!(
                "Rust build failed (CPU quota {}%): {reason}",
                self.cpu_quota
            ));
        }
        place_binary(&binary, source, &rel)
            .map_err(|e| format!("Cannot stage Rust binary: {e}"))?;
        self.gate.confirm("activate").await?;
        Ok(format!(
            "Built {target} with Cargo (CPU quota {}%) → ./{rel}",
            self.cpu_quota
        ))
    }
}

// Only PID 1 opens these files. The unprivileged process never sees the
// destination tree as writable, even if it replaces its entire target dir.
pub(crate) struct Staging(PathBuf);
impl Staging {
    pub(crate) fn source(&self) -> String {
        self.0.join("source").to_string_lossy().into_owned()
    }

    pub(crate) fn new(parent: &Path) -> io::Result<Self> {
        let path = parent.join(format!(".dockpanel-build-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn log_tail(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(
        file.metadata()?.len().saturating_sub(LOG_BYTES),
    ))?;
    let mut bytes = Vec::new();
    file.take(LOG_BYTES).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn place_binary(binary: &Path, source: &Path, rel: &str) -> io::Result<()> {
    let mut input = File::open(binary)?;
    let len = input.metadata()?.len();
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    if header != *b"\x7fELF" || len > MAX_BINARY {
        return Err(io::Error::other("expected an ELF executable up to 256 MiB"));
    }
    input.rewind()?;
    let (parent, leaf) = PinnedDir::open(source)?.parent_of(rel, true)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(parent.entry(leaf)?)?;
    if io::copy(&mut input, &mut file)? != len {
        return Err(io::Error::other("incomplete build artifact"));
    }
    file.set_permissions(fs::Permissions::from_mode(0o755))
}

/// Invoked *inside* the transient unit. Refuse to launch any tenant code until
/// the kernel reports the actual cgroup v2 ceiling, not just a successful D-Bus call.
pub(crate) async fn run(args: &[String]) -> Result<(), String> {
    let [percent, target, host_net] = args else {
        return Err("Expected quota and target".into());
    };
    let cpu: u32 = percent.parse().map_err(|_| "Invalid CPU quota")?;
    if rustix::process::geteuid().is_root() || !(1..=800).contains(&cpu) || !valid_target(target) {
        return Err("Refusing unsafe Rust build".into());
    }
    let group = fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    let path = group
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or("Rust builds require cgroup v2")?;
    let value = fs::read_to_string(Path::new("/sys/fs/cgroup").join(path).join("cpu.max"))
        .map_err(|e| format!("Cannot verify build CPU controller: {e}"))?;
    if !quota::enforced(&value, cpu) {
        return Err("Rust build CPU limit was not enforced".into());
    }
    let local_net = fs::metadata("/proc/self/ns/net")
        .map_err(|e| e.to_string())?
        .ino();
    if host_net
        .parse::<u64>()
        .ok()
        .is_none_or(|host| host == local_net)
    {
        return Err("Rust build network was not isolated".into());
    }
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|e| e.to_string())?;
    let proxy = listener.local_addr().map_err(|e| e.to_string())?;
    let mut cargo = tokio::process::Command::new("/usr/bin/cargo");
    cargo
        .env("CARGO_HTTP_PROXY", format!("http://{proxy}"))
        .args([
            "build",
            "--locked",
            "--release",
            "--target-dir",
            "/run/target",
            "--bin",
            target,
            "--jobs",
        ])
        .arg(cpu.div_ceil(100).to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true);
    let status = tokio::select! {
        result = cargo.status() => result,
        _ = egress::bridge(listener) => return Err("Cargo proxy stopped".into()),
    }
    .map_err(|e| format!("Cannot start system Cargo; install cargo, rustc and a linker: {e}"))?;
    if !status.success() {
        return Err(format!("Cargo exited with {status}"));
    }
    let mut file =
        super::files::SitePath::new(Path::new("/run"), &format!("target/release/{target}"))?
            .open_file()
            .map_err(|e| format!("Cannot read Cargo executable: {e}"))?;
    io::copy(&mut file, &mut io::stdout().lock()).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Build {
        Build {
            owner_id: Uuid::new_v4().to_string(),
            cpu_quota: 25,
            app_command: "./bin/server serve".into(),
            bin: None,
            gate: Gate::default(),
        }
    }

    #[test]
    fn target_is_one_argument_and_output_stays_in_the_release() {
        let mut build = spec();
        let (_, target, rel) = build.target().unwrap();
        assert_eq!((target.as_str(), rel.as_str()), ("server", "bin/server"));
        build.bin = Some("api-2".into());
        assert_eq!(build.target().unwrap().1, "api-2");
        for path in [
            "/bin/server",
            "../escape",
            "storage/foo",
            ".git/config",
            "./.env",
        ] {
            build.app_command = path.into();
            assert!(build.target().is_err(), "{path}");
        }
        for value in ["", "--jobs", "a b", "a/b", "bin;exit", ".."] {
            assert!(!valid_target(value));
        }
        assert!(
            Build {
                cpu_quota: 0,
                ..spec()
            }
            .target()
            .is_err()
        );
        assert!(
            Build {
                cpu_quota: 801,
                ..spec()
            }
            .target()
            .is_err()
        );
        assert!(
            Build {
                owner_id: "not-an-owner".into(),
                ..spec()
            }
            .target()
            .is_err()
        );
    }

    #[test]
    fn artifact_never_follows_a_repository_link_or_replaces_a_file() {
        let dir = Staging::new(&std::env::temp_dir()).unwrap();
        let binary = dir.0.join("result");
        fs::write(&binary, b"\x7fELFtest").unwrap();
        let src = dir.0.join("source");
        fs::create_dir(&src).unwrap();
        std::os::unix::fs::symlink(&dir.0, src.join("link")).unwrap();
        assert!(place_binary(&binary, &src, "link/server").is_err());
        assert!(!dir.0.join("server").exists());
        place_binary(&binary, &src, "bin/server").unwrap();
        assert!(place_binary(&binary, &src, "bin/server").is_err());
        assert_eq!(fs::read(src.join("bin/server")).unwrap(), b"\x7fELFtest");
    }

    // Opt in only on a disposable Linux host with this revision installed.
    #[tokio::test]
    #[ignore = "requires root, systemd, cgroup v2, the installed agent and system Cargo"]
    async fn cargo_build_script_sees_the_kernel_limit_and_isolated_source() {
        let dir = Staging::new(&std::env::temp_dir()).unwrap();
        let source = PathBuf::from(dir.source());
        fs::create_dir_all(source.join("src")).unwrap();
        fs::create_dir(source.join(".git")).unwrap();
        fs::write(source.join(".git/config"), "private").unwrap();
        fs::write(
            source.join("Cargo.toml"),
            "[package]\nname='server'\nversion='1.0.0'\nedition='2021'\n",
        )
        .unwrap();
        fs::write(
            source.join("Cargo.lock"),
            "version = 3\n[[package]]\nname='server'\nversion='1.0.0'\n",
        )
        .unwrap();
        fs::write(source.join("src/main.rs"), "fn main() {}").unwrap();
        fs::write(source.join("build.rs"), r#"fn main() {
            use std::{fs, path::Path};
            let group = fs::read_to_string("/proc/self/cgroup").unwrap();
            let path = group.trim().strip_prefix("0::/").unwrap();
            let max = fs::read_to_string(Path::new("/sys/fs/cgroup").join(path).join("cpu.max")).unwrap();
            assert_eq!(max.trim(), "25000 100000");
            assert!(fs::read(".git/config").is_err());
            assert!(fs::write("overwrite", "no").is_err());
            assert!(!Path::new("/var/www").exists());
        }"#).unwrap();
        let mut build = spec();
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        build.gate = Gate::start(tx);
        let approvals = tokio::spawn(async move {
            for step in ["compile", "activate", "compile"] {
                let request = rx.await.unwrap();
                assert_eq!(request["confirm"], step);
                let (tx, next) = tokio::sync::oneshot::channel();
                assert!(Gate::resume(
                    Uuid::parse_str(request["ticket"].as_str().unwrap()).unwrap(),
                    tx
                ));
                rx = next;
            }
            rx
        });
        let result = build.compile(&source).await.unwrap();
        assert!(result.contains("25%"));
        let path = source.join("bin/server");
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o755);
        fs::remove_file(&path).unwrap();
        fs::write(
            source.join("src/main.rs"),
            "compile_error!(\"intentional failure\");",
        )
        .unwrap();
        assert!(
            build
                .compile(&source)
                .await
                .unwrap_err()
                .contains("intentional failure")
        );
        let _reply = approvals.await.unwrap();
        assert!(!path.exists());
    }
}
