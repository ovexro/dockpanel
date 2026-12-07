//! Safe command execution helpers.
//!
//! Every child process spawned by the agent MUST use these helpers instead of
//! raw `Command::new()`.  They call `.env_clear()` and set a minimal, safe
//! environment so that inherited variables like `LD_PRELOAD`, `LD_LIBRARY_PATH`,
//! or a tampered `PATH` cannot be used to hijack child processes.

/// Minimal safe PATH containing only system directories.
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Config directory handed to every docker CLI invocation.
///
/// The agent unit runs `ProtectHome=yes`, so the `HOME=/root` these helpers set
/// is an empty read-only mount inside the sandbox. The docker CLI creates
/// `$HOME/.docker` on first use, and `docker build` does not tolerate failing to
/// — it aborts with `mkdir /root/.docker: read-only file system`. That took down
/// every Dockerfile-based git deploy on every hardened install (s261): the clone
/// succeeded, the build never ran once. Point the CLI at a directory that IS in
/// the unit's `ReadWritePaths` instead of widening the sandbox. Set here rather
/// than at a call site because `env_clear()` means a unit-level `Environment=`
/// would never reach the child, and because ~77 docker invocations share these
/// helpers — one of them silently missing it is exactly the drift that hid this.
pub const DOCKER_CONFIG_DIR: &str = "/var/lib/dockpanel/docker";

/// Create an async `tokio::process::Command` with a sanitized environment.
///
/// The child process starts with an **empty** environment and only receives:
/// - `PATH`  – system directories only
/// - `HOME`  – `/root`
/// - `LANG`  – `C.UTF-8`
/// - `LC_ALL` – `C.UTF-8`
/// - `DOCKER_CONFIG` – a writable dir, since `HOME` is not one under the sandbox
///
/// Callers that need additional env vars (e.g. `PGPASSWORD`) should add them
/// via `.env("KEY", "value")` **after** calling this function.
/// The identity every site's PHP-FPM pool and site shell already run as.
/// `www-data` on Debian and Ubuntu, `apache` on the RHEL family.
pub fn web_user_name() -> &'static str {
    crate::services::host_env::php_site_owner().0
}

pub(crate) fn web_ids() -> std::io::Result<(u32, u32)> {
    let name = std::ffi::CString::new(web_user_name()).expect("constant without NUL");
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer refers to a live local of the size passed.
    let rc = unsafe {
        libc::getpwnam_r(name.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found)
    };
    if rc != 0 || found.is_null() {
        return Err(std::io::Error::other(format!("user {} not found", web_user_name())));
    }
    Ok((pwd.pw_uid, pwd.pw_gid))
}

/// [`safe_command`] run as the web user, for anything that EXECUTES content a
/// site owner can write (PHP in a site tree, a tenant's cron line). Run as
/// root, such a command hands the host to whoever can edit that one file.
///
/// Fails closed: without the web user there is no command at all. Dropping is
/// done with setuid on the child, not `sudo`, which the unit's
/// `NoNewPrivileges=` is entitled to refuse; std also clears root's
/// supplementary groups when a uid is set.
pub fn web_command(binary: &str) -> std::io::Result<tokio::process::Command> {
    let (uid, gid) = web_ids()?;
    Ok(command_as(uid, gid, binary))
}

/// [`web_command`] for something that runs inside one site's tree: as the user
/// that owns it, which for an SFTP site is not the web user.
pub fn site_command(dir: &str, binary: &str) -> std::io::Result<tokio::process::Command> {
    let (uid, gid) = crate::services::site_user::of_path(std::path::Path::new(dir))
        .ok_or_else(|| std::io::Error::other("no user for this site"))?
        .ids();
    Ok(command_as(uid, gid, binary))
}

fn command_as(uid: u32, gid: u32, binary: &str) -> tokio::process::Command {
    let mut cmd = safe_command(binary);
    cmd.env("HOME", "/nonexistent");
    cmd.env_remove("DOCKER_CONFIG");
    cmd.current_dir("/");
    cmd.uid(uid).gid(gid);
    cmd
}

pub fn safe_command(binary: &str) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(binary);
    cmd.env_clear();
    cmd.env("PATH", SAFE_PATH);
    cmd.env("HOME", "/root");
    cmd.env("LANG", "C.UTF-8");
    cmd.env("LC_ALL", "C.UTF-8");
    cmd.env("DOCKER_CONFIG", DOCKER_CONFIG_DIR);
    cmd
}

/// Create a synchronous `std::process::Command` with a sanitized environment.
///
/// Same safety guarantees as [`safe_command`] but for blocking contexts
/// (e.g. `app_process.rs` which writes systemd units synchronously).
pub fn safe_command_sync(binary: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(binary);
    cmd.env_clear();
    cmd.env("PATH", SAFE_PATH);
    cmd.env("HOME", "/root");
    cmd.env("LANG", "C.UTF-8");
    cmd.env("LC_ALL", "C.UTF-8");
    cmd.env("DOCKER_CONFIG", DOCKER_CONFIG_DIR);
    cmd
}

/// Directory the transient unit's captured output is staged in.
///
/// Must live under a path PID1 itself may write. `/tmp` is NOT usable: on the
/// RHEL family PID1 runs as `init_t` and writing a `tmp_t` file is denied
/// (measured on Rocky 9.8). `/var/lib/dockpanel` is `var_lib_t`, which is
/// allowed, and is already in the agent unit's `ReadWritePaths` so the agent
/// can read the result back.
const CAPTURE_DIR: &str = "/var/lib/dockpanel/run";

/// The filesystem path capture logic actually writes to.
///
/// Identical to [`CAPTURE_DIR`] in production. Under `cargo test` it
/// resolves instead to a scratch directory under the process's own temp
/// dir: `cargo test` runs unprivileged (concretely: GitHub Actions' runner
/// user), which cannot `create_dir_all` anything under `/var/lib` — every
/// `DockerEnvFile` test failed with `PermissionDenied` in CI from the
/// moment those tests started actually calling `.new()` (v2.201.0) because
/// nothing distinguished a test run from a production one. `CAPTURE_DIR`
/// itself stays the literal production path so the RHEL SELinux pin below
/// keeps measuring what actually ships.
///
/// Branches on the `cfg!(test)` macro rather than a `#[cfg(test)]`
/// attribute deliberately: an attribute would put the literal token
/// `#[cfg(test)]` ahead of the real `#[cfg(test)] mod tests` block this
/// file already ends with, and every pin suite that reads this file treats
/// the FIRST such token as "everything after this is test code, stop
/// measuring" — see reference_dockpanel_ops_p7's mid-file cfg(test) gate.
fn capture_dir() -> std::path::PathBuf {
    if cfg!(test) {
        std::env::temp_dir().join("dockpanel-test-capture")
    } else {
        std::path::PathBuf::from(CAPTURE_DIR)
    }
}

/// Counter making capture filenames unique within a process.
static CAPTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A command that runs outside the agent's `ProtectSystem=strict` sandbox in a
/// transient systemd unit.
///
/// PID1 spawns the unit in its own mount namespace, so the inner binary sees
/// the full filesystem read-write — necessary for commands like
/// `apt-get`/`dnf install` that must write to `/var/cache/apt`,
/// `/var/lib/dpkg`, `/var/lib/rpm` and `/usr`, none of which are in the agent
/// unit's `ReadWritePaths`.
///
/// # Why this is not just a `Command` with `--pipe`
///
/// It used to be, and **that made every package operation fail on the entire
/// RHEL family** (s266 found the wall; s267 root-caused it). `systemd-run
/// --pipe` passes the caller's stdin/stdout/stderr **as file descriptors over
/// D-Bus**. On RHEL the system bus is `dbus-broker` (`system_dbusd_t`), and
/// SELinux checks the *receiver's* access to a passed object via its
/// `file_receive` hook. Receiving a writable pipe labelled
/// `unconfined_service_t` — the label every systemd service's pipes carry — is
/// denied, so the broker drops the connection and `systemd-run` reports:
///
///     Failed to start transient service unit: Connection reset by peer
///
/// The rule is `dontaudit`ed, so **nothing is logged**; the denial is only
/// visible after `semodule -DB`, and `ausearch` did not surface it even then
/// (grep `/var/log/audit/audit.log` directly). The same command works from a
/// *shell* because a shell's pipes are labelled `unconfined_t`, which policy
/// permits — that is the whole of the shell-vs-service discriminator.
///
/// So we never pass a descriptor. `-p StandardOutput=file:…` has PID1 open the
/// capture files itself, and `--wait` still propagates the inner command's exit
/// status. This path is used on **every** distro, not just RHEL: a second code
/// path exercised only on a family we do not develop on is exactly how the
/// original defect survived (#93d).
///
/// Env vars passed via `extra_env` reach the inner binary as `--setenv=K=V`.
/// The defaults (PATH, HOME, LANG, LC_ALL, DEBIAN_FRONTEND, DOCKER_CONFIG) are
/// always set so it does not inherit PID1's wider environment.
/// Escape a literal `$` for the inner command's argv, live-verified necessary
/// on a fresh VPS: `systemd-run` turns the trailing argv into the transient
/// unit's own `ExecStart=`, which systemd's unit-file grammar subjects to
/// `$VAR`/`${VAR}` environment-variable expansion — undocumented for
/// `systemd-run`'s own command line, but real. An argument like a SHA-crypt
/// hash (`$6$salt$hash`) silently loses everything from the first unset `$6`
/// onward, which does not fail loudly: the wrapped command just receives
/// fewer/garbled arguments and reports its own generic usage error, with
/// nothing in this codebase pointing at the real cause. systemd's own escape
/// for a literal `$` is `$$` (confirmed empirically: `$$6$$abc$$def` round-
/// trips to `$6$abc$def` through this exact systemd-run invocation shape).
/// Every argument passed through [`UnsandboxedCommand::arg`]/`args` (and the
/// sync sibling) is escaped here so no future caller has to know this.
fn escape_dollar_for_systemd_run(a: &std::ffi::OsStr) -> std::ffi::OsString {
    match a.to_str() {
        Some(s) if s.contains('$') => std::ffi::OsString::from(s.replace('$', "$$")),
        _ => a.to_os_string(),
    }
}

/// Lock file every package-changing command holds while it runs.
const PACKAGE_LOCK: &str = "/run/dockpanel-package.lock";

/// How much longer [`UnsandboxedCommand::output_with_timeout`] waits for a
/// package command, which may spend that time queued behind another one.
const PACKAGE_QUEUE_ALLOWANCE: std::time::Duration = std::time::Duration::from_secs(600);

/// Whether `inner` (the command after systemd-run's `--`) changes packages,
/// repositories or the package index. Queries must answer `false`: they would
/// otherwise wait behind every running install.
fn changes_packages(inner: &[std::ffi::OsString]) -> bool {
    let words: Vec<String> = inner
        .iter()
        .flat_map(|a| {
            a.to_string_lossy()
                .split(|c: char| c.is_whitespace() || ";&|(){}'\"".contains(c))
                .filter(|w| !w.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect();
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    // Repository setup scripts run the package manager themselves.
    if has(&["add-apt-repository"]) || words.iter().any(|w| w.contains("nodesource.com/setup_")) {
        return true;
    }
    has(&["apt-get", "apt", "dnf", "yum"])
        && has(&[
            "install", "reinstall", "remove", "purge", "autoremove", "upgrade", "dist-upgrade",
            "update", "clean", "enable", "reset",
        ])
}

/// Make a package-changing command take [`PACKAGE_LOCK`] first.
///
/// Neither dnf nor apt queues safely. dnf locks download and transaction
/// separately, so of two overlapping installs the first to finish deletes
/// cached rpms the second still needs, or installs what the second had already
/// planned to install; apt-get simply fails on the dpkg lock. The lock is
/// taken INSIDE the transient unit, so it is held exactly as long as the work
/// runs, even if the request that started it is gone. `-o` keeps the lock out
/// of processes a package script leaves behind.
///
/// Returns whether the command is a package-changing one.
fn serialise_package_ops(argv: &mut Vec<std::ffi::OsString>) -> bool {
    let Some(sep) = argv.iter().position(|a| a == "--") else {
        return false;
    };
    let inner = &argv[sep + 1..];
    if inner.first().is_some_and(|a| a == "flock") {
        return true;
    }
    if !changes_packages(inner) {
        return false;
    }
    argv.splice(sep + 1..sep + 1, ["flock", "-o", PACKAGE_LOCK].map(std::ffi::OsString::from));
    true
}

/// Binaries that leave the transient unit's SELinux domain when exec'd: the
/// shadow-utils (`useradd` and friends run as `useradd_t`/`groupadd_t`) and the
/// labelling tools (`restorecon`/`setfiles` run as `setfiles_t`). All are
/// short-lived and none daemonises.
const DOMAIN_TRANSITIONING: &[&str] = &[
    "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "restorecon", "setfiles",
    "semanage",
];

/// What the shell runs, with the real command as `"$@"`.
///
/// Written with plain `$`; [`pipe_capture`] doubles every `$` because systemd
/// expands `$VAR` in a transient unit's command line (see
/// [`escape_dollar_for_systemd_run`]).
///
/// Plain pipelines, not `>(...)` process substitutions: bash 5.1 (EL9) does not
/// reliably `wait` for those, and 5 of 30 measured runs lost the output because
/// the unit stopped before `cat` had written it. Every member of a pipeline is
/// waited for. The command's stderr goes to the inner `cat`, its stdout through
/// fd 3 to the outer one; `PIPESTATUS[0]` carries its exit code out of both.
const PIPE_CAPTURE_SCRIPT: &str =
    r#"{ "$@" 2>&1 1>&3 3>&- | cat >&2; exit ${PIPESTATUS[0]}; } 3>&1 | cat; exit ${PIPESTATUS[0]}"#;

/// Route the output of a domain-transitioning binary through pipes, not
/// straight into the capture files.
///
/// # Why
///
/// The capture files are opened by PID1 (`StandardOutput=file:`). On an
/// enforcing RHEL-family host the command then inherits that descriptor, and
/// the moment it transitions into `useradd_t`/`groupadd_t`/`setfiles_t` SELinux
/// denies the write: 2 AVCs per call, and the command's own stdout/stderr never
/// reaches us. The exit code survives, so nothing fails, but the error text
/// ("user already exists") is gone. Measured on AlmaLinux 9.8 (s22):
///
/// * the file is labelled by PID1's `type_transition` (`init_var_lib_t`, or
///   `init_var_run_t` under /run), so moving [`CAPTURE_DIR`] does not help;
/// * pre-labelling the file `var_run_t` fixes `useradd_t` and `setfiles_t` but
///   `groupadd_t` stays denied;
/// * no label exists that PID1 and all of those domains may write.
///
/// A pipe made by the unit's own shell is labelled with the shell's domain, and
/// a domain transition always keeps access to its parent's inherited pipes (the
/// same reason the command works from an interactive shell). The shell's `cat`
/// children then write the capture files. 0 AVC, exit code and the stdout/stderr
/// split are preserved.
///
/// Only the listed binaries get this: waiting for the pipes to drain would hang
/// on a command that leaves a background process holding its stdout (`apt`,
/// `dnf`, `sh -c '... &'`), which a plain file descriptor never did.
fn pipe_capture(argv: &mut Vec<std::ffi::OsString>) {
    let Some(sep) = argv.iter().position(|a| a == "--") else {
        return;
    };
    let Some(first) = argv.get(sep + 1) else {
        return;
    };
    let name = std::path::Path::new(first)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !DOMAIN_TRANSITIONING.contains(&name.as_str()) {
        return;
    }
    let script = std::ffi::OsString::from(PIPE_CAPTURE_SCRIPT.replace('$', "$$"));
    argv.splice(
        sep + 1..sep + 1,
        [
            std::ffi::OsString::from("/bin/bash"),
            std::ffi::OsString::from("-c"),
            script,
            std::ffi::OsString::from("dockpanel-capture"),
        ],
    );
}

pub struct UnsandboxedCommand {
    argv: Vec<std::ffi::OsString>,
}

impl UnsandboxedCommand {
    fn new(binary: &str, extra_env: &[(&str, &str)]) -> Self {
        Self {
            argv: unsandboxed_prefix(binary, extra_env),
        }
    }

    /// Append one argument to the **inner** binary.
    pub fn arg<S: AsRef<std::ffi::OsStr>>(&mut self, a: S) -> &mut Self {
        self.argv.push(escape_dollar_for_systemd_run(a.as_ref()));
        self
    }

    /// Append several arguments to the **inner** binary.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        for a in args {
            self.argv.push(escape_dollar_for_systemd_run(a.as_ref()));
        }
        self
    }

    /// Run to completion, returning the inner command's status and output.
    pub async fn output(&mut self) -> std::io::Result<std::process::Output> {
        serialise_package_ops(&mut self.argv);
        pipe_capture(&mut self.argv);
        let cap = Capture::new()?;
        let mut cmd = tokio::process::Command::new("systemd-run");
        cmd.env_clear();
        cmd.env("PATH", SAFE_PATH);
        cmd.args(cap.properties());
        cmd.args(&self.argv);
        // Callers building the inner argv have no way to reach this
        // `Command` themselves, so `kill_on_drop` must be set HERE — the one
        // place that can. Without it, a caller-side `tokio::time::timeout`
        // around this future does not kill `systemd-run` on expiry: the
        // future is dropped, but the child (and whatever it started via
        // `--wait`) keeps running orphaned. Same class as every
        // caller-missing-`.kill_on_drop(true)` bug already fixed on the
        // `safe_command`-built path (s446-s457).
        cmd.kill_on_drop(true);
        let raw = cmd.output().await?;
        Ok(cap.finish(raw))
    }

    /// Run to completion within `timeout`, and make sure the PRIVILEGED WORK
    /// ITSELF stops when the timeout fires — not merely the local process
    /// that was waiting on it.
    ///
    /// # Why [`Self::output`] plus a caller-side `tokio::time::timeout` is not enough
    ///
    /// `kill_on_drop(true)` on the local `systemd-run` client (see
    /// [`Self::output`]) only kills the WAITER. The privileged command itself
    /// runs inside a *separate* systemd transient unit, started by PID1 in
    /// its own cgroup and fully decoupled from this process's lifecycle —
    /// that decoupling is the entire reason `--wait` has to exist at all (it
    /// is `systemd-run` polling the unit on our behalf, not a parent/child
    /// relationship the kernel would tear down together). So when a caller
    /// wraps [`Self::output`] in `tokio::time::timeout(...)` and it fires,
    /// dropping that future kills the local `systemd-run` client and
    /// **nothing else**: a hung `apt-get`/`dnf` transaction inside the
    /// transient unit keeps running, orphaned, with no process left anywhere
    /// that could ever notice or reap it. Live-proven in a prior session:
    /// killing the local `systemd-run` PID left the transient unit
    /// `active (running)` in `systemctl status`, indefinitely.
    ///
    /// Stopping the right thing on expiry requires knowing the unit's own
    /// name, so this method assigns it a caller-known one up front via
    /// `--unit=NAME` — which composes fine alongside `--collect` (that flag
    /// only means "discard the unit's state once it exits, whatever the
    /// outcome"; it says nothing about how the unit is named) — instead of
    /// leaving naming to `--collect`'s own auto-generated scheme, which no
    /// caller could predict or act on. On timeout, it then asks systemd to
    /// stop that exact unit directly.
    ///
    /// Cleanup is deliberately best-effort and fire-and-forget
    /// (`systemctl stop --no-block`, result discarded, run as a detached
    /// task rather than awaited): this function's contract to its caller is
    /// already broken the moment the timeout fires, and a cleanup step that
    /// itself blocks or fails must never delay or mask the timeout error the
    /// caller is already waiting on.
    pub async fn output_with_timeout(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<std::process::Output, String> {
        // Name the unit first: `binary` must be the real command, not `flock`.
        let (binary, unit) = insert_unit_arg(&mut self.argv);
        let timeout = if serialise_package_ops(&mut self.argv) {
            timeout + PACKAGE_QUEUE_ALLOWANCE
        } else {
            timeout
        };

        match tokio::time::timeout(timeout, self.output()).await {
            Ok(Ok(out)) => Ok(out),
            Ok(Err(e)) => Err(format!("{binary} could not be run: {e}")),
            Err(_) => {
                let stop_unit = unit.clone();
                tokio::spawn(async move {
                    let _ = safe_command("systemctl")
                        .args(["stop", "--no-block", &stop_unit])
                        .output()
                        .await;
                });
                Err(format!(
                    "{binary} timed out after {}s (unit {unit}) and was asked to stop in the \
                     background",
                    timeout.as_secs()
                ))
            }
        }
    }

    /// Spawn and stream the inner command's output line by line as it is
    /// produced, instead of buffering it all.
    ///
    /// The system-updates endpoint streams `apt-get` progress to the browser
    /// over NDJSON, which `--pipe` used to provide for free. Output now lands
    /// in the capture files, so we tail them. stdout and stderr are merged into
    /// one ordered-per-stream channel, which is what that endpoint already did
    /// with its two reader tasks.
    pub fn spawn_streaming(&mut self) -> std::io::Result<StreamingRun> {
        serialise_package_ops(&mut self.argv);
        let cap = Capture::new()?;
        let mut cmd = tokio::process::Command::new("systemd-run");
        cmd.env_clear();
        cmd.env("PATH", SAFE_PATH);
        cmd.args(cap.properties());
        cmd.args(&self.argv);
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::piped());
        cmd.kill_on_drop(true);
        let mut child = cmd.spawn()?;

        let (tx, lines) = tokio::sync::mpsc::channel::<String>(128);
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut tails = vec![
            tokio::spawn(tail_lines(cap.out.clone(), tx.clone(), done.clone())),
            tokio::spawn(tail_lines(cap.err.clone(), tx.clone(), done.clone())),
        ];
        // systemd-run's OWN stderr must be drained, not merely piped: under
        // --quiet it is silent unless the transient unit cannot be started at
        // all, and that message is then the only explanation the user would
        // ever get. Leaving it unread would also let a full pipe buffer block
        // the process we are waiting on.
        if let Some(own_err) = child.stderr.take() {
            let tx_own = tx.clone();
            tails.push(tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let mut l = tokio::io::BufReader::new(own_err).lines();
                while let Ok(Some(line)) = l.next_line().await {
                    if tx_own.send(line).await.is_err() {
                        break;
                    }
                }
            }));
        }
        drop(tx);

        let (status_tx, status) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let result = child.wait().await;
            // Set the flag BEFORE joining, so each tailer performs one final
            // read after the process is gone and cannot lose a trailing line.
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            for t in tails {
                let _ = t.await;
            }
            cap.cleanup();
            let _ = status_tx.send(result);
        });

        Ok(StreamingRun { lines, status })
    }
}

/// A running [`UnsandboxedCommand`] whose output is being streamed.
///
/// Drain `lines` to completion first — it closes once the inner command has
/// exited and its output has been fully read — then await [`Self::status`].
pub struct StreamingRun {
    pub lines: tokio::sync::mpsc::Receiver<String>,
    status: tokio::sync::oneshot::Receiver<std::io::Result<std::process::ExitStatus>>,
}

impl StreamingRun {
    /// The inner command's exit status, once it has finished.
    pub async fn status(self) -> std::io::Result<std::process::ExitStatus> {
        match self.status.await {
            Ok(r) => r,
            Err(_) => Err(std::io::Error::other("status channel closed")),
        }
    }
}

/// Follow a capture file, emitting complete lines as they appear.
///
/// `done` is checked *before* each read so that the read which observes it set
/// is guaranteed to happen after the writer exited — otherwise the last line of
/// an install would be dropped whenever it arrived inside the poll interval.
async fn tail_lines(
    path: std::path::PathBuf,
    tx: tokio::sync::mpsc::Sender<String>,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut pos: u64 = 0;
    let mut carry = String::new();
    loop {
        let finished = done.load(std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut f) = tokio::fs::File::open(&path).await {
            if f.seek(std::io::SeekFrom::Start(pos)).await.is_ok() {
                let mut buf = Vec::new();
                if let Ok(n) = f.read_to_end(&mut buf).await {
                    if n > 0 {
                        pos += n as u64;
                        carry.push_str(&String::from_utf8_lossy(&buf));
                        while let Some(i) = carry.find('\n') {
                            let line: String = carry.drain(..=i).collect();
                            if tx
                                .send(line.trim_end_matches(['\n', '\r']).to_string())
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            }
        }
        if finished {
            if !carry.is_empty() {
                let _ = tx.send(carry).await;
            }
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Synchronous sibling of [`UnsandboxedCommand`] for blocking contexts
/// (e.g. `services/smtp.rs::ensure_msmtp` which installs msmtp via apt).
pub struct UnsandboxedCommandSync {
    argv: Vec<std::ffi::OsString>,
}

impl UnsandboxedCommandSync {
    fn new(binary: &str, extra_env: &[(&str, &str)]) -> Self {
        Self {
            argv: unsandboxed_prefix(binary, extra_env),
        }
    }

    /// Append one argument to the **inner** binary.
    pub fn arg<S: AsRef<std::ffi::OsStr>>(&mut self, a: S) -> &mut Self {
        self.argv.push(escape_dollar_for_systemd_run(a.as_ref()));
        self
    }

    /// Append several arguments to the **inner** binary.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        for a in args {
            self.argv.push(escape_dollar_for_systemd_run(a.as_ref()));
        }
        self
    }

    /// Run to completion, returning the inner command's status and output.
    pub fn output(&mut self) -> std::io::Result<std::process::Output> {
        pipe_capture(&mut self.argv);
        let cap = Capture::new()?;
        let mut cmd = std::process::Command::new("systemd-run");
        cmd.env_clear();
        cmd.env("PATH", SAFE_PATH);
        cmd.args(cap.properties());
        cmd.args(&self.argv);
        let raw = cmd.output()?;
        Ok(cap.finish(raw))
    }
}

/// The `systemd-run` argv shared by both flavours, up to and including the
/// inner binary. Deliberately carries **no** `--pipe`: see [`UnsandboxedCommand`].
fn unsandboxed_prefix(binary: &str, extra_env: &[(&str, &str)]) -> Vec<std::ffi::OsString> {
    let mut argv: Vec<std::ffi::OsString> = Vec::new();
    let mut push = |s: String| argv.push(std::ffi::OsString::from(s));
    push("--quiet".into());
    push("--wait".into());
    push("--collect".into());
    push(format!("--setenv=PATH={SAFE_PATH}"));
    push("--setenv=HOME=/root".into());
    push("--setenv=LANG=C.UTF-8".into());
    push("--setenv=LC_ALL=C.UTF-8".into());
    push("--setenv=DEBIAN_FRONTEND=noninteractive".into());
    push(format!("--setenv=DOCKER_CONFIG={DOCKER_CONFIG_DIR}"));
    for (k, v) in extra_env {
        push(format!("--setenv={k}={v}"));
    }
    push("--".into());
    push(binary.to_string());
    argv
}

/// Give the transient unit a caller-known name and return `(inner binary,
/// unit name)`, so [`UnsandboxedCommand::output_with_timeout`] knows what to
/// tell systemd to stop if the timeout fires.
///
/// Pulled out as its own pure function — rather than living inline in
/// `output_with_timeout` — so the insertion point and the name generator's
/// collision safety can be unit-tested directly against a plain `argv`
/// vector, without spawning a real `systemd-run` child (which the test
/// environment may not even have installed).
///
/// `unsandboxed_prefix` pushes exactly one `--` — immediately before the
/// inner binary — and does so before any caller `.arg()`/`.args()` call can
/// add more argv entries, so the FIRST `--` in `argv` is always that
/// separator, regardless of how many `--setenv=` entries `extra_env`
/// produced ahead of it. Scanning for it, rather than assuming a fixed
/// index, is what keeps this correct as `extra_env` varies the offset.
/// `--unit=NAME` is inserted immediately BEFORE it so systemd-run reads it as
/// one of its own options rather than passing it through to the inner
/// binary.
fn insert_unit_arg(argv: &mut Vec<std::ffi::OsString>) -> (String, String) {
    let sep = argv
        .iter()
        .position(|a| a == "--")
        .expect("unsandboxed_prefix always pushes a `--` separator");
    let binary = argv
        .get(sep + 1)
        .map(|b| b.to_string_lossy().into_owned())
        .unwrap_or_default();
    // 32 lowercase hex chars, no hyphens — a shape `--unit=` and later
    // `systemctl stop` both accept without quoting concerns. Matches the
    // `.simple()` convention `routes/ssl_registry.rs` already uses for the
    // same "unique, filesystem/argv-safe token" need.
    let unit = format!("dockpanel-op-{}", uuid::Uuid::new_v4().simple());
    argv.insert(sep, std::ffi::OsString::from(format!("--unit={unit}")));
    (binary, unit)
}

/// A pair of files PID1 writes the transient unit's stdout/stderr into.
///
/// Created 0600 *before* the run — package output can carry credentials, and
/// systemd's `file:` scheme would otherwise create them 0644.
struct Capture {
    out: std::path::PathBuf,
    err: std::path::PathBuf,
}

impl Capture {
    fn new() -> std::io::Result<Self> {
        std::fs::create_dir_all(capture_dir())?;
        let _ = std::fs::set_permissions(
            capture_dir(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        );
        Self::sweep_stale();
        let n = CAPTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = format!("{}-{}", std::process::id(), n);
        let out = capture_dir().join(format!("{base}.out"));
        let err = capture_dir().join(format!("{base}.err"));
        for p in [&out, &err] {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(p)?;
        }
        Ok(Self { out, err })
    }

    /// A run abandoned mid-flight (the callers wrap these in
    /// `tokio::time::timeout`) leaves its pair behind. Drop anything older than
    /// an hour so a box that times out repeatedly does not accumulate them.
    fn sweep_stale() {
        let Ok(entries) = std::fs::read_dir(capture_dir()) else {
            return;
        };
        let cutoff = std::time::Duration::from_secs(3600);
        for e in entries.flatten() {
            let stale = e
                .metadata()
                .and_then(|m| m.modified())
                .map(|t| t.elapsed().map(|d| d > cutoff).unwrap_or(false))
                .unwrap_or(false);
            if stale {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    fn properties(&self) -> Vec<String> {
        vec![
            "-p".into(),
            format!("StandardOutput=file:{}", self.out.display()),
            "-p".into(),
            format!("StandardError=file:{}", self.err.display()),
        ]
    }

    /// Swap `systemd-run`'s own (empty) output for what the inner binary wrote.
    ///
    /// `systemd-run`'s own stderr is appended rather than discarded: when the
    /// transient unit cannot be started at all, that string is the only
    /// diagnostic there is, and the capture files stay empty.
    /// Remove the pair without reading it — the streaming path has already
    /// delivered every line to its caller.
    fn cleanup(self) {
        let _ = std::fs::remove_file(&self.out);
        let _ = std::fs::remove_file(&self.err);
    }

    fn finish(self, raw: std::process::Output) -> std::process::Output {
        let stdout = std::fs::read(&self.out).unwrap_or_default();
        let mut stderr = std::fs::read(&self.err).unwrap_or_default();
        stderr.extend_from_slice(&raw.stderr);
        let _ = std::fs::remove_file(&self.out);
        let _ = std::fs::remove_file(&self.err);
        std::process::Output {
            status: raw.status,
            stdout,
            stderr,
        }
    }
}

/// A temporary `docker run`/`docker exec` `--env-file` holding secrets (DB
/// passwords) that must reach a container WITHOUT appearing in the `docker`
/// CLI's own argv.
///
/// `/proc/<pid>/cmdline` is world-readable on every install this agent
/// targets (no `hidepid=` mount restriction assumed or required elsewhere in
/// this codebase), so a `-e MYSQL_PWD=secret`/`-e PGPASSWORD=secret` argument
/// is visible to any local process for the lifetime of the `docker` child —
/// including, concretely, a site-terminal session running as `www-data`. A
/// `--env-file <path>` argument leaks only the path; the secret lives in a
/// 0600 file only this agent's uid can read, and is gone the instant this
/// guard drops.
///
/// Written immediately before use under [`CAPTURE_DIR`] (already proven
/// writable + `dontaudit`-clean on every hardened distro this agent
/// supports) and removed on drop — keep the guard bound in scope for as long
/// as the `docker` child that reads it may still be running.
pub struct DockerEnvFile {
    path: std::path::PathBuf,
}

impl DockerEnvFile {
    /// Write `vars` as `KEY=VALUE` lines to a fresh 0600 temp file.
    pub fn new(vars: &[(&str, &str)]) -> std::io::Result<Self> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::create_dir_all(capture_dir())?;
        let _ = std::fs::set_permissions(
            capture_dir(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        );
        let n = CAPTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = capture_dir().join(format!("env-{}-{n}", std::process::id()));
        let mut body = String::new();
        for (k, v) in vars {
            // `docker --env-file` reads one `KEY=VALUE` per line — an embedded
            // newline in a value would silently start a second (bogus)
            // variable rather than being passed through, so refuse it
            // outright instead of writing a file docker will misparse.
            if v.contains('\n') {
                return Err(std::io::Error::other(format!(
                    "env value for {k} must not contain a newline"
                )));
            }
            body.push_str(k);
            body.push('=');
            body.push_str(v);
            body.push('\n');
        }
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?
            .write_all(body.as_bytes())?;
        Ok(Self { path })
    }

    /// The path to hand to `docker run --env-file <path>` / `docker exec --env-file <path>`.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for DockerEnvFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Run a binary outside the agent's sandbox. See [`UnsandboxedCommand`].
///
/// Use sparingly: every call escapes the sandbox, so reserve this for commands
/// that genuinely cannot run sandboxed (apt/dnf/dpkg/rpm). Read-only commands
/// like `apt list --upgradable` work fine under the sandbox and should keep
/// using [`safe_command`].
pub fn safe_command_unsandboxed(binary: &str, extra_env: &[(&str, &str)]) -> UnsandboxedCommand {
    UnsandboxedCommand::new(binary, extra_env)
}

/// Synchronous sibling of [`safe_command_unsandboxed`].
pub fn safe_command_sync_unsandboxed(
    binary: &str,
    extra_env: &[(&str, &str)],
) -> UnsandboxedCommandSync {
    UnsandboxedCommandSync::new(binary, extra_env)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv_of(c: &UnsandboxedCommand) -> Vec<String> {
        c.argv
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect()
    }

    /// THE WALL. `--pipe` passes descriptors over D-Bus, which SELinux forbids
    /// the message bus to receive from a service — every package operation on
    /// every RHEL box failed for as long as this flag was here.
    #[test]
    fn escape_hatch_passes_no_file_descriptors() {
        let cmd = safe_command_unsandboxed("dnf", &[]);
        assert!(
            !argv_of(&cmd).iter().any(|a| a == "--pipe"),
            "--pipe is back: this breaks every package operation on every SELinux box"
        );
    }

    /// Without `--wait`, systemd-run returns as soon as PID1 accepts the job and
    /// every caller's `output.status.success()` becomes meaningless.
    #[test]
    fn escape_hatch_waits_for_the_inner_command() {
        assert!(argv_of(&safe_command_unsandboxed("dnf", &[]))
            .iter()
            .any(|a| a == "--wait"));
    }

    fn inner_after_lock(bin: &str, args: &[&str]) -> Vec<String> {
        let mut cmd = safe_command_unsandboxed(bin, &[]);
        cmd.args(args);
        serialise_package_ops(&mut cmd.argv);
        serialise_package_ops(&mut cmd.argv);
        let argv = argv_of(&cmd);
        let sep = argv.iter().position(|a| a == "--").expect("separator");
        argv[sep + 1..].to_vec()
    }

    #[test]
    fn package_changes_take_the_lock_exactly_once() {
        for (bin, args) in [
            ("dnf", &["install", "-y", "php-fpm"][..]),
            ("yum", &["remove", "-y", "php-fpm"]),
            ("dnf", &["-y", "module", "enable", "php:8.3"]),
            ("dnf", &["-y", "module", "reset", "php"]),
            ("apt-get", &["update"]),
            ("apt-get", &["autoremove", "-y"]),
            ("sh", &["-c", "dnf remove -y 'php-*'"]),
            ("bash", &["-c", "set -e; apt-get install -y -qq php8.3-fpm"]),
            ("bash", &["-c", "add-apt-repository -y ppa:ondrej/php"]),
            ("bash", &["-c", "curl -fsSL https://rpm.nodesource.com/setup_22.x | bash -"]),
        ] {
            let inner = inner_after_lock(bin, args);
            assert_eq!(&inner[..4], ["flock", "-o", PACKAGE_LOCK, bin], "{args:?}");
            assert_eq!(inner.len(), 4 + args.len(), "{args:?}");
        }
    }

    #[test]
    fn queries_and_other_commands_do_not_take_the_lock() {
        for (bin, args) in [
            ("dnf", &["-q", "list", "--installed", "php-fpm"][..]),
            ("dnf", &["-q", "list", "--available", "php-fpm"]),
            ("dnf", &["-q", "repoquery", "--whatprovides", "php-curl"]),
            ("dnf", &["-q", "module", "list", "php"]),
            ("dnf", &["check-update"]),
            ("apt-cache", &["policy", "php8.3-fpm"]),
            ("sh", &["-c", "snap install --classic certbot"]),
            ("true", &[]),
        ] {
            assert_eq!(inner_after_lock(bin, args)[0], bin, "{args:?}");
        }
    }

    #[test]
    fn inner_env_is_forwarded_and_argv_order_is_preserved() {
        let mut cmd = safe_command_unsandboxed("apt-get", &[("PGPASSWORD", "s3cret")]);
        cmd.arg("install").args(["-y", "redis-server"]);
        let argv = argv_of(&cmd);
        assert!(argv.contains(&"--setenv=PGPASSWORD=s3cret".to_string()));
        let sep = argv.iter().position(|a| a == "--").expect("separator");
        assert_eq!(&argv[sep + 1..], ["apt-get", "install", "-y", "redis-server"]);
    }

    /// Live-verified on a fresh VPS: `$6$salt$hash` (a real SHA-crypt shape)
    /// passed through this escape hatch reached the inner command as just
    /// the text before the first `$`, everything after silently gone —
    /// `systemd-run`'s transient-unit ExecStart= is subject to systemd's own
    /// `$VAR`/`${VAR}` expansion, and none of `$6`/`$salt`/`$hash` are set.
    /// `$$` is systemd's own escape for a literal `$` and round-trips
    /// correctly through this exact invocation shape (confirmed on-box) —
    /// this is why `arg`/`args` must double every `$` rather than merely
    /// documenting the trap.
    #[test]
    fn a_dollar_sign_in_an_argument_is_escaped_for_systemd_run() {
        let mut cmd = safe_command_unsandboxed("usermod", &[]);
        cmd.args(["-p", "$6$abcdefgh$somehashvalue", "someuser"]);
        let argv = argv_of(&cmd);
        assert!(
            argv.contains(&"$$6$$abcdefgh$$somehashvalue".to_string()),
            "argv did not contain the doubled-dollar escaped hash: {argv:?}"
        );
        assert!(
            !argv.iter().any(|a| a == "$6$abcdefgh$somehashvalue"),
            "the raw, unescaped hash reached argv — this is exactly what silently \
             mangles through systemd-run's own $VAR expansion"
        );
    }

    /// An argument with no `$` at all must pass through byte-for-byte — the
    /// escaping must be a no-op for the overwhelming majority of callers that
    /// never touch this class of value.
    #[test]
    fn an_argument_with_no_dollar_sign_is_unchanged() {
        let mut cmd = safe_command_unsandboxed("useradd", &[]);
        cmd.args(["-u", "30001", "-d", "/var/dockpanel-sftp/example.com", "sftp30001"]);
        assert_eq!(
            argv_of(&cmd)[argv_of(&cmd).iter().position(|a| a == "--").unwrap() + 1..],
            ["useradd", "-u", "30001", "-d", "/var/dockpanel-sftp/example.com", "sftp30001"]
        );
    }

    #[test]
    fn domain_transitioning_binaries_are_wrapped_for_pipe_capture() {
        for bin in ["useradd", "groupadd", "usermod", "restorecon", "setfiles", "semanage"] {
            let mut cmd = safe_command_unsandboxed(bin, &[]);
            cmd.args(["-x", "$6$salt"]);
            pipe_capture(&mut cmd.argv);
            let argv = argv_of(&cmd);
            let sep = argv.iter().position(|a| a == "--").unwrap();
            assert_eq!(argv[sep + 1], "/bin/bash", "{bin}");
            assert_eq!(argv[sep + 2], "-c");
            assert_eq!(argv[sep + 4], "dockpanel-capture");
            assert_eq!(argv[sep + 5], bin, "the real command follows the wrapper");
            assert_eq!(argv[sep + 6], "-x");
            assert_eq!(argv[sep + 7], "$$6$$salt", "caller arguments keep their `$` escaping");
            // every `$` of the script itself is doubled for systemd
            assert!(!argv[sep + 3].replace("$$", "").contains('$'), "{}", argv[sep + 3]);
        }
    }

    /// apt/dnf/sh may leave a background process holding stdout; waiting for a
    /// pipe to drain would hang on it, so they keep the plain file capture.
    #[test]
    fn other_binaries_keep_plain_file_capture() {
        for bin in ["dnf", "apt-get", "sh", "bash", "chown", "chcon", "postfix", "curl"] {
            let mut cmd = safe_command_unsandboxed(bin, &[]);
            cmd.arg("x");
            let before = argv_of(&cmd);
            pipe_capture(&mut cmd.argv);
            assert_eq!(argv_of(&cmd), before, "{bin} must not be wrapped");
        }
    }

    #[test]
    fn pipe_capture_is_idempotent() {
        let mut cmd = safe_command_unsandboxed("useradd", &[]);
        cmd.arg("x");
        pipe_capture(&mut cmd.argv);
        let once = argv_of(&cmd);
        pipe_capture(&mut cmd.argv);
        assert_eq!(argv_of(&cmd), once);
    }

    /// The wrapper's own behaviour, run as the unit would run it (systemd's
    /// `$$` -> `$` expansion undone): exit code kept, stdout and stderr kept
    /// apart, and nothing lost on a large output.
    #[test]
    fn pipe_capture_script_keeps_status_streams_and_large_output() {
        let run = |inner: &str| {
            std::process::Command::new("/bin/bash")
                .args(["-c", PIPE_CAPTURE_SCRIPT, "dockpanel-capture", "sh", "-c", inner])
                .output()
                .expect("bash runs")
        };
        let o = run("echo to-out; echo to-err >&2; exit 7");
        assert_eq!(o.status.code(), Some(7));
        assert_eq!(String::from_utf8_lossy(&o.stdout), "to-out\n");
        assert_eq!(String::from_utf8_lossy(&o.stderr), "to-err\n");

        let o = run("head -c 3000000 /dev/zero | tr '\\0' o; head -c 2000000 /dev/zero | tr '\\0' e >&2");
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(o.stdout.len(), 3_000_000);
        assert_eq!(o.stderr.len(), 2_000_000);
    }

    /// LIVE proof, by hand, as root on an ENFORCING SELinux host (AlmaLinux/Rocky),
    /// where the AVC-free result is what is being measured:
    ///
    ///     mkdir -p /var/lib/dockpanel/t
    ///     TMPDIR=/var/lib/dockpanel/t <test-binary> --ignored --nocapture live_selinux
    ///     ausearch -m avc -ts recent | grep dockpanel-test-capture   # expect nothing
    ///
    /// `TMPDIR` matters: PID1 may not write `tmp_t`, so the default /tmp capture
    /// directory of a test run cannot work on that family.
    #[test]
    #[ignore]
    fn live_selinux_pipe_capture_through_the_real_runners() {
        use std::process::Output;
        fn text(b: &[u8]) -> String {
            String::from_utf8_lossy(b).into_owned()
        }
        let sync = |bin: &str, args: &[&str]| -> Output {
            let mut c = safe_command_sync_unsandboxed(bin, &[]);
            c.args(args);
            c.output().expect("systemd-run ran")
        };
        let _ = sync("groupadd", &["dpcapprobe"]);
        let o = sync("groupadd", &["dpcapprobe"]);
        println!("groupadd again: rc={:?} err={:?}", o.status.code(), text(&o.stderr));
        assert_eq!(o.status.code(), Some(9));
        assert!(text(&o.stderr).contains("already exists"), "groupadd stderr lost: {:?}", text(&o.stderr));

        let _ = sync("useradd", &["-r", "-M", "-N", "-s", "/sbin/nologin", "dpcapuser"]);
        let o = sync("useradd", &["-r", "-M", "-N", "-s", "/sbin/nologin", "dpcapuser"]);
        println!("useradd again: rc={:?} err={:?}", o.status.code(), text(&o.stderr));
        assert_eq!(o.status.code(), Some(9));
        assert!(text(&o.stderr).contains("already exists"), "useradd stderr lost: {:?}", text(&o.stderr));

        let o = sync("usermod", &["-c", "dpcap", "nosuchdpcapuser"]);
        println!("usermod missing: rc={:?} err={:?}", o.status.code(), text(&o.stderr));
        assert_eq!(o.status.code(), Some(6));
        assert!(text(&o.stderr).contains("does not exist"), "usermod stderr lost: {:?}", text(&o.stderr));

        std::fs::write("/var/lib/dockpanel/t/dpcap.txt", "x").unwrap();
        let o = sync("restorecon", &["-v", "/var/lib/dockpanel/t/dpcap.txt"]);
        println!("restorecon: rc={:?} out={:?} err={:?}", o.status.code(), text(&o.stdout), text(&o.stderr));
        assert_eq!(o.status.code(), Some(0));

        let o = sync("restorecon", &["-v", "/nonexistent/dpcap"]);
        println!("restorecon missing: rc={:?} err={:?}", o.status.code(), text(&o.stderr));
        assert_ne!(o.status.code(), Some(0));
        assert!(text(&o.stderr).contains("No such file"), "restorecon stderr lost: {:?}", text(&o.stderr));

        // the async runner goes through the same wrapper
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let o = rt.block_on(async {
            safe_command_unsandboxed("groupadd", &[]).arg("dpcapprobe").output().await.unwrap()
        });
        println!("async groupadd again: rc={:?} err={:?}", o.status.code(), text(&o.stderr));
        assert_eq!(o.status.code(), Some(9));
        assert!(text(&o.stderr).contains("already exists"));

        // a command that stays outside the list is unchanged (plain file capture)
        let o = sync("sh", &["-c", "echo plain-out; echo plain-err >&2; exit 3"]);
        assert_eq!(o.status.code(), Some(3));
        assert_eq!(text(&o.stdout), "plain-out\n");
        assert_eq!(text(&o.stderr), "plain-err\n");

        // cleanup of what this test made
        let _ = sync("userdel", &["dpcapuser"]);
        let _ = sync("groupdel", &["dpcapprobe"]);
    }

    /// CONTROL for the live test above: the same commands with the OLD capture
    /// shape (the command exec'd directly in the unit, no wrapper). On an
    /// enforcing host this must report the lost stderr that the wrapper fixes.
    #[test]
    #[ignore]
    fn live_selinux_control_without_the_wrapper() {
        let cap = Capture::new().unwrap();
        let mut argv = unsandboxed_prefix("groupadd", &[]);
        argv.push("dpcapctl".into());
        let run = |argv: &Vec<std::ffi::OsString>, cap: &Capture| {
            std::process::Command::new("systemd-run")
                .args(cap.properties())
                .args(argv)
                .output()
                .unwrap()
        };
        let _ = run(&argv, &cap);
        let o = cap_finish_after(run(&argv, &cap), cap);
        println!("CONTROL groupadd again: rc={:?} err={:?}", o.status.code(), String::from_utf8_lossy(&o.stderr));
        let mut argv = unsandboxed_prefix("groupdel", &[]);
        argv.push("dpcapctl".into());
        let cap = Capture::new().unwrap();
        let _ = run(&argv, &cap);
    }

    fn cap_finish_after(raw: std::process::Output, cap: Capture) -> std::process::Output {
        cap.finish(raw)
    }

    /// `insert_unit_arg` must land `--unit=` immediately before the `--`
    /// separator no matter how many `--setenv=` entries `extra_env` pushed
    /// ahead of it — a fixed-index insert would have worked for the
    /// zero-`extra_env` case in testing and then silently corrupted the
    /// argv (splitting `--unit=` into the inner binary's own arguments) the
    /// first time a caller passed one.
    #[test]
    fn unit_arg_lands_immediately_before_the_separator_regardless_of_extra_env_count() {
        for extra_env in [
            vec![],
            vec![("PGPASSWORD", "s3cret")],
            vec![("PGPASSWORD", "s3cret"), ("MYSQL_PWD", "x")],
        ] {
            let mut cmd = safe_command_unsandboxed("dnf", &extra_env);
            cmd.args(["install", "-y", "redis"]);
            let (binary, unit) = insert_unit_arg(&mut cmd.argv);
            assert_eq!(binary, "dnf");

            let argv = argv_of(&cmd);
            let unit_pos = argv
                .iter()
                .position(|a| *a == format!("--unit={unit}"))
                .expect("--unit= present in argv");
            let sep_pos = argv.iter().position(|a| a == "--").expect("separator present");
            assert_eq!(
                unit_pos + 1,
                sep_pos,
                "--unit= must sit immediately before -- (extra_env len {})",
                extra_env.len()
            );
            // The inner binary's own argv, past the separator, must be
            // completely untouched by the insertion.
            assert_eq!(&argv[sep_pos + 1..], ["dnf", "install", "-y", "redis"]);
        }
    }

    /// Two operations racing each other must never be assigned the same
    /// transient unit name — a collision would let one caller's
    /// timeout-triggered `systemctl stop` kill the OTHER caller's still
    /// legitimate, still-running transaction.
    #[test]
    fn unit_names_do_not_collide() {
        let mut a = safe_command_unsandboxed("dnf", &[]);
        let mut b = safe_command_unsandboxed("dnf", &[]);
        let (_, unit_a) = insert_unit_arg(&mut a.argv);
        let (_, unit_b) = insert_unit_arg(&mut b.argv);
        assert_ne!(unit_a, unit_b);
    }

    /// The generated name must actually be a valid, unquoted systemd unit
    /// identifier — no hyphens beyond the fixed prefix, no characters that
    /// would need escaping in `--unit=` or a later `systemctl stop` argv.
    #[test]
    fn unit_name_is_a_plain_hex_token() {
        let mut cmd = safe_command_unsandboxed("dnf", &[]);
        let (_, unit) = insert_unit_arg(&mut cmd.argv);
        let suffix = unit
            .strip_prefix("dockpanel-op-")
            .expect("unit name keeps the dockpanel-op- prefix");
        assert_eq!(suffix.len(), 32, "uuid simple form is 32 hex characters");
        assert!(
            suffix.chars().all(|c| c.is_ascii_hexdigit()),
            "unit suffix must be plain hex: {suffix}"
        );
    }

    /// PID1 runs as `init_t` and may not write `tmp_t`, so a capture directory
    /// under /tmp would silently lose every command's output on RHEL.
    #[test]
    fn capture_dir_is_somewhere_pid1_may_write() {
        assert!(
            !CAPTURE_DIR.starts_with("/tmp") && !CAPTURE_DIR.starts_with("/var/tmp"),
            "capture files in {CAPTURE_DIR} would be denied to init_t on the RHEL family"
        );
    }

    /// THE WHOLE POINT: the secret must be in the FILE, never in the path we'd
    /// hand to `docker`'s own argv (which `ps`/`/proc/<pid>/cmdline` exposes).
    #[test]
    fn docker_env_file_keeps_secret_out_of_its_own_path() {
        let f = DockerEnvFile::new(&[("MYSQL_PWD", "t0psecret")]).unwrap();
        let path_str = f.path().to_string_lossy();
        assert!(!path_str.contains("t0psecret"), "secret leaked into the path: {path_str}");
        let body = std::fs::read_to_string(f.path()).unwrap();
        assert_eq!(body, "MYSQL_PWD=t0psecret\n");
    }

    #[test]
    fn docker_env_file_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let f = DockerEnvFile::new(&[("PGPASSWORD", "x")]).unwrap();
        let mode = std::fs::metadata(f.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "env file must not be group/world readable");
    }

    #[test]
    fn docker_env_file_removed_on_drop() {
        let path = {
            let f = DockerEnvFile::new(&[("MYSQL_PWD", "x")]).unwrap();
            f.path().to_path_buf()
        };
        assert!(!path.exists(), "env file must not outlive its guard");
    }

    #[test]
    fn docker_env_file_multiple_vars_and_rejects_embedded_newline() {
        let f = DockerEnvFile::new(&[("A", "1"), ("B", "2")]).unwrap();
        let body = std::fs::read_to_string(f.path()).unwrap();
        assert_eq!(body, "A=1\nB=2\n");

        assert!(DockerEnvFile::new(&[("MYSQL_PWD", "line1\nline2")]).is_err());
    }

    #[test]
    fn capture_properties_keep_stdout_and_stderr_apart() {
        let cap = Capture {
            out: "/var/lib/dockpanel/run/x.out".into(),
            err: "/var/lib/dockpanel/run/x.err".into(),
        };
        let props = cap.properties();
        assert!(props.iter().any(|p| p == "StandardOutput=file:/var/lib/dockpanel/run/x.out"));
        assert!(props.iter().any(|p| p == "StandardError=file:/var/lib/dockpanel/run/x.err"));
    }
}
