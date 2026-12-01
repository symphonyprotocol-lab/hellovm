//! One warm template process: [`run_once`] starts `hellovm --template` with
//! the agent, waits until it is frozen and then until it ends, and removes
//! its socket file (the confined template cannot remove it itself). It
//! never runs twice: [`crate::pool`] decides when to start another, and
//! which tenant gets which. Template processes die with noded
//! (`PR_SET_PDEATHSIG`, tied to the thread in `run_once`, which does not
//! end before them), and their clones die with them.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use hellovm::warm::{Frame, Kind, Request};

use crate::agent::AGENT_SOURCE;
use crate::config::{SandboxMode, TemplateConfig};

/// Set when noded shuts down: no more templates are started.
pub static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Whether `hellovm` maps image files (`1`) or copies them, see
/// `hellovm-platform-seccomp`.
const MAP_FILES_ENV: &str = "HELLOVM_SECCOMP_MAP_FILES";

/// How long a template may take from start to frozen.
const START_TIMEOUT: Duration = Duration::from_secs(120);

pub struct Template {
    pub config: TemplateConfig,
    pub socket: PathBuf,
    ready: AtomicBool,
    /// The tenant that got it, for good (see `pool`).
    tenant: OnceLock<String>,
    process: Mutex<Process>,
    /// The size of its snapshot, 0 before it is ready.
    snapshot: AtomicU64,
    /// The private memory of its `hellovm` process, as last measured.
    private: AtomicU64,
}

/// The template's `hellovm --template`.
#[derive(Default)]
struct Process {
    /// While it has not been waited for: the pid is not another process's.
    pid: Option<u32>,
    /// It must end (or, not started yet, never start).
    stopping: bool,
}

impl Template {
    pub fn new(config: TemplateConfig, socket: PathBuf) -> Template {
        Template {
            config,
            socket,
            ready: AtomicBool::new(false),
            tenant: OnceLock::new(),
            process: Mutex::default(),
            snapshot: AtomicU64::new(0),
            private: AtomicU64::new(0),
        }
    }

    fn process(&self) -> MutexGuard<'_, Process> {
        self.process.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// Gives it to `tenant`. Only a template that belongs to nobody can be
    /// given away.
    pub fn take(&self, tenant: &str) {
        if self.tenant.set(tenant.to_string()).is_err() {
            unreachable!("a tenant's template was given to another");
        }
        log::info!("template {} taken", self.label());
    }

    pub fn was_taken(&self) -> bool {
        self.tenant.get().is_some()
    }

    /// What the log calls it.
    fn label(&self) -> String {
        match self.tenant.get() {
            Some(tenant) => format!("{} of {tenant}", self.config.name),
            None => self.config.name.clone(),
        }
    }

    /// The running template process, if any.
    pub fn pid(&self) -> Option<u32> {
        self.process().pid
    }

    /// Kills the template process, or keeps it from starting; its clones
    /// die with it. Does not wait for that.
    pub fn stop(&self, why: &str) {
        let mut process = self.process();
        if process.stopping {
            return;
        }
        process.stopping = true;
        log::info!("stopping template {}: {why}", self.label());
        if let Some(pid) = process.pid {
            // SAFETY: plain kill of our own child, not waited for yet
            // (`run_once` takes the lock for that).
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
    }

    pub fn is_stopping(&self) -> bool {
        self.process().stopping
    }

    /// Measures the memory of its process.
    pub fn measure(&self) {
        let private = self.pid().and_then(crate::memory::private_bytes);
        self.private.store(private.unwrap_or(0), Ordering::Relaxed);
    }

    /// What it holds: its process's private memory, as last measured, and
    /// its snapshot (which the process does not map).
    pub fn memory(&self) -> u64 {
        let snapshot = self.snapshot.load(Ordering::Relaxed);
        snapshot.saturating_add(self.private.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
    }

    fn command(&self, hellovm: &Path, egress: Option<&Path>) -> Command {
        let c = &self.config;
        let mut cmd = Command::new(hellovm);
        cmd.arg("--template").arg(&self.socket);
        cmd.arg("--sandbox").arg(match c.sandbox_mode() {
            SandboxMode::Require => "require",
            SandboxMode::BestEffort => "best-effort",
        });
        if let Some(egress) = egress {
            cmd.arg("--egress").arg(egress);
        }
        cmd.arg("--fs-limit").arg((c.fs_limit_mb << 20).to_string());
        // Whatever noded's own environment says.
        cmd.env(MAP_FILES_ENV, if c.map_image_files { "1" } else { "0" });
        for (k, v) in &c.env {
            cmd.arg("--env").arg(format!("{k}={v}"));
        }
        cmd.arg("--root").arg(&c.root).arg("--");
        cmd.args([c.python.as_str(), "-I", "-c", AGENT_SOURCE]);
        cmd.args(&c.preload);
        cmd
    }
}

/// Removes `path` if it is a socket nobody listens on any more. Returns
/// whether it was removed.
pub fn remove_stale_socket(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_socket() {
        return false;
    }
    match UnixStream::connect(path) {
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path).is_ok()
        }
        Err(_) => false,
        Ok(_) => {
            log::warn!(
                "{}: a process still serves this socket; it is not a template of this noded",
                path.display()
            );
            false
        }
    }
}

/// Removes the stale template sockets in `dir`, at start-up: what a
/// previous noded's templates left.
pub fn clean_dir(dir: &Path) -> io::Result<usize> {
    let mut removed = 0;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "sock") && remove_stale_socket(&path) {
            log::info!("removed the stale socket {}", path.display());
            removed += 1;
        }
    }
    Ok(removed)
}

/// Asks the template whether it is frozen, with a deadline.
pub fn ping(socket: &Path, timeout: Duration) -> io::Result<(u64, u32)> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let request = Request {
        kind: Kind::Ping,
        sandbox_id: None,
        ingress: false,
        input: Vec::new(),
    };
    stream.write_all(&request.encode())?;
    match Frame::read_from(&mut stream)? {
        Some(Frame::Ready { stored, areas }) => Ok((stored, areas)),
        Some(Frame::Error(text)) => Err(io::Error::other(text)),
        other => Err(io::Error::other(format!("unexpected answer {other:?}"))),
    }
}

/// Forwards the template's output (its guest's console before the
/// freeze, hellovm's log lines, its clones' kernel processes' log lines)
/// to noded's log, a bounded line at a time.
fn forward(name: String, stream: impl Read + Send + 'static) {
    let thread = format!("template-{name}-log");
    let spawned = std::thread::Builder::new()
        .name(thread.clone())
        .spawn(move || {
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            loop {
                line.clear();
                match (&mut reader).take(4096).read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        let text = String::from_utf8_lossy(&line);
                        log::info!("template {name}: {}", text.trim_end());
                    }
                }
            }
        });
    if let Err(err) = spawned {
        log::warn!("{thread}: no thread for the template's output: {err}");
    }
}

/// Whether `child` has ended, after waiting for that unless `flags` has
/// `WNOHANG`. Does not take its status, so its pid stays its own.
fn check_end(child: &Child, flags: libc::c_int) -> io::Result<bool> {
    loop {
        // SAFETY: an all-zero siginfo_t is a valid out buffer (and means
        // "nothing ended"); this only looks at our own child.
        let (ret, pid) = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let flags = flags | libc::WEXITED | libc::WNOWAIT;
            let ret = libc::waitid(libc::P_PID, child.id() as libc::id_t, &mut info, flags);
            (ret, info.si_pid())
        };
        if ret == 0 {
            return Ok(pid != 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn has_ended(child: &Child) -> io::Result<bool> {
    check_end(child, libc::WNOHANG)
}

fn wait_for_end(child: &Child) -> io::Result<()> {
    check_end(child, 0).map(drop)
}

/// Runs the template until its process ends, and calls `on_ready` when
/// clones can be made of it. Call it once for a template, on a thread that
/// ends after it: the process's parent-death signal is tied to the thread.
pub fn run_once(
    t: &Template,
    hellovm: &Path,
    egress: Option<&Path>,
    on_ready: &dyn Fn(),
) -> io::Result<()> {
    if std::fs::symlink_metadata(&t.socket).is_ok() {
        std::fs::remove_file(&t.socket)?;
    }
    let mut cmd = t.command(hellovm, egress);
    // SAFETY: getpid is async-signal-safe.
    let parent = unsafe { libc::getpid() };
    // SAFETY: the closure only makes async-signal-safe calls.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            // The parent may have died before the prctl.
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    let started = Instant::now();
    let mut child = {
        let mut process = t.process();
        if process.stopping {
            return Ok(());
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        process.pid = Some(child.id());
        child
    };
    let run = follow(t, &mut child, started, on_ready);
    t.ready.store(false, Ordering::SeqCst);
    if run.is_err() {
        // Nobody would wait for it any more.
        let _ = child.kill();
    }
    // Once nobody can kill it any more, its pid may become another's.
    let (status, stopping) = {
        let _ = wait_for_end(&child);
        let mut process = t.process();
        process.pid = None;
        (child.wait(), process.stopping)
    };
    let _ = std::fs::remove_file(&t.socket);
    run?;
    let (status, label) = (status?, t.label());
    if stopping {
        log::info!("template {label} stopped");
    } else if !SHUTDOWN.load(Ordering::SeqCst) {
        log::warn!("template {label} ended ({status}); its sandboxes are gone");
    }
    Ok(())
}

/// Follows a template's process that was just started until it has ended
/// (it is still to be waited for).
fn follow(
    t: &Template,
    child: &mut Child,
    started: Instant,
    on_ready: &dyn Fn(),
) -> io::Result<()> {
    let name = &t.config.name;
    if let Some(out) = child.stdout.take() {
        forward(name.clone(), out);
    }
    if let Some(err) = child.stderr.take() {
        forward(name.clone(), err);
    }
    // Until the socket exists and the template answers that it is frozen.
    let ready = loop {
        if has_ended(child)? {
            break Err("ended before it was ready".to_string());
        }
        if started.elapsed() > START_TIMEOUT {
            break Err(format!("not ready after {START_TIMEOUT:?}"));
        }
        if t.socket.exists() {
            match ping(&t.socket, START_TIMEOUT) {
                // The socket file is there from `bind` on, a moment before
                // the template listens on it: ask again.
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {}
                other => break other.map_err(|e| e.to_string()),
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    match ready {
        Ok((stored, areas)) => {
            t.snapshot.store(stored, Ordering::Relaxed);
            t.measure();
            t.ready.store(true, Ordering::SeqCst);
            on_ready();
            log::info!(
                "template {name} ready in {:?} (pid {}, {} MiB in {areas} areas)",
                started.elapsed(),
                child.id(),
                stored >> 20
            );
        }
        Err(why) => {
            log::warn!("template {name}: {why}");
            let _ = child.kill();
        }
    }
    wait_for_end(child)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the template's configuration turns the mapping of image files
    /// on, not what noded was started with.
    #[test]
    fn templates_are_told_whether_to_map_files() {
        for (rest, value) in [
            ("", "0"),
            (r#","tenant":"acme""#, "0"),
            (r#","tenant":"acme","map_image_files":true"#, "1"),
        ] {
            let text = format!(r#"{{"name":"p","root":"/"{rest}}}"#);
            let config: TemplateConfig = serde_json::from_str(&text).unwrap();
            let template = Template::new(config, PathBuf::from("/nonexistent/p.sock"));
            let cmd = template.command(Path::new("/bin/hellovm"), None);
            let set: Vec<_> = cmd
                .get_envs()
                .filter(|(k, _)| *k == MAP_FILES_ENV)
                .collect();
            assert_eq!(
                set,
                [(MAP_FILES_ENV.as_ref(), Some(value.as_ref()))],
                "{rest}"
            );
        }
    }

    #[test]
    fn stale_sockets_are_removed_and_live_ones_kept() {
        let dir = std::env::temp_dir().join(format!(
            "noded-clean-{}-{}",
            std::process::id(),
            hellovm_control::unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let stale = dir.join("old.sock");
        drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
        let live_path = dir.join("live.sock");
        let _live = std::os::unix::net::UnixListener::bind(&live_path).unwrap();
        let other = dir.join("notes.sock");
        std::fs::write(&other, b"not a socket").unwrap();
        // Another test of this process may be starting a child right now:
        // between its fork and its exec the child holds a copy of the
        // listener just dropped, and the socket still answers. Only then.
        let start = Instant::now();
        let mut removed = clean_dir(&dir).unwrap();
        while stale.exists() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
            removed += clean_dir(&dir).unwrap();
        }
        assert_eq!(removed, 1);
        assert!(!stale.exists());
        assert!(live_path.exists());
        assert!(other.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
