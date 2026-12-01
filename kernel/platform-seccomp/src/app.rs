//! [`SeccompPlatform`], the seccomp implementation of the platform trait.
//!
//! Every task is a host process, traced by the thread that created the
//! platform (see `spawn` for the mechanism and its safety argument). The
//! platform keeps, per task, where it is stopped and the app registers it
//! will resume with; everything the app does goes through the core.
//!
//! # The notification fast path
//!
//! With the [`crate::filter::notify`] filter, most app syscalls do not stop
//! the task for ptrace: they wait in the host kernel for a seccomp user
//! notification, which the event loop receives ([`Platform::wait`]) and
//! reports as a syscall trap. The task is then [`State::Notified`]: it is
//! stopped as far as the core is concerned, its memory can be read and
//! written (`process_vm_*` need no ptrace stop), and
//! [`Resume::Return`] answers the notification with the result. That round
//! trip is two context switches (with `SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP`,
//! on one CPU) instead of a ptrace stop, a `SIGCHLD`, `waitpid`, two
//! register transfers and `PTRACE_CONT`.
//!
//! Everything else the core may do with a stopped task (read or set its
//! context, change its address space, clone it, resume it any other way)
//! needs a ptrace stop. The platform then **converts** the task: it
//! interrupts the waiting syscall with `SIGURG`, which ends the
//! notification (the host returns `-ERESTARTSYS` from it) and brings the
//! task to a signal-delivery-stop. There the platform puts the registers
//! back as they were at the syscall (see
//! `Regs::interrupted_notification`) and treats the task like one
//! stopped at a signal; the signal is dropped when it resumes. A signal
//! that interrupts a notification the platform has not received yet
//! (`Platform::interrupt` racing with a syscall) leaves the task about to
//! make the syscall again (`Regs::rewind_interrupted_syscall`); it is
//! reported as an interrupt and makes the syscall again when resumed.
//!
//! No notification is ever answered with "run it": the host executes a
//! notified syscall only as "return this value".
//!
//! # Calls made again
//!
//! A wait for a notification can also end without a ptrace stop: freezing
//! a task (a paused container, probably a suspended host too) ends it like
//! a signal, but there is no signal to stop for. Once thawed, the task
//! makes the same syscall again, with a new notification, while the core
//! still handles the first one. To the core this is one call, so the
//! platform never reports it twice:
//!
//! * The new notification of a [`State::Notified`] task, for the same
//!   call (instruction, number and arguments), takes the place of the old
//!   one. Any other call is a violation: the task did not stay at the call
//!   the core handles (another thread changed its code).
//! * An answer that finds the old one gone, and every conversion, sends
//!   `SIGURG` unless the task has stopped already: it may be waiting for
//!   the new notification, and no stop would come on its own. The task
//!   must then still be at that call, interrupted in it or about to make
//!   it again (`Regs::at_notified_syscall`).
//!
//! # Image files mapped at run time
//!
//! The app's `mmap` of a file is a notified call. If the core wants the
//! image file itself mapped ([`Platform::map_file`]; only with
//! [`profile::MAP_FILES_ENV`], off by default), the platform opens
//! it in the waiting task (`Listener::add_fd`), converts the task, injects
//! `mmap` and `close`, and kills the task if the `close` did not work.
//! `spawn` has the argument why this is safe ("Image files mapped at run
//! time"). On a host whose `ADDFD` cannot be relied on (`probe`), the
//! `mmap` of a file is a traced call instead, and the core copies the
//! file.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::marker::PhantomData;
use std::ops::Range;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hellovm_core::platform::{
    AddressSpaceInfo, Context, CpuInfo, Event, Fault, FrozenSpace, GuestAddr, Platform,
    PlatformError, Prot, Resume, Sharing, SyscallTrap, TaskKey, Trap, Waker,
};
use hellovm_core::{Arch, Sysno};

use crate::notify::{Listener, Notification};
use crate::profile;
use crate::regs::{self, Regs, SYSCALL_INSN_LEN};
use crate::snapshot::{self, AreaImage, Snapshots, SpaceImage, TaskImage};
use crate::spawn;
use crate::stub;
use crate::sys;
use crate::tracer::{self, Run, Stop, Tracee};
use crate::wake;

/// Linux `mmap` flags used for injected mappings.
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;

/// The lowest address the core may map. Linux refuses user mappings below
/// `vm.mmap_min_addr`, whose usual default is 64 KiB.
const MIN_ADDR: u64 = 0x1_0000;

/// The host signal [`Platform::interrupt`] sends. It is never delivered:
/// the tracer sees it at the signal-delivery-stop and drops it. Its default
/// action is to do nothing, in case the task is not traced any more.
const INTERRUPT_SIGNAL: i32 = libc::SIGURG;

/// Where a stopped task is stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopKind {
    /// At the seccomp stop of an app syscall, which has not run.
    Seccomp,
    /// At a syscall-exit stop of a syscall the kernel process made the task
    /// execute (an injected one, or a skipped app syscall).
    SyscallExit,
    /// At a signal-delivery-stop (a fault, an interrupt, or the first stop
    /// of a new process). The signal is dropped when the task resumes.
    Signal,
}

#[derive(Debug)]
enum State {
    Running,
    Stopped(StopKind),
    /// Waiting in the host kernel for the answer to notification `id`, a
    /// syscall the core has been told about (see the module documentation).
    /// `ip` is the address after its syscall instruction.
    Notified {
        id: u64,
        ip: u64,
        nr: u64,
        args: [u64; 6],
    },
}

#[derive(Debug)]
struct Task {
    tracee: Tracee,
    state: State,
    /// While stopped: the registers the app resumes with. Not up to date
    /// while [`State::Notified`].
    regs: Regs,
    /// The listener of the task's filter, if it has the fast path.
    listener: Option<Rc<Listener>>,
    /// Image files handed to it at spawn ([`Platform::spawn_with_files`]),
    /// open in it under the same numbers until [`Platform::release_files`].
    files: Vec<RawFd>,
}

/// The live tasks' pidfds, shared with every [`AppKiller`].
#[derive(Debug, Default)]
struct Registry {
    killed: bool,
    pidfds: HashMap<libc::pid_t, OwnedFd>,
}

fn send_kill(pidfd: &OwnedFd) {
    // SAFETY: plain syscall on an fd we own. ESRCH (already gone) is fine.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        );
    }
}

/// One sandbox's app processes, traced by the thread that created it.
///
/// It must be used from that thread (a ptrace rule), so it is neither `Send`
/// nor `Sync`.
#[derive(Debug)]
pub struct SeccompPlatform {
    arch: Arch,
    info: AddressSpaceInfo,
    hwcap: CpuInfo,
    tasks: HashMap<TaskKey, Task>,
    registry: Arc<Mutex<Registry>>,
    nr_mmap: u64,
    nr_munmap: u64,
    nr_mprotect: u64,
    nr_clone: u64,
    nr_close: u64,
    /// Warm clones (see `snapshot`), once prepared.
    snapshots: Option<Snapshots>,
    /// Whether new app processes get the notification fast path.
    notify: bool,
    /// Whether image files are mapped at all (off by default, see
    /// [`profile::MAP_FILES_ENV`]) or copied.
    map_files: bool,
    /// Whether the host can be relied on to open a file in a notified
    /// task ([`crate::probe`]). Without it, the `mmap` of a file stays a
    /// traced call, and only `execve` maps files.
    add_fd: bool,
    /// The listeners of the live tasks' filters, by fd.
    listeners: HashMap<RawFd, Rc<Listener>>,
    /// Listeners the last `ppoll` found readable.
    ready: Vec<RawFd>,
    /// Syscalls answered through the fast path, and tasks converted from it
    /// to a ptrace stop (diagnostics and tests).
    fast: u64,
    converted: u64,
    /// Injected syscalls that replaced a pending app syscall (diagnostics
    /// and tests).
    in_place: u64,
    /// Image files mapped into running processes (diagnostics and tests).
    handed_over: u64,
    event_loop: wake::Loop,
    /// The waker wake-up count [`Platform::wait`] last reported.
    wakes_seen: u32,
    _not_send: PhantomData<*const ()>,
}

impl SeccompPlatform {
    /// A platform for one sandbox. No app process exists until the core
    /// spawns one.
    pub fn new() -> io::Result<SeccompPlatform> {
        let arch = Arch::native().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "unsupported host architecture")
        })?;
        let event_loop = wake::Loop::new()?;
        let page_size = sys::page_size();
        let profile = profile::host_profile()?;
        let max_addr = profile.app_max_addr(page_size);
        let number = |sysno: Sysno| arch.syscall_nr(sysno).expect("generic syscall");
        let stub_range = stub::STUB_BASE..stub::STUB_BASE + stub::STUB_RESERVED;
        let mut reserved = vec![stub_range];
        // App code must never run where the kernel process's own code is:
        // its seccomp filter tells the two apart by address (see `profile`).
        reserved.extend(
            profile
                .code_ranges()
                .iter()
                .filter(|r| r.start < max_addr)
                .map(|r| {
                    r.start & !(page_size - 1)..r.end.min(max_addr).next_multiple_of(page_size)
                }),
        );
        let platform = SeccompPlatform {
            arch,
            info: AddressSpaceInfo {
                page_size,
                min_addr: MIN_ADDR.max(page_size),
                max_addr,
                reserved,
            },
            hwcap: host_cpu_info(),
            tasks: HashMap::new(),
            registry: Arc::default(),
            nr_mmap: number(Sysno::Mmap),
            nr_munmap: number(Sysno::Munmap),
            nr_mprotect: number(Sysno::Mprotect),
            nr_clone: number(Sysno::Clone),
            nr_close: number(Sysno::Close),
            snapshots: None,
            notify: std::env::var_os("HELLOVM_SECCOMP_NOTIF").is_none_or(|v| v != "0"),
            map_files: profile.map_files(),
            add_fd: profile.add_fd(),
            listeners: HashMap::new(),
            ready: Vec::new(),
            fast: 0,
            converted: 0,
            in_place: 0,
            handed_over: 0,
            wakes_seen: event_loop.wakes(),
            event_loop,
            _not_send: PhantomData,
        };
        Ok(platform)
    }

    /// A handle that ends every app process of this platform from any
    /// thread, for timeouts and cancellation: the apps may be running code
    /// that never makes a syscall, and then the thread driving them is
    /// blocked in [`Platform::wait`].
    pub fn killer(&self) -> AppKiller {
        AppKiller {
            registry: Arc::clone(&self.registry),
        }
    }

    /// Makes this platform able to freeze its sandbox for warm clones
    /// ([`Platform::freeze`]): creates the snapshot file, which needs
    /// syscalls a confined kernel process does not have, so before the
    /// hardening.
    pub fn prepare_snapshots(&mut self) -> io::Result<()> {
        if self.snapshots.is_none() {
            self.snapshots = Some(Snapshots::Prepared(snapshot::create_file()?));
        }
        Ok(())
    }

    /// After [`Platform::freeze`]: the bytes of template memory stored
    /// (the pages that were not all zero, and short runs of zero pages
    /// between them) and the number of areas.
    pub fn snapshot_size(&self) -> Option<(u64, usize)> {
        match &self.snapshots {
            Some(Snapshots::Frozen { stored, spaces, .. }) => {
                Some((*stored, spaces.iter().map(|s| s.areas.len()).sum()))
            }
            _ => None,
        }
    }

    /// After [`Platform::freeze`]: how many extents of the snapshot file
    /// the private areas have, that is, how many file mappings a clone's
    /// app processes get.
    pub fn snapshot_extents(&self) -> usize {
        match &self.snapshots {
            Some(Snapshots::Frozen { spaces, .. }) => spaces
                .iter()
                .flat_map(|s| &s.areas)
                .filter(|a| !a.shared)
                .map(|a| a.extents.len())
                .sum(),
            _ => 0,
        }
    }

    /// The host pid of a task (for tests and diagnostics).
    pub fn host_pid(&self, task: TaskKey) -> Option<libc::pid_t> {
        self.tasks.get(&task).map(|t| t.tracee.pid)
    }

    /// The host pids of the live tasks (for tests and diagnostics).
    pub fn host_pids(&self) -> Vec<libc::pid_t> {
        self.tasks.values().map(|t| t.tracee.pid).collect()
    }

    /// The number of live tasks.
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// How many syscalls were answered through the notification fast path,
    /// and how many tasks had to be converted from it to a ptrace stop.
    pub fn fast_path_stats(&self) -> (u64, u64) {
        (self.fast, self.converted)
    }

    /// How many injected syscalls replaced the app's pending one.
    pub fn in_place_injections(&self) -> u64 {
        self.in_place
    }

    /// How many image files were mapped into processes already running.
    pub fn handed_over_files(&self) -> u64 {
        self.handed_over
    }

    /// Turns the fast path off for app processes spawned from now on (for
    /// tests and measurements; `HELLOVM_SECCOMP_NOTIF=0` does the same).
    pub fn set_fast_path(&mut self, on: bool) {
        self.notify = on;
    }

    /// Whether a task is waiting for its notification to be answered (for
    /// tests).
    pub fn is_notified(&self, key: TaskKey) -> bool {
        matches!(
            self.tasks.get(&key).map(|t| &t.state),
            Some(State::Notified { .. })
        )
    }

    fn task(&mut self, key: TaskKey) -> Result<&mut Task, PlatformError> {
        self.tasks
            .get_mut(&key)
            .ok_or_else(|| PlatformError::AppGone(format!("no task {key}")))
    }

    /// A stopped task in a ptrace stop: a task waiting for a notification
    /// is converted first (see the module documentation).
    fn stopped(&mut self, key: TaskKey) -> Result<(&mut Task, StopKind), PlatformError> {
        if matches!(self.task(key)?.state, State::Notified { .. }) {
            self.convert(key)?;
        }
        let task = self.task(key)?;
        match task.state {
            State::Stopped(kind) => Ok((task, kind)),
            State::Running => Err(PlatformError::Unsupported("operation on a running task")),
            State::Notified { .. } => unreachable!("converted above"),
        }
    }

    /// Brings a [`State::Notified`] task to a ptrace stop: sends it
    /// `SIGURG`, unless a signal has already stopped it, and waits for the
    /// signal-delivery-stop, where it puts the registers back as they were
    /// at the syscall.
    fn convert(&mut self, key: TaskKey) -> Result<(), PlatformError> {
        let tracee = &mut self.task(key)?.tracee;
        // A task at its notified syscall can only stop for a signal (or
        // end). Without one it may never stop, even if its notification is
        // gone: it may be waiting for a new one (see "Calls made again").
        // If a signal is about to stop it, this one is either merged with
        // that or causes a spurious interrupt later.
        let stop = match tracee.try_wait()? {
            Some(stop) => stop,
            None => {
                let pid = tracee.pid;
                // SAFETY: plain syscall; the pid names our unreaped tracee.
                unsafe { libc::syscall(libc::SYS_tgkill, pid, pid, INTERRUPT_SIGNAL) };
                tracee.wait()?
            }
        };
        match stop {
            Stop::Signal(sig) if !is_fault(sig) => {
                self.converted += 1;
                self.interrupted_notification(key)
            }
            stop if stop.ended() => {
                self.forget(key);
                Err(PlatformError::AppGone(format!("ended: {stop:?}")))
            }
            stop => Err(self.violation(
                key,
                format!("unexpected stop {stop:?} while waiting for a notification"),
            )),
        }
    }

    /// At the signal-delivery-stop of task `key`, which was
    /// [`State::Notified`]: the notification is gone; if the task is still
    /// at that syscall, it becomes a task stopped at a signal, with the
    /// registers it had there.
    fn interrupted_notification(&mut self, key: TaskKey) -> Result<(), PlatformError> {
        let task = self.task(key)?;
        let State::Notified { ip, nr, args, .. } = task.state else {
            unreachable!("only for notified tasks");
        };
        let mut regs = task.tracee.regs()?;
        // It must not have got past the syscall the core handles.
        if !regs.at_notified_syscall(ip, nr, &args) {
            let what = format!(
                "interrupted notification of syscall {nr} {args:#x?} before {ip:#x}: \
                 registers say {:x?} at {:#x}",
                regs.syscall(),
                regs.pc()
            );
            return Err(self.violation(key, what));
        }
        regs.interrupted_notification(ip);
        let task = self.task(key)?;
        task.regs = regs;
        task.state = State::Stopped(StopKind::Signal);
        Ok(())
    }

    /// Receives one notification from listener `fd` and turns it into the
    /// event the core sees.
    fn receive(&mut self, fd: RawFd) -> Result<Option<Event>, PlatformError> {
        let Some(listener) = self.listeners.get(&fd) else {
            return Ok(None);
        };
        let Some(notif) = listener.receive()? else {
            return Ok(None);
        };
        let listener = Rc::clone(listener);
        self.on_notification(&listener, notif)
    }

    fn on_notification(
        &mut self,
        listener: &Rc<Listener>,
        notif: Notification,
    ) -> Result<Option<Event>, PlatformError> {
        let key = notif.pid as TaskKey;
        let Some(task) = self.tasks.get_mut(&key) else {
            // A process the platform does not know: it must not run. (It
            // is a child of ours, or the host would not have the filter's
            // listener report it.)
            log::warn!(
                "notification from unknown process {}; killing it",
                notif.pid
            );
            let _ = listener.reply(notif.id, -(libc::ENOSYS as i64));
            let mut stray = Tracee::new(notif.pid);
            let _ = stray.kill();
            return Ok(None);
        };
        let own = task
            .listener
            .as_ref()
            .is_some_and(|l| Rc::ptr_eq(l, listener));
        // The call the core is handling, made again: the old notification
        // is gone (a task waits for one at a time).
        if let State::Notified { id, ip, nr, args } = &mut task.state {
            if own && (*ip, *nr, *args) == (notif.ip, notif.nr, notif.args) {
                *id = notif.id;
                return Ok(None);
            }
        }
        if !own || !matches!(task.state, State::Running) {
            let what = format!(
                "notification {} from a task that is {:?} (its own listener: {own})",
                notif.nr, task.state
            );
            return Err(self.violation(key, what));
        }
        task.state = State::Notified {
            id: notif.id,
            ip: notif.ip,
            nr: notif.nr,
            args: notif.args,
        };
        Ok(Some(Event {
            task: key,
            trap: Trap::Syscall(SyscallTrap {
                nr: notif.nr,
                args: notif.args,
            }),
        }))
    }

    /// Waits for a listener to become readable, a kick or `timeout`, and
    /// records the readable listeners in `self.ready`. Listeners no task
    /// uses any more are closed first.
    fn poll_listeners(&mut self, timeout: Option<Duration>) -> Result<(), PlatformError> {
        self.listeners.retain(|_, l| Rc::strong_count(l) > 1);
        let mut fds: Vec<libc::pollfd> = self
            .listeners
            .keys()
            .map(|&fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let n = self.event_loop.poll(&mut fds, timeout)?;
        self.ready.clear();
        if n > 0 {
            self.ready.extend(
                fds.iter()
                    .filter(|p| p.revents & libc::POLLIN != 0)
                    .map(|p| p.fd),
            );
        }
        Ok(())
    }

    /// Starts tracking a new, stopped host process.
    fn register(
        &mut self,
        tracee: Tracee,
        regs: Regs,
        kind: StopKind,
        listener: Option<Rc<Listener>>,
    ) -> Result<TaskKey, PlatformError> {
        let pid = tracee.pid;
        // SAFETY: plain syscall; the process is our unreaped child or
        // tracee, so the pid names it. A non-negative result is our fd.
        let pidfd = unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
            if fd < 0 {
                return Err(PlatformError::Host(io::Error::last_os_error()));
            }
            OwnedFd::from_raw_fd(fd as i32)
        };
        {
            let mut registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            if registry.killed {
                send_kill(&pidfd);
            }
            registry.pidfds.insert(pid, pidfd);
        }
        let key = pid as TaskKey;
        self.tasks.insert(
            key,
            Task {
                tracee,
                state: State::Stopped(kind),
                regs,
                listener,
                files: Vec::new(),
            },
        );
        Ok(key)
    }

    fn forget(&mut self, key: TaskKey) -> Option<Task> {
        let task = self.tasks.remove(&key)?;
        let mut registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        registry.pidfds.remove(&task.tracee.pid);
        Some(task)
    }

    fn spawn_task(&mut self, keep: &[BorrowedFd<'_>]) -> Result<TaskKey, PlatformError> {
        let profile = profile::host_profile()?;
        // SAFETY: the profile's stub memfd lives as long as the process.
        let stub_fd = unsafe { BorrowedFd::borrow_raw(profile.stub_fd()) };
        let file_mmap = self.map_files && self.add_fd;
        let spawned = spawn::spawn(self.arch, stub_fd, keep, self.notify, file_mmap)?;
        let listener = spawned.listener.map(|fd| {
            let listener = Rc::new(Listener::new(fd));
            self.listeners
                .insert(listener.raw_fd(), Rc::clone(&listener));
            listener
        });
        let key = self.register(
            spawned.tracee,
            spawned.regs,
            StopKind::SyscallExit,
            listener,
        )?;
        // Everything the host put into the new address space (stack, vDSO,
        // vvar) lies outside the stub's range.
        for (start, len) in profile::outside_stub(self.info.page_size, profile.task_size()) {
            let ret = self
                .inject(key, self.nr_munmap, [start, len, 0, 0, 0, 0])
                .map(|(ret, _)| ret);
            match ret {
                Ok(0) => {}
                other => {
                    let _ = self.kill(key);
                    return Err(PlatformError::Host(io::Error::other(format!(
                        "clearing the app address space: munmap({start:#x}, {len:#x}) = {other:?}"
                    ))));
                }
            }
        }
        Ok(key)
    }

    fn violation(&mut self, key: TaskKey, what: String) -> PlatformError {
        log::error!("task {key}: {what}; killing it");
        if let Some(mut task) = self.forget(key) {
            let _ = task.tracee.kill();
        }
        PlatformError::Violation(what)
    }

    /// Waits for the next stop of task `key` during an injection, dropping
    /// signals that do not concern it (interrupts sent while it was
    /// running).
    fn wait_injected(&mut self, key: TaskKey, run: Run) -> Result<Stop, PlatformError> {
        loop {
            let task = self.task(key)?;
            let stop = task.tracee.wait()?;
            match stop {
                Stop::Signal(sig) if !is_fault(sig) => task.tracee.resume(run, 0)?,
                stop if stop.ended() => {
                    self.forget(key);
                    return Err(PlatformError::AppGone(format!("ended: {stop:?}")));
                }
                stop => return Ok(stop),
            }
        }
    }

    /// Makes stopped task `key` execute syscall `nr` with `args` from the
    /// stub and returns the raw result, and the new process if the syscall
    /// created one. The task's app registers are restored when it resumes.
    fn inject(
        &mut self,
        key: TaskKey,
        nr: u64,
        args: [u64; 6],
    ) -> Result<(i64, Option<libc::pid_t>), PlatformError> {
        let rewritable = self.rewritable(nr, &args);
        let (task, kind) = self.stopped(key)?;
        if kind == StopKind::Seccomp && rewritable && !in_vsyscall_page(task.regs.pc()) {
            // The app's own syscall has not run: make it the injected one
            // instead of skipping it and making the task execute the stub.
            // One stop instead of three. The host re-runs the filter on
            // the changed syscall, which sends these numbers to the tracer
            // (`filter::trace_numbers`), so it runs (see `rewritable`).
            let mut regs = task.regs;
            regs.set_pending_syscall(nr, args);
            task.tracee.replace_syscall(&regs, nr)?;
            task.tracee.resume(Run::Syscall, 0)?;
            task.state = State::Stopped(StopKind::SyscallExit);
            self.in_place += 1;
            let (ret, child) = self.finish_injected(key, nr)?;
            // A host signal pending on the task (an interrupt sent while it
            // still ran) makes the host refuse some calls with a restart
            // code: `clone` does not start with a signal pending
            // (`ERESTARTNOINTR`). Through the stub, below, the task takes
            // the signal first (it is dropped) and then makes the call.
            if child.is_some() || !sys::RESTART_ERRNOS.contains(&ret.wrapping_neg()) {
                return Ok((ret, child));
            }
        }
        let (task, kind) = self.stopped(key)?;
        if kind == StopKind::Seccomp {
            // Skip the app's own syscall to reach its exit stop. The app
            // registers stay in `task.regs`.
            let regs = task.regs;
            task.tracee.skip_syscall(&regs)?;
            task.tracee.resume(Run::Syscall, 0)?;
            match self.wait_injected(key, Run::Syscall)? {
                Stop::SyscallExit => {}
                stop => {
                    return Err(self.violation(key, format!("unexpected stop {stop:?} at skip")))
                }
            }
        }
        let task = self.task(key)?;
        task.state = State::Stopped(StopKind::SyscallExit);
        let mut regs = task.regs;
        regs.prepare_syscall(stub::STUB_SYSCALL, nr, args);
        task.tracee.set_regs(&regs)?;
        task.tracee.resume(Run::Cont, 0)?;
        match self.wait_injected(key, Run::Cont)? {
            Stop::Seccomp => {}
            stop => {
                return Err(self.violation(key, format!("injected syscall: unexpected {stop:?}")))
            }
        }
        // Only the exact syscall prepared above may run.
        let task = self.task(key)?;
        let at = task.tracee.regs()?;
        if at.pc() != stub::STUB_SYSCALL + SYSCALL_INSN_LEN || at.syscall() != (nr, args) {
            let what = format!(
                "injected syscall {nr} {args:#x?} stopped as {:?} at {:#x}",
                at.syscall(),
                at.pc()
            );
            return Err(self.violation(key, what));
        }
        task.tracee.resume(Run::Syscall, 0)?;
        self.finish_injected(key, nr)
    }

    /// Whether syscall `nr`, injected at a seccomp stop, can replace the
    /// pending app syscall. The host re-runs the filters on the replaced
    /// syscall at the app's instruction pointer: the app's own filter
    /// must stop it for the tracer again, which then lets it through (a
    /// `SECCOMP_RET_TRACE` on that re-run is "allowed"). That holds for
    /// every number the trace-only filter sees and, with the notification
    /// filter, for what it traces: `munmap`, `mprotect`, `clone` and the
    /// `mmap` of anonymous memory are among it. `close` and the `mmap` of
    /// a file are not: the task would wait for a notification nobody
    /// answers.
    fn rewritable(&self, nr: u64, args: &[u64; 6]) -> bool {
        if nr == self.nr_mmap {
            return args[3] & MAP_ANONYMOUS != 0;
        }
        [self.nr_munmap, self.nr_mprotect, self.nr_clone].contains(&nr)
    }

    /// After an injected syscall was let run: waits for its exit stop (and
    /// the new process, for `clone`) and returns its raw result.
    fn finish_injected(
        &mut self,
        key: TaskKey,
        nr: u64,
    ) -> Result<(i64, Option<libc::pid_t>), PlatformError> {
        let mut child = None;
        loop {
            match self.wait_injected(key, Run::Syscall)? {
                Stop::SyscallExit => break,
                Stop::NewChild(pid) if nr == self.nr_clone && child.is_none() => {
                    child = Some(pid);
                    self.task(key)?.tracee.resume(Run::Syscall, 0)?;
                }
                stop => {
                    return Err(
                        self.violation(key, format!("injected syscall: unexpected {stop:?}"))
                    )
                }
            }
        }
        let ret = self.task(key)?.tracee.regs()?.ret();
        Ok((ret, child))
    }

    /// Checks a range the core wants changed, independently of the core:
    /// page-aligned, inside the app's address range and clear of the stub.
    fn check_range(&self, addr: GuestAddr, len: u64) -> Result<(), PlatformError> {
        let page = self.info.page_size;
        let bad = || PlatformError::BadAddress {
            addr,
            len: len as usize,
        };
        let end = addr.checked_add(len).ok_or_else(bad)?;
        if !addr.is_multiple_of(page)
            || !len.is_multiple_of(page)
            || len == 0
            || addr < self.info.min_addr
            || end > self.info.max_addr
            || self
                .info
                .reserved
                .iter()
                .any(|r: &Range<u64>| addr < r.end && end > r.start)
        {
            return Err(bad());
        }
        Ok(())
    }

    fn checked_inject(
        &mut self,
        key: TaskKey,
        what: &str,
        nr: u64,
        args: [u64; 6],
    ) -> Result<i64, PlatformError> {
        let (ret, _) = self.inject(key, nr, args)?;
        if (-4095..0).contains(&ret) {
            // A host errno: for the kernel process's log only.
            let err = io::Error::from_raw_os_error((-ret) as i32);
            return Err(PlatformError::Host(io::Error::new(
                err.kind(),
                format!("{what} in the app process failed: {err}"),
            )));
        }
        Ok(ret)
    }

    /// Maps `fd`, open in task `key`, into it: private, copy-on-write.
    fn map_fd(
        &mut self,
        key: TaskKey,
        addr: GuestAddr,
        len: u64,
        prot: Prot,
        fd: RawFd,
        offset: u64,
    ) -> Result<(), PlatformError> {
        let flags = MAP_PRIVATE | MAP_FIXED;
        let prot = u64::from(prot.0 & Prot::ALL.0);
        let args = [addr, len, prot, flags, fd as u64, offset];
        let ret = self.checked_inject(key, "mmap of an image file", self.nr_mmap, args)?;
        if ret as u64 != addr {
            return Err(self.violation(key, format!("mmap returned {ret:#x}, not {addr:#x}")));
        }
        Ok(())
    }

    /// Opens `file` in task `key`, which waits for a notification, and
    /// returns its number there. The caller must [`Self::take_back`] it
    /// before the task resumes. After an error the task does not have it.
    fn hand_over(&mut self, key: TaskKey, file: &File) -> Result<RawFd, PlatformError> {
        if !self.add_fd {
            return Err(PlatformError::Unsupported(
                "opening files in a running task on this host",
            ));
        }
        let task = self.task(key)?;
        let (&State::Notified { id, .. }, Some(listener)) = (&task.state, &task.listener) else {
            return Err(PlatformError::Unsupported("a file not handed to the task"));
        };
        let listener = Rc::clone(listener);
        match listener.add_fd(id, file.as_fd()) {
            // The lowest free number: the task had no fd open.
            Ok(0) => {
                self.handed_over += 1;
                Ok(0)
            }
            Ok(fd) => Err(self.violation(key, format!("an app process had fds open ({fd})"))),
            Err(err) => Err(err.into()),
        }
    }

    /// Closes `fd`, which [`Self::hand_over`] opened in task `key`. A task
    /// that keeps it must not run again, so it is killed.
    fn take_back(&mut self, key: TaskKey, fd: RawFd) -> Result<(), PlatformError> {
        let args = [fd as u64, 0, 0, 0, 0, 0];
        let closed = self.checked_inject(key, "close of an image file", self.nr_close, args);
        match closed {
            Err(err) if self.tasks.contains_key(&key) => {
                Err(self.violation(key, format!("an app process keeps an fd: {err}")))
            }
            closed => closed.map(drop),
        }
    }

    /// Turns a stop of a running task into the event the core sees.
    fn on_stop(&mut self, pid: libc::pid_t, stop: Stop) -> Result<Option<Event>, PlatformError> {
        let key = pid as TaskKey;
        let Some(task) = self.tasks.get_mut(&key) else {
            if !stop.ended() {
                // A process the platform does not know (a child whose
                // parent died while creating it): it must not run.
                log::warn!("unknown tracee {pid} stopped ({stop:?}); killing it");
                let mut stray = Tracee::new(pid);
                let _ = stray.kill();
            }
            return Ok(None);
        };
        if stop.ended() {
            task.tracee.mark_reaped();
            self.forget(key);
            return Ok(Some(Event {
                task: key,
                trap: Trap::Gone,
            }));
        }
        match task.state {
            State::Running => {}
            // A signal stopped the task at the syscall the core is
            // handling (an interrupt sent while it was still running): it
            // is now in a ptrace stop, still at that syscall for the core.
            State::Notified { .. } if matches!(stop, Stop::Signal(sig) if !is_fault(sig)) => {
                self.converted += 1;
                self.interrupted_notification(key)?;
                return Ok(None);
            }
            _ => return Err(self.violation(key, format!("stop {stop:?} of a stopped task"))),
        }
        let trap = match stop {
            Stop::Seccomp => {
                let regs = task.tracee.regs()?;
                let (nr, args) = regs.syscall();
                task.regs = regs;
                task.state = State::Stopped(StopKind::Seccomp);
                Trap::Syscall(SyscallTrap { nr, args })
            }
            Stop::Signal(sig) => {
                let mut regs = task.tracee.regs()?;
                // Interrupted while waiting for a notification not
                // received yet: about to make that syscall again.
                regs.rewind_interrupted_syscall();
                task.regs = regs;
                task.state = State::Stopped(StopKind::Signal);
                match task.tracee.siginfo() {
                    Some((code, addr)) if is_fault(sig) && code > 0 => Trap::Fault(Fault {
                        signal: sig as u32,
                        code,
                        addr: Some(addr),
                    }),
                    _ => Trap::Interrupted,
                }
            }
            other => return Err(self.violation(key, format!("unexpected stop {other:?}"))),
        };
        Ok(Some(Event { task: key, trap }))
    }
}

/// Whether the host CPU has pointer authentication (aarch64 `HWCAP_PACA`
/// or `HWCAP_PACG`).
fn host_has_pac() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        const HWCAP_PACA: u64 = 1 << 30;
        const HWCAP_PACG: u64 = 1 << 31;
        // SAFETY: plain libc call.
        let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) };
        hwcap & (HWCAP_PACA | HWCAP_PACG) != 0
    }
    #[cfg(target_arch = "x86_64")]
    false
}

/// Whether `pc` is in x86_64's legacy vsyscall page, whose calls the host
/// emulates through seccomp without a real syscall instruction: the
/// syscall made there must not be replaced (the host kills a task whose
/// tracer changes it).
fn in_vsyscall_page(pc: u64) -> bool {
    cfg!(target_arch = "x86_64") && pc >> 32 == 0xffff_ffff
}

/// Signals the CPU raises for a fault of the task itself.
fn is_fault(sig: i32) -> bool {
    matches!(
        sig,
        libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE | libc::SIGTRAP | libc::SIGSYS
    )
}

fn host_cpu_info() -> CpuInfo {
    // SAFETY: plain libc calls.
    unsafe {
        CpuInfo {
            hwcap: libc::getauxval(libc::AT_HWCAP),
            hwcap2: libc::getauxval(libc::AT_HWCAP2),
        }
    }
}

fn vm_io(
    pid: libc::pid_t,
    addr: GuestAddr,
    buf: *mut u8,
    len: usize,
    write: bool,
) -> Result<(), PlatformError> {
    if len == 0 {
        return Ok(());
    }
    let local = libc::iovec {
        iov_base: buf.cast(),
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: len,
    };
    // SAFETY: `local` describes a buffer of `len` bytes owned by the
    // caller (only read for writes); `remote` is only interpreted in the
    // app process.
    let n = unsafe {
        if write {
            libc::process_vm_writev(pid, &local, 1, &remote, 1, 0)
        } else {
            libc::process_vm_readv(pid, &local, 1, &remote, 1, 0)
        }
    };
    if n != len as isize {
        return Err(PlatformError::BadAddress { addr, len });
    }
    Ok(())
}

impl SeccompPlatform {
    /// See [`Platform::freeze`] and `snapshot`.
    fn freeze_spaces(&mut self, spaces: &[FrozenSpace]) -> Result<(), PlatformError> {
        let file = match self.snapshots.take() {
            Some(Snapshots::Prepared(file)) => file,
            other => {
                self.snapshots = other;
                return Err(PlatformError::Unsupported(
                    "freezing without prepare_snapshots, or twice",
                ));
            }
        };
        let named: usize = spaces.iter().map(|s| s.tasks.len()).sum();
        let mut keys: Vec<TaskKey> = spaces.iter().flat_map(|s| s.tasks.clone()).collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.len() != named
            || named != self.tasks.len()
            || spaces.iter().any(|s| s.tasks.is_empty())
        {
            return Err(PlatformError::Unsupported(
                "a freeze must name every task once and no empty address space",
            ));
        }
        let page = self.info.page_size;
        let mut writer = snapshot::Writer::new(file.as_fd(), page);
        let mut images = Vec::with_capacity(spaces.len());
        let mut buf = vec![0u8; snapshot::CHUNK];
        for space in spaces {
            let first = space.tasks[0];
            let mut image = SpaceImage::default();
            for area in &space.areas {
                let len = area.end.saturating_sub(area.start);
                self.check_range(area.start, len)?;
                let mut extents = Vec::new();
                // Memory the core knows to be zero is not read: an
                // address-space reservation can be many gigabytes.
                if !area.zero {
                    if !area.prot.contains(Prot::READ) {
                        self.protect(first, area.start, len, area.prot.union(Prot::READ))?;
                    }
                    let pid = self.task(first)?.tracee.pid;
                    let (mut done, mut gap) = (0u64, 0u64);
                    while done < len {
                        let n = (len - done).min(snapshot::CHUNK as u64) as usize;
                        vm_io(pid, area.start + done, buf.as_mut_ptr(), n, false)?;
                        writer.store(&mut extents, &mut gap, done, &buf[..n])?;
                        done += n as u64;
                    }
                    writer.finish(&mut extents, gap)?;
                }
                image.areas.push(AreaImage {
                    start: area.start,
                    len,
                    prot: area.prot,
                    shared: area.sharing == Sharing::Shared,
                    extents,
                });
            }
            for &key in &space.tasks {
                let (task, _) = self.stopped(key)?;
                let fp = task.tracee.fp_regs()?;
                let xstate = task.tracee.xstate()?;
                #[cfg(target_arch = "aarch64")]
                let tls = task.tracee.tls()?;
                #[cfg(target_arch = "x86_64")]
                let tls = 0;
                let pac = task.tracee.pac_keys()?;
                if pac.is_none() && host_has_pac() {
                    return Err(PlatformError::Unsupported(
                        "the host has pointer authentication but does not let a tracer \
                         read and set the keys (CONFIG_CHECKPOINT_RESTORE)",
                    ));
                }
                image.tasks.push(TaskImage {
                    regs: task.regs,
                    fp,
                    xstate,
                    tls,
                    pac,
                });
            }
            images.push(image);
        }
        for key in keys {
            self.kill(key)?;
        }
        let stored = writer.stored();
        snapshot::seal(file.as_fd())?;
        self.snapshots = Some(Snapshots::Frozen {
            file,
            spaces: images,
            stored,
        });
        Ok(())
    }

    /// See [`Platform::thaw`] and `snapshot`.
    fn thaw_spaces(&mut self) -> Result<Vec<Vec<TaskKey>>, PlatformError> {
        let Some(Snapshots::Frozen { file, spaces, .. }) = self.snapshots.take() else {
            return Err(PlatformError::Unsupported("thawing what was not frozen"));
        };
        let mut keys = Vec::with_capacity(spaces.len());
        for space in &spaces {
            let first = self.spawn_task(&[file.as_fd()])?;
            let result = self.thaw_space(first, file.as_fd(), space);
            match result {
                Ok(space_keys) => keys.push(space_keys),
                Err(err) => {
                    let _ = self.kill(first);
                    return Err(err);
                }
            }
        }
        // `file` is closed here: the app processes hold the mappings only.
        Ok(keys)
    }

    fn thaw_space(
        &mut self,
        first: TaskKey,
        file: BorrowedFd<'_>,
        space: &SpaceImage,
    ) -> Result<Vec<TaskKey>, PlatformError> {
        let fd = file.as_raw_fd() as u64;
        let mut buf = Vec::new();
        for area in &space.areas {
            self.check_range(area.start, area.len)?;
            let inside = |e: &snapshot::Extent| {
                e.len > 0 && e.at.checked_add(e.len).is_some_and(|end| end <= area.len)
            };
            if !area.extents.iter().all(inside) {
                return Err(self.violation(first, "a snapshot extent outside its area".into()));
            }
            if area.shared {
                self.map(first, area.start, area.len, Prot::RW, Sharing::Shared)?;
                buf.resize(snapshot::CHUNK, 0);
                let pid = self.task(first)?.tracee.pid;
                for extent in &area.extents {
                    let mut done = 0u64;
                    while done < extent.len {
                        let n = (extent.len - done).min(snapshot::CHUNK as u64) as usize;
                        snapshot::load(file, extent.offset + done, &mut buf[..n])?;
                        let addr = area.start + extent.at + done;
                        vm_io(pid, addr, buf.as_mut_ptr(), n, true)?;
                        done += n as u64;
                    }
                }
                if area.prot != Prot::RW {
                    self.protect(first, area.start, area.len, area.prot)?;
                }
                continue;
            }
            // What was zero in the template is anonymous memory; only the
            // pages the file really has are mapped from it (see `snapshot`:
            // touching a hole of the file would grow it).
            let whole = matches!(area.extents[..], [e] if e.at == 0 && e.len == area.len);
            if !whole {
                self.map(first, area.start, area.len, area.prot, Sharing::Private)?;
            }
            let prot = u64::from(area.prot.0 & Prot::ALL.0);
            for extent in &area.extents {
                let addr = area.start + extent.at;
                let args = [
                    addr,
                    extent.len,
                    prot,
                    MAP_PRIVATE | MAP_FIXED,
                    fd,
                    extent.offset,
                ];
                let ret = self.checked_inject(first, "mmap of the snapshot", self.nr_mmap, args)?;
                if ret as u64 != addr {
                    return Err(
                        self.violation(first, format!("mmap returned {ret:#x}, not {addr:#x}"))
                    );
                }
            }
        }
        self.checked_inject(
            first,
            "close of the snapshot",
            self.nr_close,
            [fd, 0, 0, 0, 0, 0],
        )?;
        let mut keys = vec![first];
        for _ in 1..space.tasks.len() {
            keys.push(self.clone_task(first, true)?);
        }
        for (&key, image) in keys.iter().zip(&space.tasks) {
            let task = self.task(key)?;
            task.tracee.set_fp_regs(&image.fp)?;
            // After the basic state: it holds the same registers' low parts.
            if let Some(xstate) = &image.xstate {
                task.tracee.set_xstate(xstate)?;
            }
            #[cfg(target_arch = "aarch64")]
            task.tracee.set_tls(image.tls)?;
            if let Some(keys) = &image.pac {
                task.tracee.set_pac_keys(keys)?;
            }
            task.regs = image.regs;
        }
        Ok(keys)
    }
}

impl Platform for SeccompPlatform {
    fn arch(&self) -> Arch {
        self.arch
    }

    fn address_space(&self) -> AddressSpaceInfo {
        self.info.clone()
    }

    fn cpu_info(&self) -> CpuInfo {
        self.hwcap
    }

    fn spawn(&mut self) -> Result<TaskKey, PlatformError> {
        self.spawn_task(&[])
    }

    fn spawn_with_files(&mut self, files: &[&File]) -> Result<TaskKey, PlatformError> {
        let files = &files[..files.len().min(spawn::MAX_KEPT)];
        let keep: Vec<BorrowedFd<'_>> = files.iter().map(|f| f.as_fd()).collect();
        let key = self.spawn_task(&keep)?;
        self.task(key)?.files = files.iter().map(|f| f.as_raw_fd()).collect();
        Ok(key)
    }

    fn maps_files(&self, task: Option<TaskKey>) -> bool {
        self.map_files
            && task.is_none_or(|key| {
                self.add_fd
                    && self.tasks.get(&key).is_some_and(|t| {
                        t.listener.is_some() && matches!(t.state, State::Notified { .. })
                    })
            })
    }

    fn release_files(&mut self, key: TaskKey) -> Result<(), PlatformError> {
        let files = std::mem::take(&mut self.task(key)?.files);
        for fd in files {
            self.checked_inject(
                key,
                "close of an image file",
                self.nr_close,
                [fd as u64, 0, 0, 0, 0, 0],
            )?;
        }
        Ok(())
    }

    fn clone_task(
        &mut self,
        parent: TaskKey,
        share_memory: bool,
    ) -> Result<TaskKey, PlatformError> {
        let mut flags = sys::CLONE_PARENT | libc::SIGCHLD as u64;
        if share_memory {
            flags |= sys::CLONE_VM;
        }
        let (ret, child) = self.inject(parent, self.nr_clone, [flags, 0, 0, 0, 0, 0])?;
        let Some(child) = child else {
            if ret < 0 {
                return Err(PlatformError::NoResources(format!(
                    "clone in the app process failed: {}",
                    io::Error::from_raw_os_error((-ret) as i32)
                )));
            }
            return Err(PlatformError::Violation(format!(
                "clone returned {ret} without a fork event"
            )));
        };
        let mut tracee = Tracee::new(child);
        // The child starts with a SIGSTOP, before running any instruction.
        loop {
            match tracee.wait()? {
                Stop::Signal(libc::SIGSTOP) => break,
                Stop::Signal(sig) if !is_fault(sig) => tracee.resume(Run::Cont, 0)?,
                stop => {
                    let _ = tracee.kill();
                    return Err(PlatformError::Violation(format!(
                        "new app process {child}: unexpected first stop {stop:?}"
                    )));
                }
            }
        }
        // It resumes with the parent's app registers (its own are a copy
        // of the injected call's). Its FP state and thread pointer are the
        // parent's already: injection never touches them.
        let parent = self.task(parent)?;
        let (regs, listener) = (parent.regs, parent.listener.clone());
        self.register(tracee, regs, StopKind::Signal, listener)
    }

    fn kill(&mut self, key: TaskKey) -> Result<(), PlatformError> {
        if let Some(mut task) = self.forget(key) {
            task.tracee.kill()?;
        }
        Ok(())
    }

    fn context(&mut self, key: TaskKey) -> Result<Context, PlatformError> {
        let (task, _) = self.stopped(key)?;
        let fp = task.tracee.fp_regs()?;
        #[cfg(target_arch = "aarch64")]
        let tls = task.tracee.tls()?;
        #[cfg(target_arch = "x86_64")]
        let tls = 0;
        Ok(regs::to_context(&task.regs, &fp, tls))
    }

    fn set_context(&mut self, key: TaskKey, context: &Context) -> Result<(), PlatformError> {
        let (task, _) = self.stopped(key)?;
        let (regs, fp, _tls) = regs::from_context(context, &task.regs).ok_or(
            PlatformError::Unsupported("a context of another architecture"),
        )?;
        task.tracee.set_fp_regs(&fp)?;
        #[cfg(target_arch = "aarch64")]
        task.tracee.set_tls(_tls)?;
        task.regs = regs;
        Ok(())
    }

    fn resume(&mut self, key: TaskKey, resume: Resume) -> Result<(), PlatformError> {
        let task = self.task(key)?;
        if let State::Notified { id, .. } = task.state {
            match resume {
                Resume::Return(ret) => {
                    let listener = task
                        .listener
                        .clone()
                        .expect("a notified task has a listener");
                    if listener.reply(id, ret)? {
                        self.task(key)?.state = State::Running;
                        self.fast += 1;
                        return Ok(());
                    }
                    // The notification is gone: a signal stops the task, or
                    // it makes the call again.
                    self.convert(key)?;
                }
                _ => self.convert(key)?,
            }
        }
        let (task, kind) = self.stopped(key)?;
        match resume {
            Resume::Start { entry, stack } => task.regs.start(entry, stack),
            Resume::Return(ret) => task.regs.set_ret(ret),
            Resume::Continue => {}
        }
        let regs = task.regs;
        match kind {
            StopKind::Seccomp => task.tracee.skip_syscall(&regs)?,
            StopKind::SyscallExit | StopKind::Signal => task.tracee.set_regs(&regs)?,
        }
        task.tracee.resume(Run::Cont, 0)?;
        task.state = State::Running;
        Ok(())
    }

    fn interrupt(&mut self, key: TaskKey) -> Result<(), PlatformError> {
        let task = self.task(key)?;
        let pid = task.tracee.pid;
        // SAFETY: plain syscall; the pid names our unreaped tracee.
        unsafe { libc::syscall(libc::SYS_tgkill, pid, pid, INTERRUPT_SIGNAL) };
        Ok(())
    }

    fn wait(&mut self, timeout: Option<Duration>) -> Result<Option<Event>, PlatformError> {
        // A warm clone runs a copy of its template's platform on a thread
        // of its own.
        self.event_loop.rebind();
        // A timeout too far away to represent is no timeout.
        let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
        let mut slept = false;
        loop {
            // A waker fired since the last report, possibly while the core
            // was busy: tell the core now. (A wake-up that comes later
            // kicks the thread and ends the sleep.)
            let wakes = self.event_loop.wakes();
            if wakes != self.wakes_seen {
                self.wakes_seen = wakes;
                return Ok(None);
            }
            loop {
                match tracer::waitpid(-1, true) {
                    Ok(Some((pid, stop))) => {
                        if let Some(event) = self.on_stop(pid, stop)? {
                            return Ok(Some(event));
                        }
                    }
                    Ok(None) => break,
                    Err(err) if err.raw_os_error() == Some(libc::ECHILD) => break,
                    Err(err) => return Err(err.into()),
                }
            }
            // Notifications: those the last sleep found, or a look now.
            if !slept && !self.listeners.is_empty() {
                self.poll_listeners(Some(Duration::ZERO))?;
            }
            while let Some(fd) = self.ready.pop() {
                if let Some(event) = self.receive(fd)? {
                    return Ok(Some(event));
                }
            }
            // Nothing happened after a wake-up: let the core look again.
            if slept {
                return Ok(None);
            }
            let left = match deadline {
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(None);
                    }
                    Some(deadline - now)
                }
                None => None,
            };
            self.poll_listeners(left)?;
            slept = true;
        }
    }

    fn waker(&self) -> Waker {
        self.event_loop.waker()
    }

    fn read(&mut self, key: TaskKey, addr: GuestAddr, buf: &mut [u8]) -> Result<(), PlatformError> {
        let pid = self.task(key)?.tracee.pid;
        vm_io(pid, addr, buf.as_mut_ptr(), buf.len(), false)
    }

    fn write(&mut self, key: TaskKey, addr: GuestAddr, data: &[u8]) -> Result<(), PlatformError> {
        let pid = self.task(key)?.tracee.pid;
        vm_io(pid, addr, data.as_ptr() as *mut u8, data.len(), true)
    }

    fn map(
        &mut self,
        key: TaskKey,
        addr: GuestAddr,
        len: u64,
        prot: Prot,
        sharing: Sharing,
    ) -> Result<(), PlatformError> {
        self.check_range(addr, len)?;
        let kind = match sharing {
            Sharing::Private => MAP_PRIVATE,
            Sharing::Shared => MAP_SHARED,
        };
        let flags = kind | MAP_ANONYMOUS | MAP_FIXED;
        let prot = u64::from(prot.0 & Prot::ALL.0);
        let args = [addr, len, prot, flags, u64::MAX, 0];
        let ret = self.checked_inject(key, "mmap", self.nr_mmap, args)?;
        if ret as u64 != addr {
            return Err(self.violation(key, format!("mmap returned {ret:#x}, not {addr:#x}")));
        }
        Ok(())
    }

    fn map_file(
        &mut self,
        key: TaskKey,
        addr: GuestAddr,
        len: u64,
        prot: Prot,
        file: &File,
        offset: u64,
    ) -> Result<(), PlatformError> {
        self.check_range(addr, len)?;
        if !offset.is_multiple_of(self.info.page_size) {
            return Err(PlatformError::BadAddress { addr, len: 0 });
        }
        // Handed over at spawn, and still open in the task?
        let fd = file.as_raw_fd();
        if self.task(key)?.files.contains(&fd) {
            return self.map_fd(key, addr, len, prot, fd, offset);
        }
        let fd = self.hand_over(key, file)?;
        let mapped = self.map_fd(key, addr, len, prot, fd, offset);
        // Whatever became of the mapping. (A task that is gone took the
        // fd with it.)
        if self.tasks.contains_key(&key) {
            self.take_back(key, fd)?;
        }
        mapped
    }

    fn unmap(&mut self, key: TaskKey, addr: GuestAddr, len: u64) -> Result<(), PlatformError> {
        self.check_range(addr, len)?;
        self.checked_inject(key, "munmap", self.nr_munmap, [addr, len, 0, 0, 0, 0])?;
        Ok(())
    }

    fn protect(
        &mut self,
        key: TaskKey,
        addr: GuestAddr,
        len: u64,
        prot: Prot,
    ) -> Result<(), PlatformError> {
        self.check_range(addr, len)?;
        let prot = u64::from(prot.0 & Prot::ALL.0);
        self.checked_inject(
            key,
            "mprotect",
            self.nr_mprotect,
            [addr, len, prot, 0, 0, 0],
        )?;
        Ok(())
    }

    fn freeze(&mut self, spaces: &[FrozenSpace]) -> Result<(), PlatformError> {
        self.freeze_spaces(spaces)
    }

    fn thaw(&mut self) -> Result<Vec<Vec<TaskKey>>, PlatformError> {
        self.thaw_spaces()
    }
}

/// Checks that a new app process really is empty but for the stub after
/// the platform has cleared it. The platform clears every app process the
/// same way, by address range and without looking (a confined kernel
/// process cannot read `/proc/<pid>/maps`), so this looks once, at
/// start-up, while `/proc` can still be read: a host that lays a process
/// out differently than [`crate::profile`] assumes is found here and not
/// by an app process that still has host mappings. The answer is kept for
/// the life of the process.
pub fn check_clean_spawn() -> io::Result<()> {
    static CHECK: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    CHECK
        .get_or_init(|| {
            let mut platform = SeccompPlatform::new().map_err(|err| err.to_string())?;
            let key = platform.spawn_task(&[]).map_err(|err| err.to_string())?;
            let pid = platform.tasks[&key].tracee.pid;
            let (left, _) = spawn::foreign_mappings(pid).map_err(|err| err.to_string())?;
            if !left.is_empty() {
                return Err(format!(
                    "host mappings left in a new app address space: {left:#x?}"
                ));
            }
            Ok(())
        })
        .clone()
        .map_err(io::Error::other)
}

impl Drop for SeccompPlatform {
    fn drop(&mut self) {
        let keys: Vec<_> = self.tasks.keys().copied().collect();
        for key in keys {
            let _ = self.kill(key);
        }
    }
}

/// Ends every app process of a sandbox from any thread. See
/// [`SeccompPlatform::killer`].
#[derive(Clone, Debug)]
pub struct AppKiller {
    registry: Arc<Mutex<Registry>>,
}

impl AppKiller {
    /// Kills every app process, and every one created from now on.
    /// [`Platform::wait`] then reports them as [`Trap::Gone`]. Processes
    /// that already ended are not affected: a pidfd never names another
    /// process.
    pub fn kill(&self) -> io::Result<()> {
        let mut registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        registry.killed = true;
        for pidfd in registry.pidfds.values() {
            send_kill(pidfd);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maps(p: &SeccompPlatform, key: TaskKey) -> String {
        std::fs::read_to_string(format!("/proc/{}/maps", p.host_pid(key).unwrap())).unwrap()
    }

    #[test]
    fn starts_with_only_the_stub() {
        let mut p = SeccompPlatform::new().unwrap();
        let key = p.spawn().unwrap();
        let (foreign, _) = spawn::foreign_mappings(p.host_pid(key).unwrap()).unwrap();
        assert!(foreign.is_empty(), "{foreign:#x?}");
        let maps = maps(&p, key);
        let lines: Vec<_> = maps
            .lines()
            .filter(|l| !l.ends_with("[vsyscall]"))
            .collect();
        assert_eq!(lines.len(), 1, "{maps}");
        assert!(
            lines[0].starts_with(&format!("{:x}-", stub::STUB_BASE)),
            "{maps}"
        );
        let info = p.address_space();
        assert!(info.max_addr > stub::STUB_BASE + stub::STUB_RESERVED);
    }

    #[test]
    fn map_protect_unmap_and_memory_access() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let page = p.address_space().page_size;
        let addr = 0x2000_0000;
        p.map(t, addr, 4 * page, Prot::RW, Sharing::Private)
            .unwrap();
        p.write(t, addr + 10, b"hello").unwrap();
        let mut buf = [0; 5];
        p.read(t, addr + 10, &mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        p.protect(t, addr, page, Prot::READ).unwrap();
        assert!(p.write(t, addr, b"x").is_err(), "page is read-only");
        p.unmap(t, addr + page, page).unwrap();
        assert!(p.read(t, addr + page, &mut buf).is_err());
        let maps = maps(&p, t);
        assert!(
            maps.contains(&format!("{:x}-{:x} r--p", addr, addr + page)),
            "{maps}"
        );
        assert!(
            maps.contains(&format!("{:x}-{:x} rw-p", addr + 2 * page, addr + 4 * page)),
            "{maps}"
        );
    }

    #[test]
    fn image_files_are_mapped_private_and_closed_before_the_app_runs() {
        let page = SeccompPlatform::new().unwrap().address_space().page_size;
        let path = std::env::temp_dir().join(format!("hellovm-map-file-{}", std::process::id()));
        let contents: Vec<u8> = (0..2 * page).map(|i| (i % 253) as u8).collect();
        std::fs::write(&path, &contents).unwrap();
        let file = File::open(&path).unwrap();
        let other = File::open(&path).unwrap();

        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn_with_files(&[&file]).unwrap();
        let pid = p.host_pid(t).unwrap();
        let fds = || -> Vec<String> {
            std::fs::read_dir(format!("/proc/{pid}/fd"))
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        };
        assert_eq!(fds(), [file.as_raw_fd().to_string()]);
        let addr = 0x2000_0000;
        p.map_file(t, addr, 2 * page, Prot::READ, &file, 0).unwrap();
        // Only files handed over at spawn, at page-aligned offsets.
        assert!(matches!(
            p.map_file(t, addr, page, Prot::READ, &other, 0),
            Err(PlatformError::Unsupported(_))
        ));
        assert!(p.map_file(t, addr, page, Prot::READ, &file, 1).is_err());
        p.release_files(t).unwrap();
        assert!(fds().is_empty());
        assert!(matches!(
            p.map_file(t, addr, page, Prot::READ, &file, 0),
            Err(PlatformError::Unsupported(_))
        ));

        let mut buf = vec![0; 2 * page as usize];
        p.read(t, addr, &mut buf).unwrap();
        assert_eq!(buf, contents);
        let maps = maps(&p, t);
        let line = maps
            .lines()
            .find(|l| l.starts_with(&format!("{addr:x}-")))
            .unwrap();
        assert!(
            line.contains(" r--p ") && line.ends_with(path.to_str().unwrap()),
            "{maps}"
        );
        // Copy-on-write: the app's writes stay in the app.
        p.protect(t, addr, page, Prot::RW).unwrap();
        p.write(t, addr, b"private").unwrap();
        p.read(t, addr, &mut buf[..7]).unwrap();
        assert_eq!(&buf[..7], b"private");
        assert_eq!(std::fs::read(&path).unwrap(), contents);
        std::fs::remove_file(&path).unwrap();
    }

    /// A platform that maps image files where the host can, whatever the
    /// environment says.
    fn mapping_platform() -> SeccompPlatform {
        static ADD_FD: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let mut p = SeccompPlatform::new().unwrap();
        p.map_files = true;
        p.add_fd = *ADD_FD.get_or_init(crate::probe::add_fd_is_reliable);
        p
    }

    /// Starts `t` at the code of [`syscall_then_spin`] (at `addr`) with a
    /// call `mmap(0, 0, 0, flags, 5, 0)`, waits for it, and returns the
    /// address of the loop after it.
    fn start_mmap(p: &mut SeccompPlatform, t: TaskKey, addr: u64, flags: u64) -> u64 {
        let spin = syscall_then_spin(p, t, addr);
        call_mmap(p, t, addr, flags);
        spin
    }

    fn call_mmap(p: &mut SeccompPlatform, t: TaskKey, pc: u64, flags: u64) {
        let nr = p.arch().syscall_nr(Sysno::Mmap).unwrap();
        let mut context = p.context(t).unwrap();
        context.set_pc(pc);
        match &mut context {
            Context::Aarch64(c) => {
                c.x[8] = nr;
                c.x[..6].copy_from_slice(&[0, 0, 0, flags, 5, 0]);
            }
            Context::X86_64(c) => {
                c.rax = nr;
                [c.rdi, c.rsi, c.rdx, c.r10, c.r8, c.r9] = [0, 0, 0, flags, 5, 0];
            }
        }
        p.set_context(t, &context).unwrap();
        p.resume(t, Resume::Continue).unwrap();
        match next_event(p) {
            Event {
                task,
                trap: Trap::Syscall(trap),
            } if task == t && trap.nr == nr && trap.args[3] == flags => {}
            other => panic!("expected the mmap of {t}, got {other:?}"),
        }
    }

    fn host_fds(p: &SeccompPlatform, key: TaskKey) -> usize {
        std::fs::read_dir(format!("/proc/{}/fd", p.host_pid(key).unwrap()))
            .unwrap()
            .count()
    }

    /// An image file of `pages` pages (already unlinked) and its contents.
    fn image_file(name: &str, pages: u64) -> (File, Vec<u8>) {
        let path = std::env::temp_dir().join(format!("hellovm-{name}-{}", std::process::id()));
        let contents: Vec<u8> = (0..pages * sys::page_size())
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&path, &contents).unwrap();
        let file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        (file, contents)
    }

    /// The app's own `mmap` of a file waits for a notification; the
    /// platform maps the file during it, in a process with a second task
    /// that shares the memory, and no task has an fd before or after.
    #[test]
    fn an_image_file_is_mapped_into_a_running_process() {
        let page = sys::page_size();
        let (file, contents) = image_file("run-time-map", 3);
        let mut p = mapping_platform();
        let t = p.spawn().unwrap();
        let code = 0x2000_0000;
        let spin = syscall_then_spin(&mut p, t, code);
        // Another thread of the process, running all along.
        let other = p.clone_task(t, true).unwrap();
        let mut context = p.context(other).unwrap();
        context.set_pc(spin);
        p.set_context(other, &context).unwrap();
        p.resume(other, Resume::Continue).unwrap();
        assert!(!p.maps_files(Some(t)), "not waiting for a notification");
        assert!(matches!(
            p.map_file(t, 0x3000_0000, page, Prot::READ, &file, 0),
            Err(PlatformError::Unsupported(_))
        ));
        for round in 0..3u64 {
            call_mmap(&mut p, t, code, MAP_PRIVATE);
            assert!(p.is_notified(t) && p.maps_files(Some(t)));
            let addr = 0x3000_0000 + round * 0x10_0000;
            p.map_file(t, addr, 2 * page, Prot::READ, &file, page)
                .unwrap();
            assert_eq!(p.handed_over_files(), round + 1);
            assert_eq!((host_fds(&p, t), host_fds(&p, other)), (0, 0));
            assert!(!p.maps_files(Some(t)), "only once per call");
            let mut buf = vec![0; 2 * page as usize];
            p.read(other, addr, &mut buf).unwrap();
            assert_eq!(buf, contents[page as usize..]);
            // Copy-on-write.
            p.protect(t, addr, page, Prot::RW).unwrap();
            p.write(t, addr, b"private").unwrap();
            let mut on_host = [0; 7];
            std::os::unix::fs::FileExt::read_exact_at(&file, &mut on_host, page).unwrap();
            assert_eq!(on_host, contents[page as usize..page as usize + 7]);
            // The call ends like any other.
            p.resume(t, Resume::Return(addr as i64)).unwrap();
            let context = stop_spinning(&mut p, t);
            assert_eq!(ret_of(&context) as u64, addr);
            assert_eq!(context.pc(), spin);
        }
    }

    /// A range the platform refuses, an offset inside a page or one the
    /// host refuses: an error, and the task, which is alive and has no fd,
    /// can still get a copy.
    #[test]
    fn a_file_that_cannot_be_mapped_leaves_no_fd() {
        let page = sys::page_size();
        let mut p = mapping_platform();
        let t = p.spawn().unwrap();
        let spin = start_mmap(&mut p, t, 0x2000_0000, MAP_PRIVATE);
        let (file, _) = image_file("bad-map", 1);
        let addr = 0x3000_0000;
        for (addr, offset) in [(stub::STUB_BASE, 0), (addr, 1)] {
            assert!(p
                .map_file(t, addr, page, Prot::READ, &file, offset)
                .is_err());
            assert!(p.is_notified(t), "refused before anything was done");
        }
        // The host cannot map a directory: the `mmap` fails after the fd
        // is open in the task.
        let dir = File::open("/").unwrap();
        assert!(matches!(
            p.map_file(t, addr, page, Prot::READ, &dir, 0),
            Err(PlatformError::Host(_))
        ));
        assert_eq!((p.handed_over_files(), host_fds(&p, t)), (1, 0));
        p.map(t, addr, page, Prot::RW, Sharing::Private).unwrap();
        p.resume(t, Resume::Return(1)).unwrap();
        let context = stop_spinning(&mut p, t);
        assert_eq!((ret_of(&context), context.pc()), (1, spin));
    }

    /// A signal that ends the notification before, or pends during, the
    /// hand-over: the file is mapped or it is not, the task never keeps
    /// the fd, and the call still returns what the core says.
    #[test]
    fn a_signal_during_a_hand_over_leaves_no_fd() {
        let page = sys::page_size();
        let (file, contents) = image_file("signal-map", 1);
        let (mut mapped, mut refused) = (0, 0);
        for round in 0..60 {
            let mut p = mapping_platform();
            let t = p.spawn().unwrap();
            let spin = start_mmap(&mut p, t, 0x2000_0000, MAP_PRIVATE);
            p.interrupt(t).unwrap();
            if round % 3 == 0 {
                std::thread::sleep(Duration::from_millis(2));
            }
            let addr = 0x3000_0000;
            match p.map_file(t, addr, page, Prot::READ, &file, 0) {
                Ok(()) => {
                    mapped += 1;
                    let mut buf = vec![0; page as usize];
                    p.read(t, addr, &mut buf).unwrap();
                    assert_eq!(buf, contents);
                }
                Err(PlatformError::Host(_)) => {
                    refused += 1;
                    p.map(t, addr, page, Prot::RW, Sharing::Private).unwrap();
                }
                Err(err) => panic!("round {round}: {err}"),
            }
            assert_eq!(host_fds(&p, t), 0, "round {round}");
            p.resume(t, Resume::Return(7)).unwrap();
            let context = stop_spinning(&mut p, t);
            assert_eq!((ret_of(&context), context.pc()), (7, spin));
        }
        println!("hand-over against a signal: {mapped} mapped, {refused} refused");
        assert!(refused > 0, "the signal never came first");
    }

    /// A signal that comes when the task already has the fd: it ends the
    /// notification, and the platform maps and closes from that stop.
    #[test]
    fn a_signal_after_the_fd_is_open_changes_nothing() {
        let page = sys::page_size();
        let (file, contents) = image_file("late-signal-map", 1);
        let mut p = mapping_platform();
        let t = p.spawn().unwrap();
        let spin = start_mmap(&mut p, t, 0x2000_0000, MAP_PRIVATE);
        let fd = p.hand_over(t, &file).unwrap();
        assert_eq!(host_fds(&p, t), 1);
        p.interrupt(t).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let addr = 0x3000_0000;
        p.map_fd(t, addr, page, Prot::READ, fd, 0).unwrap();
        p.take_back(t, fd).unwrap();
        assert_eq!(host_fds(&p, t), 0);
        let mut buf = vec![0; page as usize];
        p.read(t, addr, &mut buf).unwrap();
        assert_eq!(buf, contents);
        p.resume(t, Resume::Return(4)).unwrap();
        let context = stop_spinning(&mut p, t);
        assert_eq!((ret_of(&context), context.pc()), (4, spin));
    }

    /// A task that already has an fd open is not given another: K's rule
    /// that there is never one is broken, so the task must not run again.
    #[test]
    fn a_task_with_an_fd_open_is_killed() {
        let mut p = mapping_platform();
        let t = p.spawn().unwrap();
        start_mmap(&mut p, t, 0x2000_0000, MAP_PRIVATE);
        let (file, _) = image_file("second-fd", 1);
        assert_eq!(p.hand_over(t, &file).unwrap(), 0);
        let page = sys::page_size();
        assert!(matches!(
            p.map_file(t, 0x3000_0000, page, Prot::READ, &file, 0),
            Err(PlatformError::Violation(_))
        ));
        assert_eq!(p.task_count(), 0);
    }

    /// Where a file cannot be handed over (no notifications, files not to
    /// be mapped, a host whose `ADDFD` cannot be relied on, an `mmap` made
    /// at the stub's instruction), the platform says so and the `mmap`
    /// stops for the tracer, as before.
    #[test]
    fn files_are_not_handed_over_to_a_traced_call() {
        let page = sys::page_size();
        let (file, _) = image_file("traced-map", 1);
        for case in ["no notifications", "off", "unreliable", "at the stub"] {
            let mut p = mapping_platform();
            match case {
                "no notifications" => p.set_fast_path(false),
                "off" => p.map_files = false,
                "unreliable" => p.add_fd = false,
                _ => {}
            }
            let t = p.spawn().unwrap();
            if case == "at the stub" {
                call_mmap(&mut p, t, stub::STUB_SYSCALL, MAP_PRIVATE);
            } else {
                start_mmap(&mut p, t, 0x2000_0000, MAP_PRIVATE);
            }
            assert!(!p.is_notified(t), "{case}");
            assert!(!p.maps_files(Some(t)), "{case}");
            assert!(
                matches!(
                    p.map_file(t, 0x3000_0000, page, Prot::READ, &file, 0),
                    Err(PlatformError::Unsupported(_))
                ),
                "{case}"
            );
            // Anything else can be injected there, also in place.
            p.map(t, 0x3000_0000, page, Prot::RW, Sharing::Private)
                .unwrap();
            assert_eq!(host_fds(&p, t), 0, "{case}");
        }
    }

    /// On a host whose `ADDFD` cannot be relied on, files are still mapped
    /// at `execve`, which does not use it. Nothing is opened in a running
    /// task, even one that waits for a notification, whatever the core
    /// asks for.
    #[test]
    fn without_a_reliable_add_fd_only_execve_maps_files() {
        let page = sys::page_size();
        let (file, contents) = image_file("execve-only", 1);
        let (other, _) = image_file("execve-only-other", 1);
        let mut p = mapping_platform();
        p.add_fd = false;
        assert!(p.maps_files(None));
        let t = p.spawn_with_files(&[&file]).unwrap();
        let addr = 0x3000_0000;
        p.map_file(t, addr, page, Prot::READ, &file, 0).unwrap();
        p.release_files(t).unwrap();
        let mut buf = vec![0; page as usize];
        p.read(t, addr, &mut buf).unwrap();
        assert_eq!(buf, contents);

        start_syscall(&mut p, t);
        expect_syscall(&mut p, t);
        assert!(p.is_notified(t) && !p.maps_files(Some(t)));
        assert!(matches!(
            p.map_file(t, addr, page, Prot::READ, &other, 0),
            Err(PlatformError::Unsupported(_))
        ));
        assert!(p.is_notified(t), "refused before anything was done");
        assert_eq!((p.handed_over_files(), host_fds(&p, t)), (0, 0));
    }

    /// The platform uses what the probe found, and the probe's question
    /// opens nothing and answers nothing, even on a listener that has a
    /// notification (the probe's own never has one).
    #[test]
    fn the_probe_changes_nothing() {
        let p = SeccompPlatform::new().unwrap();
        let profile = profile::host_profile().unwrap();
        assert_eq!(p.map_files, profile.map_files());
        assert_eq!(p.add_fd, profile.add_fd());
        assert!(p.map_files || !p.add_fd, "not asked for nothing");
        let mut p = mapping_platform();
        let t = p.spawn().unwrap();
        let spin = start_mmap(&mut p, t, 0x2000_0000, MAP_PRIVATE);
        let listener = p.tasks[&t].listener.clone().unwrap();
        assert_ne!(notification_id(&p, t), 0, "the probe's id");
        assert_eq!(crate::probe::knows_send_flag(listener.raw_fd()), p.add_fd);
        assert!(p.is_notified(t));
        assert_eq!(host_fds(&p, t), 0);
        // Still unanswered: this answer is the one that counts.
        p.resume(t, Resume::Return(7)).unwrap();
        let context = stop_spinning(&mut p, t);
        assert_eq!((ret_of(&context), context.pc()), (7, spin));
    }

    /// A line of `/proc/self/task/<tid>/status` that holds a signal set.
    fn signal_set(tid: libc::pid_t, name: &str) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/self/task/{tid}/status")).unwrap();
        let line = status.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        u64::from_str_radix(line.trim_start_matches(':').trim(), 16).unwrap()
    }

    /// Every signal is blocked while the host waits for the task to open
    /// the fd, and the mask is as before afterwards, whether that worked
    /// or not.
    #[test]
    fn signals_are_blocked_only_while_an_fd_is_opened() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (file, _) = image_file("masked", 1);
        let mut p = mapping_platform();
        let t = p.spawn().unwrap();
        start_mmap(&mut p, t, 0x2000_0000, MAP_PRIVATE);
        let listener = p.tasks[&t].listener.clone().unwrap();
        let id = notification_id(&p, t);
        // SAFETY: plain syscall.
        let tid = unsafe { libc::gettid() };
        let before = signal_set(tid, "SigBlk");
        let bit = |sig: libc::c_int| 1u64 << (sig - 1);
        assert_eq!(before & bit(libc::SIGCHLD), 0);
        assert_ne!(before & bit(libc::SIGURG), 0, "the event loop blocks it");
        let all = !(bit(libc::SIGKILL) | bit(libc::SIGSTOP));

        // For a notification that does not exist.
        assert!(listener.add_fd(id ^ 1, file.as_fd()).is_err());
        assert_eq!(signal_set(tid, "SigBlk"), before, "after a failure");
        assert_eq!(listener.add_fd(id, file.as_fd()).unwrap(), 0);
        assert_eq!(signal_set(tid, "SigBlk"), before, "after a success");

        // Another thread watches the mask while the task opens more fds
        // (or, once it has too many, refuses to).
        let (done, seen) = (AtomicBool::new(false), AtomicBool::new(false));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    if signal_set(tid, "SigBlk") == all {
                        seen.store(true, Ordering::SeqCst);
                    }
                }
            });
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline && !seen.load(Ordering::SeqCst) {
                let _ = listener.add_fd(id, file.as_fd());
            }
            done.store(true, Ordering::SeqCst);
        });
        assert!(seen.load(Ordering::SeqCst), "never saw the signals blocked");
        assert_eq!(signal_set(tid, "SigBlk"), before);
    }

    #[test]
    fn a_wake_up_that_came_before_the_wait_is_reported() {
        let mut p = SeccompPlatform::new().unwrap();
        // The loop is not asleep when the waker fires; without a task or a
        // timeout, a lost wake-up would block this wait forever.
        p.waker().wake();
        assert!(p.wait(None).unwrap().is_none());
    }

    #[test]
    fn refuses_ranges_outside_the_app_area() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let page = p.address_space().page_size;
        assert!(p
            .map(t, stub::STUB_BASE, page, Prot::RW, Sharing::Private)
            .is_err());
        assert!(p.map(t, 0, page, Prot::RW, Sharing::Private).is_err());
        assert!(p
            .map(t, 0x2000_0001, page, Prot::RW, Sharing::Private)
            .is_err());
        assert!(p.unmap(t, u64::MAX - page + 1, page).is_err());
        // The stub is still there and working.
        p.map(t, 0x2000_0000, page, Prot::RW, Sharing::Private)
            .unwrap();
    }

    #[test]
    fn fork_copies_and_shares_memory() {
        let mut p = SeccompPlatform::new().unwrap();
        let parent = p.spawn().unwrap();
        let page = p.address_space().page_size;
        let private = 0x2000_0000;
        let shared = 0x3000_0000;
        p.map(parent, private, page, Prot::RW, Sharing::Private)
            .unwrap();
        p.map(parent, shared, page, Prot::RW, Sharing::Shared)
            .unwrap();
        p.write(parent, private, b"before").unwrap();
        let forked = p.clone_task(parent, false).unwrap();
        let thread = p.clone_task(parent, true).unwrap();
        assert_ne!(p.host_pid(forked), p.host_pid(parent));
        p.write(parent, private, b"parent").unwrap();
        p.write(forked, shared, b"forked").unwrap();
        let mut buf = [0; 6];
        p.read(forked, private, &mut buf).unwrap();
        assert_eq!(&buf, b"before", "copy-on-write");
        p.read(thread, private, &mut buf).unwrap();
        assert_eq!(&buf, b"parent", "same address space");
        p.read(parent, shared, &mut buf).unwrap();
        assert_eq!(&buf, b"forked", "MAP_SHARED stays shared across fork");
        // Injection works in the new processes too.
        p.map(forked, 0x4000_0000, page, Prot::RW, Sharing::Private)
            .unwrap();
        assert!(p.read(parent, 0x4000_0000, &mut buf).is_err());
        p.map(thread, 0x5000_0000, page, Prot::RW, Sharing::Private)
            .unwrap();
        p.read(parent, 0x5000_0000, &mut buf).unwrap();
        p.kill(parent).unwrap();
        p.read(thread, private, &mut buf).unwrap();
        assert_eq!(p.task_count(), 2);
    }

    #[test]
    fn freeze_and_thaw_keep_memory_and_registers() {
        use hellovm_core::platform::FrozenArea;
        let mut p = SeccompPlatform::new().unwrap();
        p.prepare_snapshots().unwrap();
        let t = p.spawn().unwrap();
        let page = p.address_space().page_size;
        let (private, shared, hidden) = (0x2000_0000, 0x3000_0000, 0x4000_0000);
        p.map(t, private, 4 * page, Prot::RW, Sharing::Private)
            .unwrap();
        p.write(t, private + 3 * page + 5, b"private").unwrap();
        p.map(t, shared, page, Prot::RW, Sharing::Shared).unwrap();
        p.write(t, shared, b"shared").unwrap();
        p.map(t, hidden, page, Prot::RW, Sharing::Private).unwrap();
        p.write(t, hidden, b"hidden").unwrap();
        p.protect(t, hidden, page, Prot::NONE).unwrap();
        let u = p.clone_task(t, true).unwrap();
        let mut context = p.context(u).unwrap();
        context.set_pc(0x1234_5678);
        context.set_thread_pointer(0xabcd_0000);
        p.set_context(u, &context).unwrap();
        let pac = p.tasks[&t].tracee.pac_keys().unwrap();
        let wide = set_wide_registers(&p.tasks[&u].tracee);
        // A reservation: never writable, so the core knows it is zero.
        let reserved = 0x5000_0000;
        p.map(t, reserved, 64 * page, Prot::NONE, Sharing::Private)
            .unwrap();
        let area = |start, pages, prot, sharing| FrozenArea {
            start,
            end: start + pages * page,
            prot,
            sharing,
            zero: false,
        };
        p.freeze(&[FrozenSpace {
            tasks: vec![t, u],
            areas: vec![
                area(private, 4, Prot::RW, Sharing::Private),
                area(shared, 1, Prot::RW, Sharing::Shared),
                area(hidden, 1, Prot::NONE, Sharing::Private),
                FrozenArea {
                    zero: true,
                    ..area(reserved, 64, Prot::NONE, Sharing::Private)
                },
            ],
        }])
        .unwrap();
        assert_eq!(p.task_count(), 0, "the frozen tasks are gone");
        let (stored, areas) = p.snapshot_size().unwrap();
        // Small areas are stored whole (4 + 1 + 1 pages); the reservation
        // is not stored at all.
        assert_eq!((stored, areas), (6 * page, 4));
        let Some(Snapshots::Frozen { file, .. }) = &p.snapshots else {
            panic!("not frozen");
        };
        let file = file.try_clone().unwrap();
        let allocated = || {
            // SAFETY: an all-zero stat is valid; fstat fills it.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: plain fstat on our fd.
            assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) }, 0);
            stat.st_blocks as u64 * 512
        };
        assert_eq!(allocated(), 6 * page);
        let keys = p.thaw().unwrap();
        let (t2, u2) = (keys[0][0], keys[0][1]);
        let mut buf = [0u8; 7];
        p.read(t2, private + 3 * page + 5, &mut buf).unwrap();
        assert_eq!(&buf, b"private");
        p.read(u2, shared, &mut buf[..6]).unwrap();
        assert_eq!(&buf[..6], b"shared");
        assert!(p.read(t2, hidden, &mut buf).is_err(), "PROT_NONE again");
        p.protect(t2, hidden, page, Prot::READ).unwrap();
        p.read(u2, hidden, &mut buf[..6]).unwrap();
        assert_eq!(&buf[..6], b"hidden");
        let back = p.context(u2).unwrap();
        assert_eq!(back.pc(), 0x1234_5678);
        if host_has_pac() {
            let after = p.tasks[&t2].tracee.pac_keys().unwrap();
            assert!(after.is_some(), "pointer-authentication keys are readable");
            assert_eq!(after, pac, "the template's keys, not the new process's");
        }
        assert_eq!(back.thread_pointer(), 0xabcd_0000);
        assert_eq!(
            wide_registers(&p.tasks[&u2].tracee),
            wide,
            "the registers beyond the basic FP/SIMD state"
        );
        // Copy-on-write: a write lands in the clone only, and the private
        // area comes from the snapshot file, which the app no longer holds.
        p.write(t2, private, b"changed").unwrap();
        p.read(u2, private, &mut buf).unwrap();
        assert_eq!(&buf, b"changed", "threads share the address space");
        let maps = maps(&p, t2);
        assert!(maps.contains("hellovm-snapshot"), "{maps}");
        // The clone reads and writes memory that was zero in the template
        // (the first three pages of `private`, which the file holds as
        // zeros, and the reservation, which it does not hold): the host
        // must not allocate anything in the file for it.
        let mut zeros = vec![1u8; 3 * page as usize];
        p.read(t2, private + page, &mut zeros[..2 * page as usize])
            .unwrap();
        assert!(zeros[..2 * page as usize].iter().all(|&b| b == 0));
        p.write(t2, private + page, &zeros[..2 * page as usize])
            .unwrap();
        p.protect(t2, reserved, 64 * page, Prot::RW).unwrap();
        for i in 0..64 {
            p.read(t2, reserved + i * page, &mut buf).unwrap();
            assert_eq!(buf, [0; 7]);
            p.write(t2, reserved + i * page, b"written").unwrap();
        }
        assert_eq!(allocated(), 6 * page, "a clone grew the snapshot file");
        let fds = std::fs::read_dir(format!("/proc/{}/fd", p.host_pid(t2).unwrap()))
            .unwrap()
            .count();
        assert_eq!(fds, 0, "the app process holds no fd");
        assert!(p.thaw().is_err(), "thawed once per copy of the platform");
    }

    /// Puts a value in registers that only the extended state holds (the
    /// upper halves of the AVX registers), where the host has them, and
    /// returns what [`wide_registers`] then reads.
    fn set_wide_registers(tracee: &Tracee) -> Option<Vec<u8>> {
        #[cfg(target_arch = "x86_64")]
        if let Some(mut state) = tracee.xstate().unwrap() {
            // The XSAVE area: the features the host has at 464, those in
            // use at 512, bit 2 is AVX, whose registers are at 576.
            let has = u64::from_le_bytes(state[464..472].try_into().unwrap());
            if has & 4 != 0 && state.len() >= 832 {
                state[512] |= 7;
                state[576..832].fill(0xab);
                tracee.set_xstate(&state).unwrap();
            }
        }
        wide_registers(tracee)
    }

    fn wide_registers(tracee: &Tracee) -> Option<Vec<u8>> {
        let state = tracee.xstate().unwrap()?;
        #[cfg(target_arch = "x86_64")]
        let state = state[576..832.min(state.len())].to_vec();
        Some(state)
    }

    /// Code that loops forever at `addr`: `b .` / `jmp .`.
    fn spin_at(p: &mut SeccompPlatform, t: TaskKey, addr: u64) {
        let page = p.address_space().page_size;
        #[cfg(target_arch = "aarch64")]
        let code = [0x00, 0x00, 0x00, 0x14];
        #[cfg(target_arch = "x86_64")]
        let code = [0xeb, 0xfe];
        p.map(t, addr, 2 * page, Prot::RW, Sharing::Private)
            .unwrap();
        p.write(t, addr, &code).unwrap();
        p.protect(t, addr, page, Prot::READ.union(Prot::EXEC))
            .unwrap();
    }

    #[test]
    fn interrupt_stops_a_spinning_task() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let page = p.address_space().page_size;
        let addr = 0x2000_0000;
        spin_at(&mut p, t, addr);
        p.resume(
            t,
            Resume::Start {
                entry: addr,
                stack: addr + 2 * page,
            },
        )
        .unwrap();
        assert_eq!(p.wait(Some(Duration::from_millis(50))).unwrap(), None);
        p.interrupt(t).unwrap();
        // `wait` returns `Ok(None)` after any wake, and the wake generation
        // in `wake.rs` is process-global, so another test in this process
        // can make a single `wait` return `None` before the stop is
        // reported. Loop until the event arrives or the deadline has passed.
        // `None` is not a successful result.
        let deadline = Instant::now() + Duration::from_secs(10);
        let event = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                panic!("interrupt did not stop the spinning task before the deadline");
            }
            if let Some(event) = p.wait(Some(left)).unwrap() {
                break event;
            }
        };
        assert_eq!(
            event,
            Event {
                task: t,
                trap: Trap::Interrupted
            }
        );
        assert_eq!(p.context(t).unwrap().pc(), addr);
        // Resuming continues the loop.
        p.resume(t, Resume::Continue).unwrap();
        assert_eq!(p.wait(Some(Duration::from_millis(50))).unwrap(), None);
    }

    /// Code at `addr` that makes one syscall and then loops forever:
    /// `svc #0; b .` / `syscall; jmp .`. Returns the address of the loop.
    fn syscall_then_spin(p: &mut SeccompPlatform, t: TaskKey, addr: u64) -> u64 {
        let page = p.address_space().page_size;
        #[cfg(target_arch = "aarch64")]
        let code = [0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
        #[cfg(target_arch = "x86_64")]
        let code = [0x0f, 0x05, 0xeb, 0xfe];
        p.map(t, addr, 2 * page, Prot::RW, Sharing::Private)
            .unwrap();
        p.write(t, addr, &code).unwrap();
        p.protect(t, addr, page, Prot::READ.union(Prot::EXEC))
            .unwrap();
        addr + SYSCALL_INSN_LEN
    }

    const ARG0: u64 = 0x1234_5678;

    fn getppid(p: &SeccompPlatform) -> u64 {
        p.arch().syscall_nr(Sysno::Getppid).unwrap()
    }

    /// Starts `t` at the code of [`syscall_then_spin`], making `getppid`
    /// with [`ARG0`] as its first argument.
    fn start_syscall(p: &mut SeccompPlatform, t: TaskKey) -> u64 {
        let addr = 0x2000_0000;
        let spin = syscall_then_spin(p, t, addr);
        let page = p.address_space().page_size;
        let nr = getppid(p);
        let mut context = p.context(t).unwrap();
        context.set_pc(addr);
        context.set_sp(addr + 2 * page);
        match &mut context {
            Context::Aarch64(c) => {
                c.x[8] = nr;
                c.x[0] = ARG0;
            }
            Context::X86_64(c) => {
                c.rax = nr;
                c.rdi = ARG0;
            }
        }
        p.set_context(t, &context).unwrap();
        p.resume(t, Resume::Continue).unwrap();
        spin
    }

    /// The next event, waiting at most 10 s (`wait` may return `None` for a
    /// wake-up meant for another test of this process).
    fn next_event(p: &mut SeccompPlatform) -> Event {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "no event before the deadline");
            if let Some(event) = p.wait(Some(left)).unwrap() {
                return event;
            }
        }
    }

    fn expect_syscall(p: &mut SeccompPlatform, t: TaskKey) {
        let nr = getppid(p);
        match next_event(p) {
            Event {
                task,
                trap: Trap::Syscall(trap),
            } if task == t && trap.nr == nr && trap.args[0] == ARG0 => {}
            other => panic!("expected getppid({ARG0:#x}) of {t}, got {other:?}"),
        }
    }

    /// Interrupts the spinning task and returns its context.
    fn stop_spinning(p: &mut SeccompPlatform, t: TaskKey) -> Context {
        p.interrupt(t).unwrap();
        assert_eq!(
            next_event(p),
            Event {
                task: t,
                trap: Trap::Interrupted
            }
        );
        p.context(t).unwrap()
    }

    fn ret_of(context: &Context) -> i64 {
        match context {
            Context::Aarch64(c) => c.x[0] as i64,
            Context::X86_64(c) => c.rax as i64,
        }
    }

    #[test]
    fn a_notified_syscall_is_answered_without_a_ptrace_stop() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let spin = start_syscall(&mut p, t);
        expect_syscall(&mut p, t);
        assert!(p.is_notified(t), "the fast path is on by default");
        // Memory is readable while the task waits.
        let mut code = [0u8; 2];
        p.read(t, 0x2000_0000, &mut code).unwrap();
        p.resume(t, Resume::Return(77)).unwrap();
        assert_eq!(p.fast_path_stats(), (1, 0));
        let context = stop_spinning(&mut p, t);
        assert_eq!(ret_of(&context), 77);
        assert_eq!(context.pc(), spin);
    }

    #[test]
    fn the_context_of_a_notified_task_is_the_one_at_the_syscall() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let spin = start_syscall(&mut p, t);
        expect_syscall(&mut p, t);
        let context = p.context(t).unwrap();
        assert!(!p.is_notified(t), "converted to a ptrace stop");
        assert_eq!(p.fast_path_stats(), (0, 1));
        assert_eq!(context.pc(), spin, "right after the syscall instruction");
        match &context {
            Context::Aarch64(c) => assert_eq!((c.x[8], c.x[0]), (getppid(&p), ARG0)),
            Context::X86_64(c) => assert_eq!(c.rdi, ARG0),
        }
        // The address space can be changed now, and the syscall completes.
        let page = p.address_space().page_size;
        p.map(t, 0x3000_0000, page, Prot::RW, Sharing::Private)
            .unwrap();
        p.resume(t, Resume::Return(55)).unwrap();
        let context = stop_spinning(&mut p, t);
        assert_eq!(ret_of(&context), 55);
        assert_eq!(context.pc(), spin);
    }

    /// A signal (an interrupt the core sent while the task still ran) ends
    /// the notification while the core handles the syscall; the answer
    /// still arrives, whether the platform sees the stop first, the core's
    /// answer finds the notification gone, or the answer wins the race.
    #[test]
    fn a_late_interrupt_does_not_lose_the_answer() {
        for stop_seen_first in [false, true] {
            let mut p = SeccompPlatform::new().unwrap();
            let t = p.spawn().unwrap();
            let spin = start_syscall(&mut p, t);
            expect_syscall(&mut p, t);
            let pid = p.host_pid(t).unwrap();
            // SAFETY: plain syscall to our tracee.
            unsafe { libc::syscall(libc::SYS_tgkill, pid, pid, INTERRUPT_SIGNAL) };
            if stop_seen_first {
                std::thread::sleep(Duration::from_millis(50));
                // The stop is not an event: the core is handling the
                // syscall already.
                assert_eq!(p.wait(Some(Duration::from_millis(50))).unwrap(), None);
                assert!(!p.is_notified(t));
            }
            p.resume(t, Resume::Return(9)).unwrap();
            // Without the stop seen first, the answer may also beat the
            // signal; the signal then stops the task later, as a spurious
            // interrupt.
            let (fast, converted) = p.fast_path_stats();
            assert_eq!(fast + converted, 1);
            if stop_seen_first {
                assert_eq!(converted, 1);
            }
            let context = stop_spinning(&mut p, t);
            assert_eq!(ret_of(&context), 9, "stop seen first: {stop_seen_first}");
            assert_eq!(context.pc(), spin);
        }
    }

    /// An interrupt that comes while the syscall waits for a notification
    /// the platform has not received: the task stops before the syscall
    /// and makes it again when resumed.
    #[test]
    fn an_interrupted_pending_notification_is_made_again() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let spin = start_syscall(&mut p, t);
        // The task is waiting in the host kernel by now; nobody received
        // its notification.
        std::thread::sleep(Duration::from_millis(50));
        p.interrupt(t).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            next_event(&mut p),
            Event {
                task: t,
                trap: Trap::Interrupted
            }
        );
        let context = p.context(t).unwrap();
        assert_eq!(
            context.pc(),
            spin - SYSCALL_INSN_LEN,
            "on the syscall instruction"
        );
        match &context {
            Context::Aarch64(c) => assert_eq!((c.x[8], c.x[0]), (getppid(&p), ARG0)),
            Context::X86_64(c) => assert_eq!((c.rax, c.rdi), (getppid(&p), ARG0)),
        }
        p.resume(t, Resume::Continue).unwrap();
        expect_syscall(&mut p, t);
        p.resume(t, Resume::Return(3)).unwrap();
        let context = stop_spinning(&mut p, t);
        assert_eq!(ret_of(&context), 3);
    }

    /// What freezing and thawing task `t` (a paused container, a suspended
    /// host) does to its wait for a notification: the wait ends without a
    /// ptrace stop for the platform to see, and the task makes the same
    /// syscall again. Here a signal ends the wait, and its stop is taken
    /// behind the platform's back.
    fn make_the_call_again(p: &mut SeccompPlatform, t: TaskKey) {
        let tracee = &mut p.tasks.get_mut(&t).unwrap().tracee;
        // SAFETY: plain syscall to our tracee.
        unsafe { libc::syscall(libc::SYS_tgkill, tracee.pid, tracee.pid, INTERRUPT_SIGNAL) };
        assert_eq!(tracee.wait().unwrap(), Stop::Signal(INTERRUPT_SIGNAL));
        tracee.resume(Run::Cont, 0).unwrap();
    }

    fn notification_id(p: &SeccompPlatform, t: TaskKey) -> u64 {
        match p.tasks[&t].state {
            State::Notified { id, .. } => id,
            ref state => panic!("{t} is {state:?}"),
        }
    }

    /// A call made again while the core handles it is the same call: no
    /// second event, and the answer goes to the new notification.
    #[test]
    fn a_call_made_again_is_not_a_second_one() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let spin = start_syscall(&mut p, t);
        expect_syscall(&mut p, t);
        for _ in 0..3 {
            let id = notification_id(&p, t);
            make_the_call_again(&mut p, t);
            let deadline = Instant::now() + Duration::from_secs(10);
            while notification_id(&p, t) == id {
                assert!(Instant::now() < deadline, "no new notification");
                assert_eq!(p.wait(Some(Duration::from_millis(50))).unwrap(), None);
            }
        }
        p.resume(t, Resume::Return(21)).unwrap();
        assert_eq!(p.fast_path_stats(), (1, 0));
        let context = stop_spinning(&mut p, t);
        assert_eq!((ret_of(&context), context.pc()), (21, spin));
    }

    /// The core acts on a call that is being made again before the
    /// platform knows: wherever the task is by then (about to make the
    /// call, or waiting for the new notification), an answer, a look at its
    /// context and an injected syscall find it at that call, once.
    #[test]
    fn a_call_being_made_again_can_be_acted_on() {
        for round in 0..60 {
            let mut p = SeccompPlatform::new().unwrap();
            let t = p.spawn().unwrap();
            let spin = start_syscall(&mut p, t);
            expect_syscall(&mut p, t);
            make_the_call_again(&mut p, t);
            if round % 2 == 0 {
                std::thread::sleep(Duration::from_millis(2));
            }
            match round % 3 {
                0 => {}
                1 => assert_eq!(p.context(t).unwrap().pc(), spin),
                _ => {
                    let page = p.address_space().page_size;
                    p.map(t, 0x3000_0000, page, Prot::RW, Sharing::Private)
                        .unwrap();
                }
            }
            p.resume(t, Resume::Return(round)).unwrap();
            let context = stop_spinning(&mut p, t);
            assert_eq!((ret_of(&context), context.pc()), (round, spin));
        }
    }

    /// A task that makes another call instead (another thread changed its
    /// code meanwhile) is not at the call the core handles: it is killed.
    #[test]
    fn another_call_instead_of_the_same_one_is_a_violation() {
        for platform_acts_first in [false, true] {
            let mut p = SeccompPlatform::new().unwrap();
            let t = p.spawn().unwrap();
            let spin = start_syscall(&mut p, t);
            expect_syscall(&mut p, t);
            // The same instruction, with another first argument.
            let tracee = &mut p.tasks.get_mut(&t).unwrap().tracee;
            // SAFETY: plain syscall to our tracee.
            unsafe { libc::syscall(libc::SYS_tgkill, tracee.pid, tracee.pid, INTERRUPT_SIGNAL) };
            assert_eq!(tracee.wait().unwrap(), Stop::Signal(INTERRUPT_SIGNAL));
            let mut regs = tracee.regs().unwrap();
            let (nr, mut args) = regs.syscall();
            args[0] ^= 1;
            regs.interrupted_notification(spin);
            regs.prepare_syscall(spin - SYSCALL_INSN_LEN, nr, args);
            tracee.set_regs(&regs).unwrap();
            tracee.resume(Run::Cont, 0).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let result = if platform_acts_first {
                p.context(t).map(drop)
            } else {
                p.wait(Some(Duration::from_secs(10))).map(drop)
            };
            assert!(
                matches!(result, Err(PlatformError::Violation(_))),
                "{platform_acts_first}: {result:?}"
            );
            assert_eq!(p.task_count(), 0);
        }
    }

    /// The call is made again while the task has an image file open: the
    /// file is mapped and closed all the same. Once the platform's
    /// notification is gone, the file is not opened at all.
    #[test]
    fn a_mmap_made_again_leaves_no_fd() {
        let page = sys::page_size();
        let (file, contents) = image_file("again-map", 1);
        let addr = 0x3000_0000;
        for round in 0..20 {
            let mut p = mapping_platform();
            let t = p.spawn().unwrap();
            let spin = start_mmap(&mut p, t, 0x2000_0000, MAP_PRIVATE);
            let open = round % 2 == 0;
            let fd = open.then(|| p.hand_over(t, &file).unwrap());
            make_the_call_again(&mut p, t);
            if round % 4 < 2 {
                std::thread::sleep(Duration::from_millis(2));
            }
            if let Some(fd) = fd {
                p.map_fd(t, addr, page, Prot::READ, fd, 0).unwrap();
                p.take_back(t, fd).unwrap();
                let mut buf = vec![0; page as usize];
                p.read(t, addr, &mut buf).unwrap();
                assert_eq!(buf, contents);
            } else {
                assert!(matches!(
                    p.map_file(t, addr, page, Prot::READ, &file, 0),
                    Err(PlatformError::Host(_))
                ));
                p.map(t, addr, page, Prot::RW, Sharing::Private).unwrap();
            }
            assert_eq!(host_fds(&p, t), 0, "round {round}");
            p.resume(t, Resume::Return(8)).unwrap();
            let context = stop_spinning(&mut p, t);
            assert_eq!((ret_of(&context), context.pc()), (8, spin));
        }
    }

    #[test]
    fn without_the_fast_path_syscalls_stop_for_ptrace() {
        let mut p = SeccompPlatform::new().unwrap();
        p.set_fast_path(false);
        let t = p.spawn().unwrap();
        let spin = start_syscall(&mut p, t);
        expect_syscall(&mut p, t);
        assert!(!p.is_notified(t));
        p.resume(t, Resume::Return(5)).unwrap();
        assert_eq!(p.fast_path_stats(), (0, 0));
        let context = stop_spinning(&mut p, t);
        assert_eq!(ret_of(&context), 5);
        assert_eq!(context.pc(), spin);
    }

    /// A forked task shares its parent's listener; both use the fast path.
    #[test]
    fn forks_share_the_fast_path() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        start_syscall(&mut p, t);
        expect_syscall(&mut p, t);
        // Fork at the syscall (converts the parent): the child resumes at
        // the same point and returns too.
        let u = p.clone_task(t, false).unwrap();
        p.resume(t, Resume::Return(1)).unwrap();
        p.resume(u, Resume::Return(2)).unwrap();
        for (task, ret) in [(t, 1), (u, 2)] {
            assert_eq!(ret_of(&stop_spinning(&mut p, task)), ret);
        }
        // Both make the syscall again, through the fast path.
        for task in [t, u] {
            let mut context = p.context(task).unwrap();
            context.set_pc(0x2000_0000);
            match &mut context {
                Context::Aarch64(c) => {
                    c.x[8] = getppid(&p);
                    c.x[0] = ARG0;
                }
                Context::X86_64(c) => {
                    c.rax = getppid(&p);
                    c.rdi = ARG0;
                }
            }
            p.set_context(task, &context).unwrap();
            p.resume(task, Resume::Continue).unwrap();
            expect_syscall(&mut p, task);
            assert!(p.is_notified(task));
            p.resume(task, Resume::Return(0)).unwrap();
        }
    }

    /// A traced app syscall (`mmap` of anonymous memory) that the core
    /// answers by injecting one: the injected `mmap` replaces the pending syscall, and a fork
    /// made at that stop sees the new mapping.
    #[test]
    fn an_injected_syscall_replaces_the_pending_one() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let addr = 0x2000_0000;
        let spin = syscall_then_spin(&mut p, t, addr);
        let page = p.address_space().page_size;
        let mmap = p.arch().syscall_nr(Sysno::Mmap).unwrap();
        let mut context = p.context(t).unwrap();
        context.set_pc(addr);
        context.set_sp(addr + 2 * page);
        match &mut context {
            Context::Aarch64(c) => (c.x[8], c.x[3]) = (mmap, MAP_PRIVATE | MAP_ANONYMOUS),
            Context::X86_64(c) => (c.rax, c.r10) = (mmap, MAP_PRIVATE | MAP_ANONYMOUS),
        }
        p.set_context(t, &context).unwrap();
        p.resume(t, Resume::Continue).unwrap();
        match next_event(&mut p) {
            Event {
                trap: Trap::Syscall(trap),
                ..
            } if trap.nr == mmap => {}
            other => panic!("expected the mmap, got {other:?}"),
        }
        assert!(!p.is_notified(t), "mmap stops for the tracer");
        let fresh = 0x3000_0000;
        let before = p.in_place_injections();
        p.map(t, fresh, page, Prot::RW, Sharing::Private).unwrap();
        assert_eq!(p.in_place_injections(), before + 1, "replaced in place");
        p.write(t, fresh, b"mapped").unwrap();
        let u = p.clone_task(t, false).unwrap();
        let mut buf = [0u8; 6];
        p.read(u, fresh, &mut buf).unwrap();
        assert_eq!(&buf, b"mapped");
        p.resume(t, Resume::Return(fresh as i64)).unwrap();
        // The fork resumes at the same point, with its own result.
        p.resume(u, Resume::Return(0)).unwrap();
        let context = stop_spinning(&mut p, t);
        assert_eq!(ret_of(&context) as u64, fresh);
        assert_eq!(context.pc(), spin);
    }

    /// An app `clone`, a traced syscall, that the core answers with
    /// `clone_task`: the injected `clone` replaces it. Parent and child
    /// both resume after the syscall instruction with their own results,
    /// in separate processes with copied memory.
    #[test]
    fn an_app_clone_is_replaced_by_the_injected_one() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let addr = 0x2000_0000;
        let spin = syscall_then_spin(&mut p, t, addr);
        let page = p.address_space().page_size;
        let clone = p.arch().syscall_nr(Sysno::Clone).unwrap();
        let mut context = p.context(t).unwrap();
        context.set_pc(addr);
        context.set_sp(addr + 2 * page);
        match &mut context {
            Context::Aarch64(c) => c.x[8] = clone,
            Context::X86_64(c) => c.rax = clone,
        }
        p.set_context(t, &context).unwrap();
        p.resume(t, Resume::Continue).unwrap();
        match next_event(&mut p) {
            Event {
                trap: Trap::Syscall(trap),
                ..
            } if trap.nr == clone => {}
            other => panic!("expected the clone, got {other:?}"),
        }
        let before = p.in_place_injections();
        let u = p.clone_task(t, false).unwrap();
        assert_eq!(p.in_place_injections(), before + 1, "replaced in place");
        assert_ne!(p.host_pid(u), p.host_pid(t));
        // Copy-on-write: the child's writes stay in the child.
        let data = addr + page;
        p.write(t, data, b"parent").unwrap();
        p.write(u, data, b"child!").unwrap();
        let mut buf = [0u8; 6];
        p.read(t, data, &mut buf).unwrap();
        assert_eq!(&buf, b"parent");
        p.resume(t, Resume::Return(u as i64)).unwrap();
        p.resume(u, Resume::Return(0)).unwrap();
        for (task, ret) in [(t, u as i64), (u, 0)] {
            let context = stop_spinning(&mut p, task);
            assert_eq!(ret_of(&context), ret, "task {task}");
            assert_eq!(context.pc(), spin, "task {task}");
        }
    }

    /// An app `clone` whose task has a host signal pending (an interrupt
    /// sent while it still ran): the host will not start a clone then
    /// (`ERESTARTNOINTR`), so the platform does it again through the stub,
    /// where the task takes the signal first. The fork succeeds.
    #[test]
    fn a_pending_interrupt_does_not_fail_an_in_place_clone() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let addr = 0x2000_0000;
        let spin = syscall_then_spin(&mut p, t, addr);
        let page = p.address_space().page_size;
        let clone = p.arch().syscall_nr(Sysno::Clone).unwrap();
        let mut context = p.context(t).unwrap();
        context.set_pc(addr);
        context.set_sp(addr + 2 * page);
        match &mut context {
            Context::Aarch64(c) => c.x[8] = clone,
            Context::X86_64(c) => c.rax = clone,
        }
        p.set_context(t, &context).unwrap();
        p.resume(t, Resume::Continue).unwrap();
        match next_event(&mut p) {
            Event {
                trap: Trap::Syscall(trap),
                ..
            } if trap.nr == clone => {}
            other => panic!("expected the clone, got {other:?}"),
        }
        // The task is at the clone's seccomp stop: the signal stays pending.
        let pid = p.host_pid(t).unwrap();
        // SAFETY: plain syscall to our tracee.
        unsafe { libc::syscall(libc::SYS_tgkill, pid, pid, INTERRUPT_SIGNAL) };
        let u = p.clone_task(t, false).unwrap();
        assert_ne!(p.host_pid(u), p.host_pid(t));
        p.resume(t, Resume::Return(u as i64)).unwrap();
        p.resume(u, Resume::Return(0)).unwrap();
        for (task, ret) in [(t, u as i64), (u, 0)] {
            let context = stop_spinning(&mut p, task);
            assert_eq!(ret_of(&context), ret, "task {task}");
            assert_eq!(context.pc(), spin, "task {task}");
        }
    }

    #[test]
    fn killer_ends_every_task() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let page = p.address_space().page_size;
        let addr = 0x2000_0000;
        spin_at(&mut p, t, addr);
        let u = p.clone_task(t, false).unwrap();
        let mut context = p.context(t).unwrap();
        context.set_pc(addr);
        p.resume(
            t,
            Resume::Start {
                entry: addr,
                stack: addr + 2 * page,
            },
        )
        .unwrap();
        p.set_context(u, &context).unwrap();
        p.resume(u, Resume::Continue).unwrap();
        let killer = p.killer();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            killer.kill().unwrap();
            killer
        });
        let mut gone = Vec::new();
        while gone.len() < 2 {
            let event = p.wait(Some(Duration::from_secs(10))).unwrap();
            if let Some(Event {
                task,
                trap: Trap::Gone,
            }) = event
            {
                gone.push(task);
            }
        }
        gone.sort();
        let mut expected = vec![t, u];
        expected.sort();
        assert_eq!(gone, expected);
        // Killing again, and spawning after the kill, end at once.
        let killer = thread.join().unwrap();
        killer.kill().unwrap();
        assert_eq!(p.task_count(), 0);
    }
}

#[cfg(test)]
mod inject_timing {
    use super::*;

    /// The platform's own cost of an injected `mprotect` (no core) on a
    /// task that is already at a syscall-exit stop, which goes through the
    /// stub (`syscall_bench` measures the in-place case through the core).
    /// Ignored: a measurement, not a gate.
    ///
    /// ```sh
    /// cargo test --release -p hellovm-platform-seccomp --lib inject_timing -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore]
    fn injected_mprotect_cost() {
        let mut p = SeccompPlatform::new().unwrap();
        let t = p.spawn().unwrap();
        let page = p.address_space().page_size;
        p.map(t, 0x2000_0000, 16 * page, Prot::RW, Sharing::Private)
            .unwrap();
        let n = 2000;
        let start = Instant::now();
        for i in 0..n {
            let prot = if i % 2 == 0 { Prot::READ } else { Prot::RW };
            p.protect(t, 0x2000_0000, page, prot).unwrap();
        }
        println!(
            "injected mprotect, task already stopped: {:?} each",
            start.elapsed() / n
        );
    }
}
