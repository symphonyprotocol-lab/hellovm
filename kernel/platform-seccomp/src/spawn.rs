//! Starting an app process: an empty address space under the seccomp
//! filter, traced by the kernel process.
//!
//! # The problem
//!
//! The kernel core loads ELF images and lays out the app's memory itself, so
//! the platform must be able to create, remove and re-protect mappings *in
//! the app process* and start it at an entry point with a stack the core
//! built. On this platform the host kernel owns the page tables, and only the
//! app process itself can change its mappings (`mmap` has no "other process"
//! variant). At the same time, untrusted app code must never get a host
//! syscall executed with arguments it controls.
//!
//! # The mechanism: ptrace-driven syscall injection through a stub page
//!
//! The kernel process (K) traces the app process (C) with ptrace, and C's
//! seccomp filter returns `SECCOMP_RET_TRACE` for every syscall of the
//! native ABI (and kills on any other ABI). Every app syscall therefore
//! stops C *before* it runs, with K as the tracer. (With the notification
//! fast path, most syscalls go to K as seccomp user notifications instead
//! and never stop C for ptrace; see `filter::notify` and `app`. What
//! follows is unchanged by it: the syscalls that change C's address space
//! or registers, and everything injected, still take this path.)
//!
//! * To emulate a syscall, K reads the registers, lets the core compute the
//!   result, and skips the syscall (`orig_rax = -1` on x86_64,
//!   `NT_ARM_SYSTEM_CALL = -1` on aarch64) with the result in the return
//!   register. The host kernel never executes it.
//! * To change C's address space, K uses C's one trusted syscall
//!   instruction, in a stub page at a fixed address ([`crate::stub`]): from a
//!   syscall-exit stop it sets *all* the registers itself (pc = the stub
//!   instruction, number and arguments of `mmap`, `munmap` or `mprotect`) and
//!   resumes. The syscall traps to K again (seccomp stop); K checks that the
//!   stop is exactly the one it prepared (pc, number, arguments) and only
//!   then lets it run (`PTRACE_SYSCALL`; seccomp re-runs the filter after a
//!   tracer stop and allows it). At the exit stop K reads the result and
//!   restores the app's registers.
//! * In place: when the task is at the seccomp stop of an app syscall that
//!   has not run yet, the first syscall K injects (`mmap`, `munmap`,
//!   `mprotect` or `clone`) replaces that pending syscall instead. K writes
//!   its number and arguments (an `mmap` only if it is anonymous: the
//!   notification filter does not trace the others; `orig_rax` and the
//!   argument registers on x86_64; x0-x5 and `NT_ARM_SYSTEM_CALL` on aarch64) and lets it run
//!   with `PTRACE_SYSCALL`; the host re-runs the filters on the changed
//!   syscall, which return `SECCOMP_RET_TRACE` for these numbers, and that
//!   re-run counts as already let through by the tracer. The syscall runs
//!   at the app's instruction pointer, not the stub's, with the number and
//!   arguments K wrote and nothing else: the task stays stopped between
//!   K's write and the host's execution. Calls made from the x86_64
//!   vsyscall page are never replaced (the host kills a task whose tracer
//!   changes them), and `close`, which a thaw injects and the notification
//!   filter does not trace, always goes through the stub. Every later
//!   injection at that stop, and any at another stop, goes through the
//!   stub.
//! * Starting the app is setting pc and sp from a syscall-exit stop.
//!
//! # Processes and threads (U2)
//!
//! Every app thread is its own host process, and every one of them is a
//! tracee of the same host thread of K: the sandbox's event-loop thread,
//! which created the platform. A new task comes from one of two places:
//!
//! * [`spawn`] (below): a fresh process with an empty address space, for the
//!   sandbox's first process and for every `execve`. The core loads the new
//!   program into it and only then kills the old task, so a failed `execve`
//!   changes nothing.
//! * Injecting `clone` into a stopped task C, exactly like `mmap`: K writes
//!   all registers (pc = the stub instruction, number = `clone`, flags =
//!   `CLONE_PARENT | SIGCHLD`, plus `CLONE_VM` when the address space is to
//!   be shared; stack, tid pointers and TLS all 0), checks the seccomp stop
//!   it gets, and lets it run. The host does the copy-on-write `fork` (or
//!   shares the address space, for app threads and `vfork`). Because ptrace
//!   was set up with `PTRACE_O_TRACEFORK`/`TRACECLONE`, the new process is
//!   traced by K from its creation and starts with a `SIGSTOP` before it
//!   runs a single instruction; K replaces its registers with C's app
//!   registers (the core then sets the child's context: return value 0, its
//!   stack and thread pointer) before resuming it. `CLONE_PARENT` makes K's
//!   thread the real parent too, so K reaps every app process itself and no
//!   zombie is left with an app process that cannot make syscalls.
//!
//! App threads are deliberately *not* host threads (`CLONE_THREAD`): a
//! host thread group would bring host-side signal and exit semantics
//! (group exit, leader zombies, `execve` killing siblings) that the core
//! emulates itself. Separate host processes sharing one `mm` can each be
//! stopped, killed and waited for on their own.
//!
//! # Why injection stays safe with many threads and processes
//!
//! The argument of U1 was "nothing in C can change a register between K
//! writing it and the host executing the syscall". With several tasks:
//!
//! * Registers are per task. K only injects into a task that is in a
//!   ptrace stop, and only K, its tracer, can change a stopped task's
//!   registers; other app tasks (even ones sharing its memory and running
//!   concurrently) cannot. Injected syscalls take no memory arguments, so
//!   what another thread can write to memory does not matter.
//! * The stub page is mapped read-execute in every address space (it is
//!   inherited by `fork` and shared with `CLONE_VM`), lies in a range the
//!   core never maps, unmaps or re-protects, and app `mmap`/`mprotect` are
//!   emulated, so no task can change the instruction there.
//! * Through the stub, a syscall runs only after K saw *that* task's
//!   seccomp stop with the exact pc, number and arguments it prepared. Any
//!   other task executing the stub's instruction (they all can jump there)
//!   traps like any app syscall and is emulated. K resumes an
//!   app-initiated seccomp stop with a syscall allowed only in place (see
//!   above), and only after writing that syscall's number and arguments
//!   itself into the stopped task: what runs is always K's call, never
//!   the app's. While injecting, K waits for the one task's pid only;
//!   stops of other tasks stay queued for the event loop.
//! * Every new process inherits the seccomp filter and the ptrace options
//!   (`PTRACE_O_EXITKILL` included). Should a child ever escape tracing, its
//!   filter's `SECCOMP_RET_TRACE` without a tracer fails every syscall with
//!   `ENOSYS`, and its pc points at the trap after the stub's syscall.
//! * Signals: app processes are in their own host session (`setsid` during
//!   bootstrap), so the host terminal's signals never reach them. The only
//!   host signals they receive are faults, K's `SIGKILL`s, and the
//!   interrupt signal K sends to stop a running task for signal delivery;
//!   K sees every one of them at a signal-delivery-stop and drops it.
//!
//! # Image files mapped at run time
//!
//! Only with `HELLOVM_SECCOMP_MAP_FILES=1` (see "What this costs"). An
//! app's `mmap` of an unmodified image file (a shared library, above
//! all) is answered by mapping the host's file, not by a copy. That needs
//! K's fd of the file in a process that is already running app code, for
//! the length of one injected `mmap`. Three rules must hold: injected
//! syscalls take no memory arguments, no app code ever runs in a task with
//! an fd in its host fd table, and a notification is only ever answered
//! with a return value.
//!
//! 1. The filter notifies the `mmap` calls without `MAP_ANONYMOUS`, so the
//!    task waits in the host kernel, at its own `mmap`, for an answer.
//! 2. K opens the file in it with `SECCOMP_IOCTL_NOTIF_ADDFD` on that
//!    notification ([`crate::notify::Listener::add_fd`]). What to open and
//!    where is in K's memory; nothing is read from the app's. The host
//!    gives the lowest free number, so it must be 0. Any other number
//!    means that an fd was open before, and K kills the task.
//! 3. K converts the task (see `app`): `SIGURG` ends the notification,
//!    which is never answered, and the task is in a ptrace stop.
//! 4. K injects `mmap` of the fd and then `close`, both through the stub,
//!    checked like every injected syscall. If the `mmap` failed, the fd is
//!    closed just the same and the core copies the file. If the `close`
//!    failed, K kills the task.
//!
//! * App tasks are never created with `CLONE_FILES`, so each has an fd
//!   table of its own, also those that share an address space. The fd is
//!   in the table of one task only, and between steps 2 and 4 that task
//!   only waits, is stopped, or executes the stub's instruction for K
//!   (unless it is frozen or K dies, see below). It cannot be forked
//!   meanwhile: K makes one injection at a time. Other tasks run on, but
//!   cannot reach that table, the registers of the injected calls, or the
//!   mapping before it exists.
//! * The host has the task itself open the fd, while it waits. If a signal
//!   ends the wait first, the `ioctl` fails and nothing is open. If the
//!   `ioctl` is interrupted, the host withdraws the request or returns its
//!   result. So its result is exact, but only on hosts with the fix that
//!   [`crate::probe`] looks for. Without it, an interrupted `ioctl` can
//!   send the task back to app code, with the fd open if the `ioctl` was
//!   restarted, while K believes that the task still waits. K does not use
//!   `ADDFD` there. A signal after the `ioctl` only ends the notification
//!   early; steps 3 and 4 work from that stop.
//! * Freezing the task (a paused container) between steps 2 and 3 also
//!   ends its wait, but without a ptrace stop, so here the second rule
//!   does not hold: once thawed, the task is back in app code with the fd
//!   open, about to make its `mmap` again (see `app`, "Calls made again").
//!   App code cannot cause this, and the fd cannot be used: even if
//!   another thread changed the code meanwhile, every syscall of the task
//!   waits for K or stops for it, and K lets none of them run. Step 3
//!   kills the task if it does not find it at that `mmap`.
//! * Should K die in between, `PTRACE_O_EXITKILL` kills the task, but not
//!   necessarily first. An exiting thread lets go of its fds before it
//!   kills its tracees (`do_exit`: `exit_files` and `exit_task_work` come
//!   before `exit_notify`). If the tracing thread is the last of K's
//!   threads to let go of them, the listener is closed while the task is
//!   still alive. That ends a pending notification with `ENOSYS`. So if K
//!   dies between steps 2 and 3, the second rule does not hold here
//!   either: the task can briefly run app code with the fd open. The fd
//!   cannot be used, because that takes a syscall, and none runs:
//!   - One that the filter notifies fails with `ENOSYS`, as there is no
//!     listener.
//!   - One that it traces stops for K, which is still attached as it
//!     exits. Only the `SIGKILL` ends that stop, and the host then skips
//!     the call. K detaches only after it has sent the `SIGKILL`. Without
//!     a tracer, the call fails with `ENOSYS`.
//!
//!   From step 3 on, the task does not get back to app code. It is
//!   stopped, or it is making K's call through the stub, with the trap
//!   after it.
//! * The app chooses which image file, offset, length and protection. K
//!   passes only a file that the core found behind the app's fd and opened
//!   read-only from the image, which the app may read and copy into
//!   executable memory anyway. The mapping is always `MAP_PRIVATE`, of
//!   whole pages inside the file, in a range that is checked like any
//!   other. Two kinds of file are left out. On a `noexec` mount, the host
//!   would refuse protections that a copy allows. On hugetlbfs, it would
//!   round the length up to a whole huge page, past the checked range:
//!   the mapping could replace the stub.
//!
//! What this costs:
//!
//! * K's own seccomp filter must allow `ADDFD`, and `fstatfs` to look at
//!   the file. (Only where files are mapped: without that, it allows
//!   neither.) It can check the request
//!   but not which fd it names. That gives code that took over K nothing
//!   new: it can already fork a child that inherits every fd of K and
//!   trace it, and make any app process execute any syscall (README,
//!   "Hardening"). So it could already reach the host kernel's code for
//!   this very `ioctl`, by making it in a traced process that holds the
//!   listener. The entry only lets K make the call itself. App code
//!   cannot make it.
//! * Sandboxes that use the same image file share its page cache pages, as
//!   containers do, where copies shared nothing. Timing attacks on shared
//!   cache lines (Flush+Reload) between them become possible, for example
//!   on the code of a cryptographic library. Mapping executables at
//!   `execve` does the same. That is why both are off by default: the
//!   files are copied. They are for sandboxes of tenants that trust each
//!   other, or of one tenant that no other shares the image's files with.
//!
//! Without notifications (an older host, `HELLOVM_SECCOMP_NOTIF=0`), on a
//! host whose `ADDFD` cannot be relied on (in general before Linux 5.14,
//! see [`crate::probe`]), or for an `mmap` made at the stub's instruction,
//! the task is not waiting for a notification and K copies the file. On
//! such a host, `execve` still maps files: it does not use `ADDFD`.
//!
//! # Bootstrap
//!
//! 1. K generates the stub executable into a sealed memfd (once per host
//!    process, see `profile`) and prepares the filter, the `execveat` arguments and a shared page for error reports,
//!    all before forking. After `fork`, C only makes raw syscalls and memory
//!    stores (K may be multi-threaded, so C must not allocate).
//! 2. C sets `PR_SET_PDEATHSIG`, closes every fd except the stub memfd
//!    (and its end of the hand-over socket, below), clears its signal mask
//!    (K's event-loop thread blocks `SIGURG`, see `wake`, and execve keeps
//!    the mask), calls `PTRACE_TRACEME` and stops itself with `SIGSTOP`. K sets the ptrace
//!    options (`EXITKILL`: C dies with its tracer; `TRACESECCOMP`; exec and
//!    syscall-stop reporting) and resumes it.
//! 3. C sets `PR_SET_NO_NEW_PRIVS` and installs the filter. With the
//!    fast path that is the notification filter, with a listener
//!    (`SECCOMP_FILTER_FLAG_NEW_LISTENER`; on a host without user
//!    notifications C falls back to the trace-only filter). C hands the
//!    listener to K over a Unix datagram socket pair made for this spawn:
//!    its `sendmsg` of the listener (`SCM_RIGHTS`) on its end of the pair
//!    traps; K checks the fd and the message address it prepared, lets it
//!    run and receives the listener on its end. Then C calls
//!    `execveat(stub_fd, "", ..., AT_EMPTY_PATH)`. That traps; K checks it
//!    is exactly the call it prepared and lets it run. C now has a fresh
//!    address space (stub, stack, vdso, vvar), an empty fd table (the
//!    memfd, its socket and the listener are close-on-exec), no blocked
//!    host signal and default signal handlers.
//! 4. At the `execveat` exit stop, K unmaps everything except the stub
//!    page by injection: one `munmap` below the stub and one from above it
//!    to the top of the user range (U4: no `/proc/<pid>/maps`, which a
//!    confined kernel process cannot read; see `profile`). The core then
//!    sees an empty address space with the reserved ranges: the stub, and
//!    the kernel process's own code ranges (see `profile`).
//!
//! # Residual host-syscall surface
//!
//! Once the app's own code can run, the host kernel executes exactly these
//! syscalls in app processes, and only with numbers and arguments written by
//! K into a stopped task's registers:
//!
//! * `mmap(addr, len, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)`
//! * `mmap(addr, len, prot, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0)`
//!   (U2: `MAP_SHARED` anonymous memory, shared with `fork`ed processes)
//! * `munmap(addr, len)`
//! * `mprotect(addr, len, prot)`
//! * `clone(CLONE_PARENT | SIGCHLD [| CLONE_VM], 0, 0, 0, 0)` (U2)
//! * `mmap(addr, len, prot, MAP_PRIVATE | MAP_FIXED, fd, offset)` and
//!   `close(fd)`, only of an fd K put there, and only while no app code
//!   runs in the task. Either K handed it over at [`spawn`], and it is
//!   closed before the process first runs: the snapshot memfd of a warm
//!   clone, or the image files of the executable and its program
//!   interpreter at `execve` (`Platform::release_files`). Or K put it
//!   there for one `mmap` of an image file at run time, and it is closed
//!   right after (see above). Image files are opened read-only by K from
//!   the image, never by the app. Those on a `noexec` mount (the host
//!   would not let the mappings be executable) or on hugetlbfs (it would
//!   map more than K asked for) are copied.
//!   Mapping the others instead of copying their contents into anonymous
//!   memory lets every process share the host's page cache for them, as on
//!   Linux. No app code ever runs with an fd in its host fd table.
//!
//! with `prot` limited to `PROT_READ | PROT_WRITE | PROT_EXEC`, `addr` and
//! `len` page-aligned and inside the app's address range, never touching the
//! stub's range ([`crate::SeccompPlatform`] checks this independently of
//! the core). The values are chosen by the core, in response to app requests
//! it has validated. Before the app runs, the host also executes the
//! bootstrap `setsid`, `rt_sigprocmask`, the hand-over `sendmsg` of the
//! listener and the `execveat` of the generated stub. A notified syscall is
//! never executed by the host: it returns the value K answers with. On the
//! host side
//! K uses, per app process, ptrace requests, `waitpid`,
//! `process_vm_readv`/`writev`, `pidfd_open` (for [`crate::AppKiller`]) and
//! `tgkill` with `SIGURG` (to interrupt a running task, or to end a
//! notification the core needs a ptrace stop for), and the listener
//! `ioctl`s (`ADDFD` only for image files mapped at run time); see `wake` for how K waits. On x86_64 the legacy vsyscall page is
//! still present (it cannot be unmapped); its emulation goes through seccomp
//! like a real syscall, so it is trapped and emulated as well.
//!
//! # Rejected alternatives
//!
//! * **Seccomp user notification (U0) plus an in-app stub that the filter
//!   lets through by instruction pointer.** The filter would have to allow
//!   `mmap`/`mprotect` from the stub address; the app can jump to that
//!   address with registers of its choice, so this hands it host syscalls
//!   with arbitrary arguments. Pinning arguments in BPF is not possible for
//!   all of them.
//! * **A stub that executes requests from shared memory**, synchronised
//!   with K. The app could race the stub (it can rewrite the request memory
//!   or jump into the stub mid-way) unless the stub runs in a separate
//!   thread or process the app cannot reach, which is the ptrace design
//!   with more moving parts.
//! * **Moving to the signal-based trap now** (SIGSYS handler in the app).
//!   The handler runs in the app's address space with the app's privileges;
//!   any host syscall it can make, the app can make too. It does not solve
//!   address-space control by itself.
//! * **`pidfd_getfd`, `process_madvise`-style remote operations.** There is
//!   no remote `mmap`/`mprotect` in Linux, and `pidfd_getfd` is denied by
//!   Docker's default seccomp profile without `CAP_SYS_PTRACE`.
//! * **Building the image with `execve` of the real program** (U0). The
//!   host kernel would parse an untrusted ELF file and build the stack, and
//!   the core could not own the address space layout.
//! * **Answering a notification with "continue"**
//!   (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`), or with an fd the app keeps
//!   (`SECCOMP_IOCTL_NOTIF_ADDFD` as the result of an emulated `open`, say).
//!   The first would let the host run something the app chose, the second
//!   would leave app code running with a host fd. K only ever answers a
//!   notification with a return value. Its one use of `ADDFD` is not an
//!   answer, and the fd is gone before the app runs again (see "Image
//!   files mapped at run time").
//! * **An injected `recvmsg` of an `SCM_RIGHTS` message** for image files
//!   mapped at run time, instead of `ADDFD`. It needs no new `ioctl`, but
//!   its `msghdr` and buffers are in app memory, writable (the host writes
//!   the results there), and a task that shares the memory can change them
//!   while the host reads them. What it can redirect stays in the app's
//!   own memory, but K could no longer be sure which file it got, or
//!   whether: a message that a disturbed call left in the queue is the
//!   next call's file. And the socket it comes from must stay open in
//!   every app process, inherited by its forks (which then share one
//!   queue), while app code runs: both of the first two rules would go. A
//!   channel kept open from spawn is that same socket.
//! * **An injected `pidfd_getfd`** for the same purpose takes only
//!   registers, but the app process would need a pidfd of K and the right
//!   to ptrace it. K is non-dumpable so that nobody has that right.
//! * **`fork` by spawning a fresh stub and copying memory through K** (U2).
//!   It needs no injected `clone`, but copies every page of the parent on
//!   every `fork` (a CPython `subprocess` would copy tens of megabytes) and
//!   cannot share `MAP_SHARED` memory or an address space between threads.
//!   The injected `clone` adds one syscall with fixed flags to the surface.
//! * **App threads as host threads (`CLONE_THREAD`)**: see above. A host
//!   thread group also makes `waitpid` for one thread and `exit` semantics
//!   depend on the host's thread-group rules.
//! * **One tracer thread per app thread**: ptrace binds a tracee to one
//!   tracer thread, so several tracers would need a cross-thread protocol
//!   for every injection and every wait; one event-loop thread tracing all
//!   tasks keeps all of it sequential.
//!
//! ptrace of one's own child needs no capabilities and is allowed by
//! Docker's default seccomp profile on Linux 4.8 and newer (strace works in a
//! default container). The cost is a few more host syscalls per trapped
//! syscall than user notification (wait, get/set registers, resume); the
//! planned signal-based fast path is unaffected by this choice.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};

use hellovm_core::{Arch, Sysno};

use crate::filter;
use crate::regs::Regs;
use crate::stub;
use crate::sys;
use crate::tracer::{Run, Stop, Tracee};

/// Bootstrap stages, reported in the handshake when one fails.
const STAGE_PDEATHSIG: i32 = 1;
const STAGE_TRACEME: i32 = 2;
const STAGE_NO_NEW_PRIVS: i32 = 3;
const STAGE_SECCOMP: i32 = 4;
const STAGE_EXEC: i32 = 5;
const STAGE_SETSID: i32 = 6;
const STAGE_SIGMASK: i32 = 7;
const STAGE_KEEP: i32 = 8;

fn stage_name(stage: i32) -> &'static str {
    match stage {
        STAGE_PDEATHSIG => "prctl(PR_SET_PDEATHSIG)",
        STAGE_TRACEME => "ptrace(PTRACE_TRACEME)",
        STAGE_NO_NEW_PRIVS => "prctl(PR_SET_NO_NEW_PRIVS)",
        STAGE_SECCOMP => "installing the seccomp filter",
        STAGE_EXEC => "execveat of the stub",
        STAGE_SETSID => "setsid",
        STAGE_SIGMASK => "rt_sigprocmask",
        STAGE_KEEP => "fcntl(F_SETFD) of a handed-over fd",
        _ => "an unknown step",
    }
}

/// Shared between K and C through a `MAP_SHARED` page.
#[repr(C)]
struct Handshake {
    /// The failed stage, or 0.
    stage: AtomicI32,
    /// errno of the failed stage.
    errno: AtomicI32,
}

impl Handshake {
    fn error(&self) -> Option<io::Error> {
        let stage = self.stage.load(Ordering::Acquire);
        if stage == 0 {
            return None;
        }
        let err = io::Error::from_raw_os_error(self.errno.load(Ordering::Relaxed));
        Some(io::Error::new(
            err.kind(),
            format!("app bootstrap failed at {}: {err}", stage_name(stage)),
        ))
    }

    /// Records a failure. Async-signal-safe.
    fn fail(&self, stage: i32, errno: i32) {
        self.errno.store(errno, Ordering::Relaxed);
        self.stage.store(stage, Ordering::Release);
    }
}

/// A shared anonymous mapping holding a [`Handshake`].
struct SharedPage {
    ptr: *mut libc::c_void,
    len: usize,
}

impl SharedPage {
    fn new() -> io::Result<Self> {
        let len = sys::page_size() as usize;
        // SAFETY: anonymous mapping with no address hint; checked below.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(SharedPage { ptr, len })
    }

    fn handshake(&self) -> &Handshake {
        // SAFETY: the mapping is page-aligned, zero-filled, large enough for
        // a Handshake (all-zero atomics are valid) and lives as long as self.
        unsafe { &*(self.ptr as *const Handshake) }
    }
}

impl Drop for SharedPage {
    fn drop(&mut self) {
        // SAFETY: unmapping exactly the mapping created in `new`.
        unsafe { libc::munmap(self.ptr, self.len) };
    }
}

/// A freshly spawned app process, stopped at the exit of its `execveat` of
/// the stub. Everything but the stub is still mapped.
pub struct Spawned {
    pub tracee: Tracee,
    /// The registers at that stop.
    pub regs: Regs,
    /// The listener of the app's filter, when it has the notification
    /// fast path (see `filter::notify`).
    pub listener: Option<OwnedFd>,
}

fn context(err: io::Error, what: &str) -> io::Error {
    io::Error::new(err.kind(), format!("{what}: {err}"))
}

fn errno() -> i32 {
    // SAFETY: reads the calling thread's errno; async-signal-safe.
    unsafe { *libc::__errno_location() }
}

fn unexpected(stop: Stop, hs: &Handshake, what: &str) -> io::Error {
    hs.error()
        .unwrap_or_else(|| io::Error::other(format!("{what}: unexpected stop {stop:?}")))
}

/// Most fds [`spawn`] hands over.
pub const MAX_KEPT: usize = 2;

/// Starts an app process running the stub under the filter, traced by the
/// calling thread. The fds in `keep` (at most [`MAX_KEPT`]) stay open in
/// the app process under the same numbers, close-on-exec or not: the memfd
/// of a warm-clone snapshot (see `snapshot`), or the image files of the
/// program being loaded, which the kernel process maps into it by
/// injection and then closes, before any app code runs. `notify` gives it
/// the notification fast path, and `file_mmap` on top of that makes its
/// `mmap` of files a notification (see `filter::notify`).
pub fn spawn(
    arch: Arch,
    stub_fd: BorrowedFd<'_>,
    keep: &[BorrowedFd<'_>],
    notify: bool,
    file_mmap: bool,
) -> io::Result<Spawned> {
    if keep.len() > MAX_KEPT {
        return Err(io::Error::other("too many fds to hand over"));
    }
    let kept = |i: usize| keep.get(i).map_or(-1, |fd| fd.as_raw_fd());
    let execveat_nr = arch
        .syscall_nr(Sysno::Execveat)
        .expect("execveat exists on every architecture");
    let sendmsg_nr = arch
        .syscall_nr(Sysno::Sendmsg)
        .expect("sendmsg exists on every architecture");

    let file_mmap_nr = arch
        .syscall_nr(Sysno::Mmap)
        .filter(|_| file_mmap)
        .map(|nr| nr as u32);

    // Everything C needs is prepared before the fork.
    let empty = CString::default();
    let arg0 = CString::new("hellovm-stub").unwrap();
    let argv: [*const libc::c_char; 2] = [arg0.as_ptr(), ptr::null()];
    let envp: [*const libc::c_char; 1] = [ptr::null()];
    let audit = sys::audit_arch(arch);
    let mut trace_filter = filter::trace_all(audit);
    let trace_prog = libc::sock_fprog {
        len: trace_filter.len() as libc::c_ushort,
        filter: trace_filter.as_mut_ptr(),
    };
    // The hand-over of the listener: a datagram socket pair, C's end kept
    // open across the bootstrap and closed by its execveat.
    let handoff = if notify { Some(Handoff::new()?) } else { None };
    let mut notify_filter = handoff.as_ref().map(|h| {
        filter::notify(
            audit,
            &filter::trace_numbers(arch),
            file_mmap_nr,
            sendmsg_nr as u32,
            h.child.as_raw_fd() as u32,
            arch == Arch::X86_64,
        )
    });
    let notify_prog = notify_filter.as_mut().map(|f| libc::sock_fprog {
        len: f.len() as libc::c_ushort,
        filter: f.as_mut_ptr(),
    });
    let mut message = HandoffMessage::new();
    let page = SharedPage::new()?;
    let hs = page.handshake();

    // SAFETY: plain syscall.
    let parent = unsafe { libc::getpid() };
    // SAFETY: the child branch below only makes async-signal-safe calls on
    // data prepared above and never returns.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: we are the freshly forked child; all pointers point to
        // data prepared before the fork.
        unsafe {
            child_bootstrap(
                hs,
                parent,
                [
                    stub_fd.as_raw_fd(),
                    kept(0),
                    kept(1),
                    handoff.as_ref().map_or(-1, |h| h.child.as_raw_fd()),
                ],
                &trace_prog,
                notify_prog.as_ref().map(|p| {
                    (
                        p as *const libc::sock_fprog,
                        &mut *message as *mut HandoffMessage,
                    )
                }),
                empty.as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
            )
        }
    }
    // From here on, dropping `tracee` kills and reaps C.
    let mut tracee = Tracee::new(pid);

    // Step 2: C stops itself after PTRACE_TRACEME.
    match tracee.wait()? {
        Stop::Signal(libc::SIGSTOP) => {}
        stop => return Err(unexpected(stop, hs, "waiting for the app to stop")),
    }
    tracee
        .set_options()
        .map_err(|e| context(e, "PTRACE_SETOPTIONS"))?;
    tracee.resume(Run::Cont, 0)?;

    // Step 3: the only syscalls the app process makes on its own are the
    // prepared hand-over of the listener (with the notification filter)
    // and execveat. (Under the `HELLOVM_SECCOMP_LEARN` test hook the
    // kernel process's own filter sends the hand-over to the learning
    // supervisor, which outranks this tracer: it runs unseen and the first
    // stop is the execveat.)
    match tracee.wait()? {
        Stop::Seccomp => {}
        stop => return Err(unexpected(stop, hs, "waiting for execveat")),
    }
    let (mut nr, mut args) = tracee.regs()?.syscall();
    if let Some(handoff) = &handoff {
        if nr == sendmsg_nr {
            if args[0] != handoff.child.as_raw_fd() as u64
                || args[1] != message.header_addr()
                || args[2] != 0
            {
                return Err(io::Error::other(format!(
                    "unexpected hand-over {args:#x?} from the app process"
                )));
            }
            tracee.resume(Run::Syscall, 0)?;
            match tracee.wait()? {
                Stop::SyscallExit => {}
                stop => return Err(unexpected(stop, hs, "waiting for the hand-over")),
            }
            let ret = tracee.regs()?.ret();
            if ret != 1 {
                return Err(io::Error::other(format!(
                    "the hand-over of the listener returned {ret}"
                )));
            }
            tracee.resume(Run::Cont, 0)?;
            match tracee.wait()? {
                Stop::Seccomp => {}
                stop => return Err(unexpected(stop, hs, "waiting for execveat")),
            }
            (nr, args) = tracee.regs()?.syscall();
        }
    }
    if nr != execveat_nr
        || args[0] != stub_fd.as_raw_fd() as u64
        || args[1] != empty.as_ptr() as u64
        || args[2] != argv.as_ptr() as u64
        || args[3] != envp.as_ptr() as u64
        || args[4] != libc::AT_EMPTY_PATH as u64
    {
        return Err(hs.error().unwrap_or_else(|| {
            io::Error::other(format!(
                "unexpected first syscall {nr} {args:#x?} from the app process"
            ))
        }));
    }
    tracee.resume(Run::Syscall, 0)?;
    match tracee.wait()? {
        Stop::Exec => tracee.resume(Run::Syscall, 0)?,
        Stop::SyscallExit => {
            let ret = tracee.regs()?.ret();
            return Err(context(
                io::Error::from_raw_os_error((-ret) as i32),
                "execveat of the stub",
            ));
        }
        stop => return Err(unexpected(stop, hs, "waiting for the stub exec")),
    }
    match tracee.wait()? {
        Stop::SyscallExit => {}
        stop => return Err(unexpected(stop, hs, "waiting for the stub exec to return")),
    }
    let regs = tracee.regs()?;
    if regs.pc() != stub::STUB_SYSCALL {
        return Err(io::Error::other(format!(
            "the stub started at {:#x}, not {:#x}",
            regs.pc(),
            stub::STUB_SYSCALL
        )));
    }

    // The listener, if C made one (a host without user notifications, or
    // one that refused the filter, leaves C on the trace-only filter).
    let listener = match &handoff {
        Some(handoff) => handoff.receive()?,
        None => None,
    };

    // Step 4 (unmapping the rest) is the caller's.
    Ok(Spawned {
        tracee,
        regs,
        listener,
    })
}

/// The socket pair the bootstrap hands the listener over with.
struct Handoff {
    kernel: OwnedFd,
    child: OwnedFd,
}

impl Handoff {
    fn new() -> io::Result<Handoff> {
        let mut fds = [-1; 2];
        // SAFETY: socketpair writes two fds to `fds`.
        let ret = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if ret != 0 {
            return Err(context(
                io::Error::last_os_error(),
                "socketpair for the listener",
            ));
        }
        // SAFETY: on success both are new fds that we own.
        unsafe {
            Ok(Handoff {
                kernel: OwnedFd::from_raw_fd(fds[0]),
                child: OwnedFd::from_raw_fd(fds[1]),
            })
        }
    }

    /// The listener C sent, if it sent one. C has made both of its
    /// bootstrap syscalls by now, so nothing more can come.
    fn receive(&self) -> io::Result<Option<OwnedFd>> {
        let mut message = HandoffMessage::new();
        let header = message.header();
        // SAFETY: recvmsg fills the buffers `header` points to, which live
        // in `message`.
        let n = unsafe {
            libc::recvmsg(
                self.kernel.as_raw_fd(),
                header,
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN) {
                return Ok(None);
            }
            return Err(context(err, "receiving the listener"));
        }
        // SAFETY: `header` describes `message`'s control buffer, which the
        // host filled; CMSG_* only read within it.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(header);
            if n != 1
                || cmsg.is_null()
                || (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
                || (*cmsg).cmsg_len != libc::CMSG_LEN(4) as _
            {
                return Err(io::Error::other("a malformed hand-over of the listener"));
            }
            let fd = ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::c_int);
            Ok(Some(OwnedFd::from_raw_fd(fd)))
        }
    }
}

/// The `msghdr` of the hand-over and its buffers, laid out before the fork
/// (C must not allocate). C writes the listener's number into it.
#[repr(C)]
struct HandoffMessage {
    header: libc::msghdr,
    iov: libc::iovec,
    byte: u8,
    /// Room for one `SCM_RIGHTS` fd, aligned for `cmsghdr`.
    control: [u64; 4],
}

impl HandoffMessage {
    fn new() -> Box<HandoffMessage> {
        // SAFETY: an all-zero msghdr, iovec and buffers are valid.
        let mut m: Box<HandoffMessage> = Box::new(unsafe { std::mem::zeroed() });
        m.iov = libc::iovec {
            iov_base: (&mut m.byte as *mut u8).cast(),
            iov_len: 1,
        };
        m.header.msg_iov = &mut m.iov;
        m.header.msg_iovlen = 1;
        m.header.msg_control = m.control.as_mut_ptr().cast();
        // SAFETY: CMSG_SPACE is a pure computation.
        m.header.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
        m
    }

    fn header(&mut self) -> *mut libc::msghdr {
        &mut self.header
    }

    fn header_addr(&self) -> u64 {
        &self.header as *const libc::msghdr as u64
    }

    /// Fills in the `SCM_RIGHTS` message for `fd`. Async-signal-safe.
    ///
    /// # Safety
    ///
    /// Only on a message made by [`HandoffMessage::new`].
    unsafe fn set_fd(&mut self, fd: libc::c_int) {
        let cmsg = libc::CMSG_FIRSTHDR(&self.header);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(4) as _;
        ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut libc::c_int, fd);
    }
}

/// The mappings of `pid` other than the stub, and one past the highest of
/// them. The vsyscall page (x86_64) lies outside the user address range and
/// is not a real mapping, so it is left out. Only before the kernel process
/// confines itself: afterwards it cannot read `/proc`.
pub fn foreign_mappings(pid: libc::pid_t) -> io::Result<(Vec<(u64, u64)>, u64)> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .map_err(|err| context(err, "reading the app's memory map"))?;
    let mut foreign = Vec::new();
    let mut top = 0;
    for line in maps.lines() {
        if line.ends_with("[vsyscall]") {
            continue;
        }
        let range = line.split_whitespace().next().unwrap_or("");
        let parse = |s: Option<&str>| s.and_then(|s| u64::from_str_radix(s, 16).ok());
        let mut bounds = range.split('-');
        let (Some(start), Some(end)) = (parse(bounds.next()), parse(bounds.next())) else {
            return Err(io::Error::other(format!("bad maps line {line:?}")));
        };
        top = top.max(end);
        let stub_end = stub::STUB_BASE + stub::STUB_RESERVED;
        if start >= stub::STUB_BASE && end <= stub_end {
            continue;
        }
        if start < stub_end && end > stub::STUB_BASE {
            return Err(io::Error::other(format!(
                "a host mapping overlaps the stub: {line:?}"
            )));
        }
        foreign.push((start, end - start));
    }
    Ok((foreign, top))
}

/// C's side of the bootstrap. See the module documentation.
///
/// # Safety
///
/// Must only be called in a freshly forked child, with pointers to data that
/// was valid at the time of the fork.
#[allow(clippy::too_many_arguments)]
unsafe fn child_bootstrap(
    hs: &Handshake,
    parent: libc::pid_t,
    // The stub memfd, two fds to keep open or -1, C's end of the hand-over
    // socket or -1.
    keep: [libc::c_int; 4],
    trace_prog: *const libc::sock_fprog,
    // The notification filter and the hand-over message, for the fast path.
    notify: Option<(*const libc::sock_fprog, *mut HandoffMessage)>,
    empty: *const libc::c_char,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> ! {
    let fail = |stage: i32| -> ! {
        hs.fail(stage, errno());
        libc::_exit(127)
    };

    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
        fail(STAGE_PDEATHSIG);
    }
    // K may have died before PDEATHSIG was armed.
    if libc::getppid() != parent {
        libc::_exit(127);
    }
    close_all_fds_except(keep);
    // The fds handed over survive the execveat of the stub.
    for &fd in &keep[1..3] {
        if fd >= 0 && libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
            fail(STAGE_KEEP);
        }
    }
    // Its own session: signals the host terminal sends to the kernel's
    // process group (Ctrl-C, window changes) never reach app processes.
    if libc::setsid() < 0 {
        fail(STAGE_SETSID);
    }
    // No host signal blocked: K's event-loop thread blocks its wake-up
    // signal (`wake::KICK`, the same signal that interrupts app tasks), and
    // execve keeps the mask. K emulates the app's own mask.
    let empty_set = [0u64; 1];
    if libc::syscall(
        libc::SYS_rt_sigprocmask,
        libc::SIG_SETMASK as libc::c_long,
        empty_set.as_ptr(),
        ptr::null_mut::<u64>(),
        8 as libc::c_long,
    ) != 0
    {
        fail(STAGE_SIGMASK);
    }

    if sys::ptrace(sys::PTRACE_TRACEME, 0, 0, 0) != 0 {
        fail(STAGE_TRACEME);
    }
    libc::kill(libc::getpid(), libc::SIGSTOP);

    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        fail(STAGE_NO_NEW_PRIVS);
    }
    let mut traced_only = true;
    if let Some((prog, message)) = notify {
        let listener = libc::syscall(
            libc::SYS_seccomp,
            sys::SECCOMP_SET_MODE_FILTER,
            sys::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            prog,
        );
        if listener >= 0 {
            traced_only = false;
            // From here on every syscall goes to K. The hand-over stops for
            // K, which lets it run (see `filter::notify`).
            (*message).set_fd(listener as libc::c_int);
            libc::syscall(
                libc::SYS_sendmsg,
                keep[3] as libc::c_long,
                &(*message).header as *const libc::msghdr,
                0 as libc::c_long,
            );
        }
        // Otherwise the host has no user notifications (or refused the
        // filter): the trace-only filter below.
    }
    if traced_only
        && libc::syscall(
            libc::SYS_seccomp,
            sys::SECCOMP_SET_MODE_FILTER,
            0 as libc::c_ulong,
            trace_prog,
        ) != 0
    {
        fail(STAGE_SECCOMP);
    }

    // Every syscall stops for K or goes to it.
    libc::syscall(
        libc::SYS_execveat,
        keep[0] as libc::c_long,
        empty,
        argv,
        envp,
        libc::AT_EMPTY_PATH as libc::c_long,
    );

    // K saw the failure at the syscall exit and kills us; this is a
    // fallback that makes no syscall.
    hs.fail(STAGE_EXEC, errno());
    die_without_syscalls()
}

/// Closes every fd except those in `keep` (-1 entries are ignored).
/// Async-signal-safe.
unsafe fn close_all_fds_except(mut keep: [libc::c_int; 4]) {
    keep.sort_unstable();
    let mut next: libc::c_uint = 0;
    let mut ok = true;
    for &fd in &keep {
        if fd < 0 || (fd as libc::c_uint) < next {
            continue;
        }
        let fd = fd as libc::c_uint;
        if fd > next {
            ok &= libc::syscall(
                sys::SYS_CLOSE_RANGE,
                next as libc::c_long,
                (fd - 1) as libc::c_long,
                0 as libc::c_long,
            ) == 0;
        }
        next = fd + 1;
    }
    ok &= libc::syscall(
        sys::SYS_CLOSE_RANGE,
        next as libc::c_long,
        libc::c_uint::MAX as libc::c_long,
        0 as libc::c_long,
    ) == 0;
    if !ok {
        // close_range needs Linux 5.9.
        for fd in 0..65536 {
            if !keep.contains(&fd) {
                libc::close(fd);
            }
        }
    }
}

/// Kills the calling process with `SIGILL` without making a syscall (if it
/// is traced, the tracer sees the signal first).
fn die_without_syscalls() -> ! {
    // SAFETY: executes an undefined instruction.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("ud2", options(noreturn));
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("udf #0", options(noreturn));
    }
}
