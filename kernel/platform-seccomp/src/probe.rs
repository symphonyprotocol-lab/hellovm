//! Whether this host's `SECCOMP_IOCTL_NOTIF_ADDFD` can be relied on.
//!
//! The `ioctl` came with Linux 5.9, and with it a bug. The request wakes
//! the task that waits for its notification, and the task opens the fd. If
//! something interrupts the `ioctl` before that, the host takes the
//! request back, but not the wake-up. The task then finds no request,
//! takes the wake-up for an answer, and its syscall returns 0: it is back
//! in app code while the kernel process believes it still waits. If the
//! `ioctl` was restarted in time, it also has the fd open.
//!
//! Linux commit ddc473916955 ("seccomp: Refactor notification handler to
//! prepare for new semantics") fixed that. It is in 5.13 and in stable
//! releases from 5.10.42 and 5.12.9 on. Blocking signals around the
//! `ioctl` ([`crate::notify::Listener::add_fd`]) is not enough without the
//! fix: freezing the kernel process (a paused container) interrupts the
//! `ioctl` too, whatever the signal mask says.
//!
//! A release number says little about a distribution's kernel, and the fix
//! cannot be seen from outside. The commit made right on top of it can:
//! 0ae71c7720e3 (Linux 5.14) added the flag `SECCOMP_ADDFD_FLAG_SEND`. So
//! the probe asks whether the host knows that flag. Some hosts have the
//! fix but not the flag (5.13, and the stable releases above). They count
//! as not having it, which costs them memory, not safety.
//!
//! # The probe
//!
//! The probe sends an `ADDFD` request with the flag for a notification
//! that does not exist. The host checks the flags first (a host that does
//! not know this one, or `ADDFD` itself, says `EINVAL`), then the fd to
//! open (the listener's own here, so it is valid), and then looks for the
//! notification (`ENOENT`). It queues the request and marks the
//! notification as answered only after that, so nothing is opened or
//! answered. Only `ENOENT` counts as "yes".
//!
//! It needs a listener, and the app's filter must be chosen before there
//! is one for an app process. A process can also have only one filter with
//! a listener, so the kernel process cannot make one for itself: its app
//! processes inherit its filters. So a child makes it, asks, and exits
//! (the kernel process is not confined yet, see `profile`). The child's
//! filter allows every syscall, so its listener never has a notification,
//! whatever the request's id.

use std::io;
use std::os::fd::RawFd;

use crate::sys;

/// The child's exit status for "yes". Not one a child ends with when
/// something else goes wrong.
const YES: libc::c_int = 42;

/// Asks the host. Any failure counts as "no". Call it before the process
/// confines itself.
pub fn add_fd_is_reliable() -> bool {
    let reliable = match ask_in_child() {
        Ok(status) => child_said_yes(status),
        Err(err) => {
            log::debug!("cannot ask the host about ADDFD: {err}");
            false
        }
    };
    if !reliable {
        log::debug!(
            "ADDFD cannot be relied on here (it can from Linux 5.14 on): \
             files mapped at run time are copied"
        );
    }
    reliable
}

/// Runs the probe in a child and returns its wait status.
fn ask_in_child() -> io::Result<libc::c_int> {
    // Prepared before the fork.
    let mut allow_all = [libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: sys::SECCOMP_RET_ALLOW,
    }];
    let prog = libc::sock_fprog {
        len: allow_all.len() as libc::c_ushort,
        filter: allow_all.as_mut_ptr(),
    };
    // SAFETY: the child only makes async-signal-safe calls, on data
    // prepared above, and never returns.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: as above.
        unsafe {
            let mut status = 1;
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 {
                let listener = libc::syscall(
                    libc::SYS_seccomp,
                    sys::SECCOMP_SET_MODE_FILTER,
                    sys::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                    &prog,
                );
                if listener >= 0 && knows_send_flag(listener as RawFd) {
                    status = YES;
                }
            }
            libc::_exit(status)
        }
    }
    let mut status = 0;
    loop {
        // SAFETY: waits for our own child, into a local.
        if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
            return Ok(status);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

fn child_said_yes(status: libc::c_int) -> bool {
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == YES
}

/// Whether the host knows `SECCOMP_ADDFD_FLAG_SEND`, asked on `listener`,
/// which must have no notification 0. Async-signal-safe.
pub(crate) fn knows_send_flag(listener: RawFd) -> bool {
    let request = sys::SeccompNotifAddfd {
        id: 0,
        flags: sys::SECCOMP_ADDFD_FLAG_SEND,
        srcfd: listener as u32,
        newfd: 0,
        newfd_flags: libc::O_CLOEXEC as u32,
    };
    // SAFETY: ADDFD reads one `struct seccomp_notif_addfd`; errno is the
    // calling thread's.
    unsafe {
        let ret = libc::ioctl(
            listener,
            sys::SECCOMP_IOCTL_NOTIF_ADDFD as _,
            &request as *const sys::SeccompNotifAddfd,
        );
        answer_is_yes(ret, *libc::__errno_location())
    }
}

/// What the host's answer to the probe says: its return value and, if that
/// is -1, errno.
fn answer_is_yes(ret: libc::c_int, errno: libc::c_int) -> bool {
    ret == -1 && errno == libc::ENOENT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_enoent_counts_as_yes() {
        assert!(answer_is_yes(-1, libc::ENOENT));
        // The flag or `ADDFD` is unknown (before Linux 5.14).
        assert!(!answer_is_yes(-1, libc::EINVAL));
        // Every other error: an interrupted call, a bad fd, a filter that
        // refuses the call, a notification that exists after all...
        for errno in (0..=4095).filter(|&errno| errno != libc::ENOENT) {
            assert!(!answer_is_yes(-1, errno), "{errno}");
        }
        // Something was opened. errno is then left over from before.
        for ret in [0, 1, 2, libc::ENOENT, libc::c_int::MAX] {
            assert!(!answer_is_yes(ret, libc::ENOENT), "{ret}");
        }
        assert!(!answer_is_yes(-libc::ENOENT, libc::ENOENT));
    }

    #[test]
    fn only_the_childs_own_yes_counts() {
        let exited = |code: libc::c_int| code << 8;
        assert!(child_said_yes(exited(YES)));
        for code in (0..=255).filter(|&code| code != YES) {
            assert!(!child_said_yes(exited(code)), "{code}");
        }
        // Killed (with or without a core dump), also by signal 42, or
        // stopped by it.
        for sig in [libc::SIGSYS, libc::SIGKILL, YES] {
            assert!(!child_said_yes(sig) && !child_said_yes(sig | 0x80));
        }
        assert!(!child_said_yes(exited(YES) | 0x7f));
    }

    /// The answer fits this host's release. Kernels of at least 5.14 have
    /// the flag. An older one may have it too, if it was backported.
    #[test]
    fn this_host_answers_as_its_release_says() {
        // SAFETY: uname fills in a local; its fields are C strings.
        let release = unsafe {
            let mut name: libc::utsname = std::mem::zeroed();
            assert_eq!(libc::uname(&mut name), 0);
            let release = std::ffi::CStr::from_ptr(name.release.as_ptr());
            release.to_str().unwrap().to_owned()
        };
        let mut numbers = release
            .split(|c: char| !c.is_ascii_digit())
            .map(|n| n.parse::<u32>().unwrap_or(0));
        let version = (numbers.next().unwrap(), numbers.next().unwrap_or(0));
        let reliable = add_fd_is_reliable();
        println!("Linux {release}: ADDFD reliable: {reliable}");
        if version >= (5, 14) {
            assert!(reliable);
        }
    }

    /// Not a listener: whatever the host says to that is a "no".
    #[test]
    fn a_bad_listener_is_a_no() {
        assert!(!knows_send_flag(-1));
        let file = std::fs::File::open("/proc/self/status").unwrap();
        assert!(!knows_send_flag(std::os::fd::AsRawFd::as_raw_fd(&file)));
    }
}
