//! The app's registers, as `PTRACE_GETREGSET` returns them
//! (`NT_PRSTATUS`, `NT_PRFPREG`), the per-architecture rules for syscalls,
//! and the conversion to and from the core's [`Context`].
//!
//! A context the core sets comes from guest data (a signal frame), so only
//! user-controllable state is taken from it: on aarch64 the condition flags
//! of `pstate` (the exception level, interrupt masks and the rest are kept
//! from the stopped task), on x86_64 the arithmetic and direction flags of
//! `eflags` and never the segment registers.

use hellovm_core::platform::Context;

/// aarch64 `struct user_pt_regs`.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

/// The stub's syscall instruction followed by a trap: `svc #0; udf #0`.
#[cfg(target_arch = "aarch64")]
pub const SYSCALL_INSN: [u8; 8] = [0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x00];
/// Length of the syscall instruction alone.
#[cfg(target_arch = "aarch64")]
pub const SYSCALL_INSN_LEN: u64 = 4;

#[cfg(target_arch = "aarch64")]
impl Regs {
    /// The syscall number and arguments at a syscall entry stop.
    pub fn syscall(&self) -> (u64, [u64; 6]) {
        let x = &self.x;
        (x[8], [x[0], x[1], x[2], x[3], x[4], x[5]])
    }

    /// The syscall return value at a syscall exit stop.
    pub fn ret(&self) -> i64 {
        self.x[0] as i64
    }

    pub fn set_ret(&mut self, value: i64) {
        self.x[0] = value as u64;
    }

    pub fn pc(&self) -> u64 {
        self.pc
    }

    /// Sets up the registers so that resuming at `insn`, a syscall
    /// instruction, makes syscall `nr` with `args`.
    pub fn prepare_syscall(&mut self, insn: u64, nr: u64, args: [u64; 6]) {
        self.pc = insn;
        self.x[8] = nr;
        self.x[..6].copy_from_slice(&args);
    }

    /// At a seccomp stop: makes the pending syscall `nr` with `args`
    /// (the number itself is in NT_ARM_SYSTEM_CALL, which
    /// `Tracee::replace_syscall` sets).
    pub fn set_pending_syscall(&mut self, _nr: u64, args: [u64; 6]) {
        self.x[..6].copy_from_slice(&args);
    }

    /// At a signal-delivery-stop: whether the task is at notified syscall
    /// `nr` with `args` (`ip` is the address after its `svc`) and has not
    /// got past it. Either the signal interrupted the syscall, or the task
    /// was about to make it again (see `app`, "Calls made again"). Both
    /// look the same: the host prepares the restart of an interrupted
    /// syscall (`pc` back on the `svc`, `x0` the first argument again)
    /// before the stop.
    pub fn at_notified_syscall(&self, ip: u64, nr: u64, args: &[u64; 6]) -> bool {
        self.pc == ip.wrapping_sub(SYSCALL_INSN_LEN) && self.syscall() == (nr, *args)
    }

    /// Makes the registers of a task that is
    /// [at its notified syscall](Regs::at_notified_syscall) what they were
    /// when the syscall was reported (as at a seccomp stop), `ip` being
    /// the address after its `svc`.
    pub fn interrupted_notification(&mut self, ip: u64) {
        self.pc = ip;
    }

    /// At a signal-delivery-stop of a running task: if a signal interrupted
    /// a syscall that waited for a notification nobody had received yet,
    /// makes the task re-execute it on resume. On aarch64 the host has
    /// already done that before the stop. Returns whether it changed
    /// anything.
    pub fn rewind_interrupted_syscall(&mut self) -> bool {
        false
    }

    /// The register state of a freshly started program: every
    /// general-purpose register zero (x0 is the `rtld_fini` pointer for
    /// libc), `sp` and `pc` as given. `pstate` is kept from the host's
    /// `execve` (EL0, interrupts enabled).
    pub fn start(&mut self, entry: u64, stack: u64) {
        self.x = [0; 31];
        self.sp = stack;
        self.pc = entry;
    }
}

/// aarch64 `struct user_fpsimd_state`.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FpRegs {
    pub v: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
    pub reserved: [u32; 2],
}

/// aarch64 pointer-authentication keys (`struct user_pac_address_keys`
/// and `struct user_pac_generic_keys`). The host makes new ones for every
/// process at `execve`; a warm clone's app processes must get the
/// template's, or returning through a frame the template signed fails.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacKeys {
    /// APIA, APIB, APDA, APDB.
    pub address: [u128; 4],
    /// APGA.
    pub generic: u128,
}

/// No pointer authentication on x86_64.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacKeys;

/// The `pstate` bits the app may set: the condition flags N, Z, C and V.
#[cfg(target_arch = "aarch64")]
const PSTATE_USER: u64 = 0xf000_0000;

/// The context of a task with these registers.
#[cfg(target_arch = "aarch64")]
pub fn to_context(regs: &Regs, fp: &FpRegs, tls: u64) -> Context {
    use hellovm_core::platform::Aarch64Context;
    Context::Aarch64(Box::new(Aarch64Context {
        x: regs.x,
        sp: regs.sp,
        pc: regs.pc,
        pstate: regs.pstate,
        v: fp.v,
        fpsr: fp.fpsr,
        fpcr: fp.fpcr,
        tpidr: tls,
    }))
}

/// The registers for `context`, with what the app may not choose taken
/// from `current`. `None` if the context is for another architecture.
#[cfg(target_arch = "aarch64")]
pub fn from_context(context: &Context, current: &Regs) -> Option<(Regs, FpRegs, u64)> {
    let Context::Aarch64(c) = context else {
        return None;
    };
    let regs = Regs {
        x: c.x,
        sp: c.sp,
        pc: c.pc,
        pstate: (current.pstate & !PSTATE_USER) | (c.pstate & PSTATE_USER),
    };
    let fp = FpRegs {
        v: c.v,
        fpsr: c.fpsr,
        fpcr: c.fpcr,
        reserved: [0; 2],
    };
    Some((regs, fp, c.tpidr))
}

/// x86_64 `struct user_regs_struct`.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

/// The stub's syscall instruction followed by a trap: `syscall; ud2`.
#[cfg(target_arch = "x86_64")]
pub const SYSCALL_INSN: [u8; 4] = [0x0f, 0x05, 0x0f, 0x0b];
/// Length of the syscall instruction alone.
#[cfg(target_arch = "x86_64")]
pub const SYSCALL_INSN_LEN: u64 = 2;

#[cfg(target_arch = "x86_64")]
impl Regs {
    /// The syscall number and arguments at a syscall entry stop.
    pub fn syscall(&self) -> (u64, [u64; 6]) {
        (
            self.orig_rax,
            [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
        )
    }

    /// The syscall return value at a syscall exit stop.
    pub fn ret(&self) -> i64 {
        self.rax as i64
    }

    pub fn set_ret(&mut self, value: i64) {
        self.rax = value as u64;
    }

    pub fn pc(&self) -> u64 {
        self.rip
    }

    /// Sets up the registers so that resuming at `insn`, a syscall
    /// instruction, makes syscall `nr` with `args`.
    pub fn prepare_syscall(&mut self, insn: u64, nr: u64, args: [u64; 6]) {
        self.rip = insn;
        self.rax = nr;
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9] = args;
    }

    /// At a seccomp stop: makes the pending syscall `nr` with `args`.
    pub fn set_pending_syscall(&mut self, nr: u64, args: [u64; 6]) {
        self.orig_rax = nr;
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9] = args;
    }

    /// At a signal-delivery-stop: whether the task is at notified syscall
    /// `nr` with `args` (`ip` is the address after its `syscall`) and has
    /// not got past it. Either the signal interrupted the syscall: the
    /// host has put a restart code in `rax`, `orig_rax` is still the
    /// syscall number, and the host has not rewound the task yet. Or the
    /// task was about to make it again (see `app`, "Calls made again"):
    /// `rip` is on the `syscall` and `rax` the syscall number, whatever
    /// `orig_rax` is (-1 if the task was back in user mode).
    pub fn at_notified_syscall(&self, ip: u64, nr: u64, args: &[u64; 6]) -> bool {
        let interrupted = self.rip == ip
            && self.orig_rax == nr
            && crate::sys::RESTART_ERRNOS.contains(&(self.rax as i64).wrapping_neg());
        let again = self.rip == ip.wrapping_sub(SYSCALL_INSN_LEN) && self.rax == nr;
        (interrupted || again) && self.syscall().1 == *args
    }

    /// Makes the registers of a task that is
    /// [at its notified syscall](Regs::at_notified_syscall) what they were
    /// when the syscall was reported (as at a seccomp stop: `rax` is
    /// `-ENOSYS`), `ip` being the address after its `syscall`. After an
    /// interrupted one the host would rewind the task when it resumes
    /// (`orig_rax` is still the syscall number): `orig_rax` = -1 stops
    /// that, so the task resumes exactly with these registers.
    pub fn interrupted_notification(&mut self, ip: u64) {
        self.rip = ip;
        self.rax = -(libc::ENOSYS as i64) as u64;
        self.orig_rax = u64::MAX;
    }

    /// At a signal-delivery-stop of a running task: if a signal interrupted
    /// a syscall that waited for a notification nobody had received yet
    /// (`orig_rax` is its number, `rax` one of the host's restart codes),
    /// makes the task re-execute it on resume, as the host would: `rip`
    /// back on the `syscall`, `rax` its number. `orig_rax` = -1 keeps the
    /// host from rewinding it a second time. Returns whether it changed
    /// anything.
    pub fn rewind_interrupted_syscall(&mut self) -> bool {
        let restart = crate::sys::RESTART_ERRNOS.contains(&(self.rax as i64).wrapping_neg());
        if self.orig_rax == u64::MAX || !restart {
            return false;
        }
        self.rip = self.rip.wrapping_sub(SYSCALL_INSN_LEN);
        self.rax = self.orig_rax;
        self.orig_rax = u64::MAX;
        true
    }

    /// The register state of a freshly started program: every
    /// general-purpose register zero (rdx is the `rtld_fini` pointer for
    /// libc), `rsp` and `rip` as given. Segment registers and flags are kept
    /// from the host's `execve`.
    pub fn start(&mut self, entry: u64, stack: u64) {
        self.r15 = 0;
        self.r14 = 0;
        self.r13 = 0;
        self.r12 = 0;
        self.rbp = 0;
        self.rbx = 0;
        self.r11 = 0;
        self.r10 = 0;
        self.r9 = 0;
        self.r8 = 0;
        self.rax = 0;
        self.rcx = 0;
        self.rdx = 0;
        self.rsi = 0;
        self.rdi = 0;
        self.orig_rax = u64::MAX;
        self.rip = entry;
        self.rsp = stack;
        self.fs_base = 0;
        self.gs_base = 0;
    }
}

/// x86_64 `struct user_fpregs_struct` (the `fxsave` area).
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpRegs {
    pub bytes: [u8; 512],
}

#[cfg(target_arch = "x86_64")]
impl Default for FpRegs {
    fn default() -> Self {
        FpRegs { bytes: [0; 512] }
    }
}

/// The `eflags` bits the app may set: CF, PF, AF, ZF, SF, DF, OF and AC.
#[cfg(target_arch = "x86_64")]
const EFLAGS_USER: u64 = 0x4_0cd5;

/// The highest user-space address plus one (47-bit address space): a
/// thread pointer the app sets must be below it.
#[cfg(target_arch = "x86_64")]
const USER_END: u64 = 1 << 47;

#[cfg(target_arch = "x86_64")]
pub fn to_context(regs: &Regs, fp: &FpRegs, _tls: u64) -> Context {
    use hellovm_core::platform::X86_64Context;
    Context::X86_64(Box::new(X86_64Context {
        r15: regs.r15,
        r14: regs.r14,
        r13: regs.r13,
        r12: regs.r12,
        rbp: regs.rbp,
        rbx: regs.rbx,
        r11: regs.r11,
        r10: regs.r10,
        r9: regs.r9,
        r8: regs.r8,
        rax: regs.rax,
        rcx: regs.rcx,
        rdx: regs.rdx,
        rsi: regs.rsi,
        rdi: regs.rdi,
        rip: regs.rip,
        rsp: regs.rsp,
        eflags: regs.eflags,
        fs_base: regs.fs_base,
        fxsave: Box::new(fp.bytes),
    }))
}

#[cfg(target_arch = "x86_64")]
pub fn from_context(context: &Context, current: &Regs) -> Option<(Regs, FpRegs, u64)> {
    let Context::X86_64(c) = context else {
        return None;
    };
    let mut regs = *current;
    regs.r15 = c.r15;
    regs.r14 = c.r14;
    regs.r13 = c.r13;
    regs.r12 = c.r12;
    regs.rbp = c.rbp;
    regs.rbx = c.rbx;
    regs.r11 = c.r11;
    regs.r10 = c.r10;
    regs.r9 = c.r9;
    regs.r8 = c.r8;
    regs.rax = c.rax;
    regs.rcx = c.rcx;
    regs.rdx = c.rdx;
    regs.rsi = c.rsi;
    regs.rdi = c.rdi;
    regs.rip = c.rip;
    regs.rsp = c.rsp;
    regs.eflags = (current.eflags & !EFLAGS_USER) | (c.eflags & EFLAGS_USER);
    regs.orig_rax = u64::MAX;
    if c.fs_base < USER_END {
        regs.fs_base = c.fs_base;
    }
    let mut fp = FpRegs::default();
    fp.bytes.copy_from_slice(&c.fxsave[..]);
    // MXCSR bits the CPU rejects would make ptrace fail: keep the
    // documented ones (0xffff).
    let mxcsr = u32::from_le_bytes(fp.bytes[24..28].try_into().unwrap()) & 0xffff;
    fp.bytes[24..28].copy_from_slice(&mxcsr.to_le_bytes());
    Some((regs, fp, 0))
}
