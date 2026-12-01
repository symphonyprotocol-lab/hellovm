//! Measuring a sandbox's memory without cgroups: the private memory
//! (`RssAnon` + `RssShmem` of `/proc/PID/status`) of its kernel process
//! and every process below it, each address space counted once.
//!
//! A guest thread is a host process sharing its parent's address space
//! (`clone(CLONE_VM)`), so processes are grouped by address space with
//! `kcmp(KCMP_VM)` where the host allows it; where it does not, each
//! process is counted on its own, which overestimates (the safe side for a
//! limit). `kcmp` orders address spaces, so the groups are kept sorted and
//! each process costs a binary search, not a comparison with every group:
//! the guest decides how many processes there are. A sandbox with more
//! than its limit of host processes (guest processes and threads; at most
//! [`MAX_PROCESSES`]) is reported as such and not measured: the caller
//! removes it, which makes this the sandbox's process limit too. `RssShmem` counts the guest's shared memory, but also the
//! template's snapshot pages a clone has touched without writing them (they
//! are shared with every other clone): that overestimates by at most the
//! snapshot's size per address space.

use std::collections::{HashMap, HashSet};

/// Most processes looked at per scan.
const MAX_PIDS: usize = 1 << 17;

pub use crate::config::MAX_PROCESSES;

/// What one sandbox uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Private memory in bytes.
    pub bytes: u64,
    /// Host processes found (at most the limit plus one).
    pub processes: usize,
    /// More processes than the limit: `bytes` is not complete.
    pub too_many: bool,
    /// CPU time of the processes found, in clock ticks: user and system
    /// time of each, and of its children that ended and that it waited for
    /// (a guest process that ended was waited for by its parent below the
    /// root, so its time is in that parent's). Not complete when
    /// `too_many`.
    pub cpu_ticks: u64,
    /// The address spaces that count most, largest first: a process of
    /// each and its bytes (pid 0: none). For the log when the sandbox goes
    /// over its limit.
    pub largest: [(u32, u64); 3],
}

impl Usage {
    fn note(&mut self, pid: u32, bytes: u64) {
        let Some(at) = self.largest.iter().position(|&(_, b)| bytes > b) else {
            return;
        };
        self.largest.copy_within(at..2, at + 1);
        self.largest[at] = (pid, bytes);
    }
}

/// A process's command name (`/proc/PID/comm`), for logs.
pub fn command_of(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim().to_string())
        .unwrap_or_else(|_| "?".into())
}

/// What `/proc/PID/stat` says of a process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub ppid: u32,
    /// `utime + stime + cutime + cstime`, in clock ticks.
    pub cpu_ticks: u64,
    /// When it started, in clock ticks since boot.
    pub start: u64,
}

/// Parses a `/proc/PID/stat` line: `pid (comm) state ppid ...`, where
/// comm may hold spaces and parentheses, so fields are counted after its
/// last `)` (field 3 is the first there).
pub fn parse_stat(stat: &str) -> Option<Stat> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let fields: Vec<&str> = rest.split_whitespace().take(20).collect();
    let field = |n: usize| -> Option<u64> { fields.get(n - 3)?.parse().ok() };
    // cutime and cstime are signed in the kernel's format; never negative
    // in practice.
    let signed = |n: usize| -> Option<u64> {
        let v: i64 = fields.get(n - 3)?.parse().ok()?;
        Some(v.max(0) as u64)
    };
    Some(Stat {
        ppid: u32::try_from(field(4)?).ok()?,
        cpu_ticks: field(14)?
            .saturating_add(field(15)?)
            .saturating_add(signed(16)?)
            .saturating_add(signed(17)?),
        start: field(22)?,
    })
}

pub fn stat_of(pid: u32) -> Option<Stat> {
    parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

#[cfg(test)]
fn ppid_of(pid: u32) -> Option<u32> {
    stat_of(pid).map(|s| s.ppid)
}

/// Clock ticks per second (`_SC_CLK_TCK`).
pub fn ticks_per_second() -> u64 {
    // SAFETY: sysconf with a constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 {
        ticks as u64
    } else {
        100
    }
}

pub(crate) fn private_bytes(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut kib = 0u64;
    let mut found = false;
    for line in status.lines() {
        for key in ["RssAnon:", "RssShmem:"] {
            if let Some(value) = line.strip_prefix(key) {
                let number = value.trim().trim_end_matches("kB").trim();
                kib += number.parse::<u64>().ok()?;
                found = true;
            }
        }
    }
    found.then_some(kib * 1024)
}

/// How the address spaces of `a` and `b` compare in the host's order,
/// `None` when the host does not say (no `kcmp`, a process that ended).
fn compare_vm(a: u32, b: u32) -> Option<std::cmp::Ordering> {
    const KCMP_VM: libc::c_long = 1;
    // SAFETY: plain syscall with integer arguments.
    let ret = unsafe { libc::syscall(libc::SYS_kcmp, a, b, KCMP_VM, 0, 0) };
    match ret {
        0 => Some(std::cmp::Ordering::Equal),
        1 => Some(std::cmp::Ordering::Less),
        2 => Some(std::cmp::Ordering::Greater),
        _ => None,
    }
}

/// Whether `pid` shares its address space with one of `spaces` (one
/// process per address space, in the host's order); if not and the host
/// can order it, it is added. `None`: the host does not say.
fn known_space(spaces: &mut Vec<u32>, pid: u32) -> Option<bool> {
    let (mut low, mut high) = (0, spaces.len());
    while low < high {
        let mid = (low + high) / 2;
        match compare_vm(pid, spaces[mid])? {
            std::cmp::Ordering::Equal => return Some(true),
            std::cmp::Ordering::Less => high = mid,
            std::cmp::Ordering::Greater => low = mid + 1,
        }
    }
    spaces.insert(low, pid);
    Some(false)
}

/// The process tree of the host, from `/proc`: children by parent, and
/// each process's CPU time.
fn processes() -> (HashMap<u32, Vec<u32>>, HashMap<u32, u64>) {
    let mut tree: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut cpu = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return (tree, cpu);
    };
    for entry in dir.flatten().take(MAX_PIDS) {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(stat) = stat_of(pid) {
            tree.entry(stat.ppid).or_default().push(pid);
            cpu.insert(pid, stat.cpu_ticks);
        }
    }
    (tree, cpu)
}

#[cfg(test)]
fn children() -> HashMap<u32, Vec<u32>> {
    processes().0
}

/// The private memory and process count of each root's process tree;
/// each root comes with its process limit.
pub fn measure(roots: &[(u32, usize)]) -> HashMap<u32, Usage> {
    let (tree, cpu) = processes();
    let mut out = HashMap::new();
    for &(root, max_processes) in roots {
        let max_processes = max_processes.min(MAX_PROCESSES);
        let mut seen = HashSet::new();
        let mut stack = vec![root];
        let mut members = Vec::new();
        let mut too_many = false;
        while let Some(pid) = stack.pop() {
            if !seen.insert(pid) {
                continue;
            }
            if members.len() > max_processes {
                too_many = true;
                break;
            }
            members.push(pid);
            if let Some(kids) = tree.get(&pid) {
                stack.extend(kids);
            }
        }
        let mut usage = Usage {
            bytes: 0,
            processes: members.len(),
            too_many,
            cpu_ticks: members
                .iter()
                .filter_map(|pid| cpu.get(pid))
                .fold(0u64, |a, b| a.saturating_add(*b)),
            largest: Default::default(),
        };
        if !too_many {
            // One process per address space.
            let mut spaces: Vec<u32> = Vec::new();
            for pid in members {
                if known_space(&mut spaces, pid) == Some(true) {
                    continue;
                }
                let bytes = private_bytes(pid).unwrap_or(0);
                usage.bytes += bytes;
                usage.note(pid, bytes);
            }
        }
        out.insert(root, usage);
    }
    out
}

/// The host's memory (`MemTotal` of `/proc/meminfo`), in bytes.
pub fn host_memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_mem_total(&text)
}

fn parse_mem_total(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kib: u64 = line
        .trim_start_matches("MemTotal:")
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_largest_three() {
        let mut usage = Usage::default();
        for (pid, bytes) in [(1, 10), (2, 30), (3, 20), (4, 5), (5, 40)] {
            usage.note(pid, bytes);
        }
        assert_eq!(usage.largest, [(5, 40), (2, 30), (3, 20)]);
    }

    #[test]
    fn measures_this_process_and_its_threads_once() {
        let me = std::process::id();
        let before = measure(&[(me, MAX_PROCESSES)])[&me].bytes;
        assert!(before > 0);
        // A thread shares the address space: no extra count (threads are
        // not separate /proc entries anyway).
        let block = vec![1u8; 64 << 20];
        std::hint::black_box(&block);
        let after = measure(&[(me, MAX_PROCESSES)])[&me].bytes;
        assert!(after >= before + (60 << 20), "{before} -> {after}");
        let child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        // The child belongs to this process's tree and has memory of its
        // own. (Not compared with the total above: other tests of this
        // process start and end children meanwhile.)
        assert!(children()[&me].contains(&child.id()));
        let alone = measure(&[(child.id(), MAX_PROCESSES)])[&child.id()];
        assert!(alone.bytes > 0 && alone.processes == 1, "{alone:?}");
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(ppid_of(me), Some(unsafe { libc::getppid() } as u32));
    }

    #[test]
    fn address_spaces_are_grouped_and_processes_counted() {
        let me = std::process::id();
        // Children with their own address spaces.
        let mut kids: Vec<_> = (0..5)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("30")
                    .spawn()
                    .unwrap()
            })
            .collect();
        let usage = measure(&[(me, MAX_PROCESSES)])[&me];
        assert!(usage.processes >= 6, "{usage:?}");
        assert!(!usage.too_many);
        assert!(
            measure(&[(me, 3)])[&me].too_many,
            "six processes, limit three"
        );
        let mut spaces = Vec::new();
        let pids: Vec<u32> = std::iter::once(me)
            .chain(kids.iter().map(|k| k.id()))
            .collect();
        match compare_vm(me, me) {
            // The host lets us compare: each process is new once, known
            // the second time, and the list stays one per address space.
            Some(_) => {
                for &pid in &pids {
                    assert_eq!(known_space(&mut spaces, pid), Some(false));
                }
                for &pid in &pids {
                    assert_eq!(known_space(&mut spaces, pid), Some(true));
                }
                assert_eq!(spaces.len(), pids.len());
            }
            None => eprintln!("note: kcmp is refused here; address spaces are not grouped"),
        }
        for kid in &mut kids {
            let _ = kid.kill();
            let _ = kid.wait();
        }
    }

    #[test]
    fn stat_lines_are_parsed() {
        let line =
            "4711 (a b) c)) S 17 4711 4711 0 -1 4194304 1 0 0 0 70 30 5 -1 20 0 1 0 98765 1 2";
        assert_eq!(
            parse_stat(line),
            Some(Stat {
                ppid: 17,
                cpu_ticks: 105,
                start: 98765
            })
        );
        assert_eq!(parse_stat("1 (x) S 1 2"), None);
        assert_eq!(parse_stat(""), None);
        // This process: some CPU time already, and a start.
        let me = stat_of(std::process::id()).unwrap();
        assert!(me.start > 0);
        let spin = std::time::Instant::now();
        while spin.elapsed() < std::time::Duration::from_millis(100) {
            std::hint::black_box(0u64);
        }
        let later = measure(&[(std::process::id(), MAX_PROCESSES)])[&std::process::id()];
        assert!(later.cpu_ticks >= me.cpu_ticks, "{later:?} {me:?}");
        assert!(ticks_per_second() >= 1);
    }

    #[test]
    fn mem_total_is_parsed() {
        assert_eq!(
            parse_mem_total("MemFree: 1 kB\nMemTotal:       16384 kB\n"),
            Some(16 << 20)
        );
        assert_eq!(parse_mem_total("MemTotal: lots\n"), None);
        assert_eq!(parse_mem_total(""), None);
    }
}
