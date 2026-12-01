//! File mappings end to end: the app sees the same whether the kernel
//! copies an image file (the default) or the platform maps it. By default
//! nothing is mapped from image files, whose pages other sandboxes could
//! share. Where they are mapped, a dynamically linked program's libraries
//! do not cost each process a copy.

#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::TempDir;
use hellovm_test_guest as guest;

/// Must match `test-guest/c/mapfile.c`.
const SIZE: usize = 24 * 4096 + 1234;

/// Turns the mapping of image files on.
const MAP: (&str, &str) = ("HELLOVM_SECCOMP_MAP_FILES", "1");

/// Everything mapped; the libraries copied (no notifications, so nothing
/// can be handed to a running process; this is also what an older host
/// does); everything copied (the default).
const MODES: [(&str, &[(&str, &str)]); 3] = [
    ("mapped", &[MAP]),
    ("libraries copied", &[MAP, ("HELLOVM_SECCOMP_NOTIF", "0")]),
    ("all copied", &[]),
];

fn hellovm(root: &Path, env: &[(&str, &str)], argv: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hellovm"));
    command
        .arg("--root")
        .arg(root)
        .args(argv)
        .env_remove("HELLOVM_SECCOMP_NOTIF")
        .env_remove("HELLOVM_SECCOMP_MAP_FILES")
        .envs(env.iter().copied());
    command
}

/// Runs the guest in `image` in every mode.
fn check_mapfile(image: &TempDir) {
    image.install(guest::MAPFILE, "mapfile");
    let byte = |i: usize| (i * 7 + i / 4096 + 3) as u8;
    let data: Vec<u8> = (0..SIZE).map(byte).collect();
    image.write("data", &data);
    for (mode, env) in MODES {
        let out = hellovm(image.path(), env, &["/mapfile", "/data"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let expected = [
            "whole: 1",
            "shared: 1",
            "fixed: 1 1 1",
            "private: 1 1 1",
            "protect: 1 1",
            "stress: 1",
            "changed: 1 1",
        ];
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(lines, expected, "{mode}: {out:?}");
        assert!(out.status.success(), "{mode}: {out:?}");
    }
    assert_eq!(fs::read(image.path().join("data")).unwrap(), data);
}

#[test]
fn a_mapped_file_is_like_a_copy() {
    if !common::require_guest(guest::MAPFILE, "mapfile") {
        return;
    }
    check_mapfile(&TempDir::new("mapfile"));
}

/// A running sandbox with one app process.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    fn start(env: &[(&str, &str)], argv: &[&str]) -> Running {
        let child = hellovm(Path::new("/"), env, argv)
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        Running(child)
    }

    /// The app process: the one child whose parent is hellovm.
    fn app(&self) -> Option<u32> {
        let parent = self.0.id().to_string();
        let mut found = fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok()?.parse().ok())
            .filter(|pid: &u32| {
                let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
                let after = stat.rsplit(") ").next().unwrap_or_default();
                after.split_whitespace().nth(1) == Some(&parent)
            });
        found.next()
    }
}

/// `RssAnon + RssShmem` in kB, as noded counts it.
fn private_kb(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |name: &str| -> Option<u64> {
        let line = status.lines().find(|l| l.starts_with(name))?;
        line.split_whitespace().nth(1)?.parse().ok()
    };
    Some(field("RssAnon:")? + field("RssShmem:")?)
}

/// Runs `argv` until its memory stays the same for 300 ms, and
/// returns that and the process's host memory map.
fn settled(env: &[(&str, &str)], argv: &[&str]) -> (u64, String) {
    let running = Running::start(env, argv);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last = (0, Instant::now());
    loop {
        assert!(Instant::now() < deadline, "{argv:?} did not settle");
        std::thread::sleep(Duration::from_millis(20));
        let Some(pid) = running.app() else { continue };
        let Some(kb) = private_kb(pid) else { continue };
        if kb != last.0 {
            last = (kb, Instant::now());
        } else if last.1.elapsed() > Duration::from_millis(300) {
            let fds = fs::read_dir(format!("/proc/{pid}/fd")).map(|fds| fds.count());
            // (Another user's process, or one that is not dumpable, does
            // not show its fds or its maps.)
            if let Ok(fds) = fds {
                assert_eq!(fds, 0, "an app process has host fds open");
            }
            let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
            return (kb, maps);
        }
    }
}

#[test]
fn libraries_are_not_copied_into_every_process() {
    // `python3 -c pass` as it is when `pass` has run.
    let held = "import sys; sys.stdin.read()";
    for argv in [
        ["/bin/sleep", "60"].as_slice(),
        &["/usr/bin/python3", "-c", held],
    ] {
        if !Path::new(argv[0]).exists() {
            common::skip_or_fail(argv[0]);
            return;
        }
        let mut kbs = Vec::new();
        for (mode, env) in MODES {
            // The lowest of three: where transparent huge pages are always
            // on, whether a 2 MiB one fits (into the stack, say) depends
            // on the address layout of the run.
            let runs: Vec<_> = (0..3).map(|_| settled(env, argv)).collect();
            let (kb, maps) = runs.into_iter().min_by_key(|r| r.0).unwrap();
            println!("{}: {mode}: RssAnon+RssShmem {kb} kB", argv[0]);
            let libc = maps
                .lines()
                .any(|l| l.contains(" r-xp ") && l.contains("libc.so"));
            if !maps.is_empty() {
                assert_eq!(libc, mode == "mapped", "{mode}: {maps}");
            }
            kbs.push(kb);
        }
        assert!(kbs[0] < kbs[1] && kbs[1] <= kbs[2], "{}: {kbs:?}", argv[0]);
    }
}

/// The files a process has mapped, by its host memory map: its image
/// files, not the kernel's own memfds (the stub, shared anonymous memory).
fn mapped_files(maps: &str) -> Vec<&str> {
    maps.lines()
        .filter_map(|line| line.split_whitespace().nth(5))
        .filter(|name| name.starts_with('/'))
        .filter(|name| !name.starts_with("/memfd:") && !name.starts_with("/dev/zero"))
        .collect()
}

/// Sandboxes share no pages of image files unless that is asked for, and
/// nothing but `1` asks for it.
#[test]
fn by_default_no_image_file_is_mapped() {
    let sleep = ["/bin/sleep", "60"];
    if !Path::new(sleep[0]).exists() {
        common::skip_or_fail(sleep[0]);
        return;
    }
    let (_, mapped) = settled(&[MAP], &sleep);
    if mapped.is_empty() {
        println!("not allowed to read the app process's maps: nothing to compare");
        return;
    }
    assert!(!mapped_files(&mapped).is_empty(), "{mapped}");
    let mut off: Vec<&[(&str, &str)]> = vec![&[]];
    let others = ["", "0", "true", "01"].map(|value| [(MAP.0, value)]);
    off.extend(others.iter().map(|env| env.as_slice()));
    for env in off {
        let (_, maps) = settled(env, &sleep);
        assert!(
            !maps.is_empty() && mapped_files(&maps).is_empty(),
            "{env:?}: {maps}"
        );
    }
}

/// On a `noexec` mount the host lets the app map a file readable, but not
/// make that mapping executable afterwards, which the guest does. So the
/// file must be copied. (A program and its libraries do not show this, see
/// `noexec.rs`: the dynamic loader maps code executable at once, and where
/// the host refuses that the kernel copies anyway.)
#[test]
fn a_mapping_from_a_noexec_mount_can_be_made_executable() {
    if !common::require_guest(guest::MAPFILE, "mapfile") {
        return;
    }
    let Some(dir) = common::noexec_dir() else {
        println!("no writable noexec mount on this host: nothing to test");
        return;
    };
    let image = TempDir(Path::new(dir).join(format!("hellovm-mapfile-{}", std::process::id())));
    check_mapfile(&image);
}
