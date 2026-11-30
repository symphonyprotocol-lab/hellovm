//! An image on a `noexec` mount. The kernel maps the executable and its
//! interpreter from their image files, but the host does not let a mapping
//! of a file on such a mount be made executable: these are copied.

#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

use common::TempDir;
use hellovm_test_guest as guest;

/// Whether `dir` is a `noexec` mount point that anyone may write to.
fn is_noexec(dir: &str) -> bool {
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    // The last mount on a path is the one in effect.
    let noexec = mounts
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .rfind(|fields| fields[1] == dir)
        .is_some_and(|fields| fields[3].split(',').any(|o| o == "noexec"));
    noexec && fs::metadata(dir).is_ok_and(|m| m.mode() & 0o002 != 0)
}

#[test]
fn programs_run_from_an_image_on_a_noexec_mount() {
    let Some(busybox) = common::require_busybox("the noexec test") else {
        return;
    };
    let Some(dir) = ["/dev/shm", "/run/lock"].into_iter().find(|d| is_noexec(d)) else {
        println!("no writable noexec mount on this host: nothing to test");
        return;
    };
    let image = TempDir(Path::new(dir).join(format!("hellovm-noexec-{}", std::process::id())));
    image.install(&busybox, "bin/busybox");
    // A static program, and one with an interpreter and libraries.
    let mut programs = vec![["/bin/busybox", "true"]];
    if common::require_guest(guest::DYNAMIC, "dynamic") {
        image.install_with_libs(Path::new(guest::DYNAMIC));
        programs.push([guest::DYNAMIC, "hello"]);
    }
    // Confined too: the check is a host syscall the allowlist must have.
    for sandbox in ["off", "require"] {
        for argv in &programs {
            let out = Command::new(env!("CARGO_BIN_EXE_hellovm"))
                .args(["--sandbox", sandbox, "--root"])
                .arg(image.path())
                .args(argv)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{dir}: --sandbox {sandbox} {argv:?}: {out:?}"
            );
        }
    }
}
