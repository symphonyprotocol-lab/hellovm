//! An image on a `noexec` mount. The kernel maps the executable and its
//! interpreter from their image files, but the host does not let a mapping
//! of a file on such a mount be made executable: these are copied.

#![cfg(target_os = "linux")]

mod common;

use std::path::Path;
use std::process::Command;

use common::TempDir;
use hellovm_test_guest as guest;

#[test]
fn programs_run_from_an_image_on_a_noexec_mount() {
    let Some(busybox) = common::require_busybox("the noexec test") else {
        return;
    };
    let Some(dir) = common::noexec_dir() else {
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
