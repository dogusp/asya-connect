//! A main process in a user namespace that maps the user alone, as bubblewrap makes it for Flatpak: root's
//! files have an owner there that is nobody.
//!
//! Only the refusal can be shown here, as this test program is the user's. That what came with a program
//! of root's is accepted is tested with facts in `src/linux/program.rs`, and with a real installation by
//! the Flatpak's trial (`packaging/linux/build-flatpak.sh`, "starts from an installation for the whole
//! computer"): root installs it, a user starts it, and the worker's program has to be accepted and run.

use std::process::Command;

use asya_connect_sandbox::{ProgramError, UserNamespaceSupport, WorkerProgram, linux::probe};

use crate::unproven;

/// The first argument of that main process.
pub(super) const ONLY_THE_USER: &str = "__only_the_user_is_mapped__";

/// A program of root's, in folders of root's.
const PROGRAM: &str = "/usr/bin/true";

pub(super) fn an_owner_who_is_not_mapped_is_not_taken_for_root() {
    const CASE: &str = "an_owner_who_is_not_mapped_is_not_taken_for_root";
    if rustix::process::geteuid().is_root() {
        return unproven(CASE, "root is mapped where root runs it");
    }
    if probe().user_namespaces != UserNamespaceSupport::Available {
        return unproven(CASE, "there are no user namespaces");
    }
    WorkerProgram::open(PROGRAM).expect("outside, it is root's");
    let ended = Command::new(std::env::current_exe().unwrap())
        .arg(ONLY_THE_USER)
        .output()
        .unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    assert_eq!(ended.stdout, b"refused\n");
}

/// The process itself. It has one thread, as the system wants it for this.
pub(super) fn main_process_where_only_the_user_is_mapped() {
    let (user, group) = (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    );
    // SAFETY: takes no memory, and changes who this process is for itself alone.
    let entered = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
    assert_eq!(entered, 0, "{}", std::io::Error::last_os_error());
    std::fs::write("/proc/self/setgroups", "deny").unwrap();
    std::fs::write("/proc/self/uid_map", format!("{user} {user} 1\n")).unwrap();
    std::fs::write("/proc/self/gid_map", format!("{group} {group} 1\n")).unwrap();

    let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid").unwrap();
    let overflow: u32 = overflow.trim().parse().unwrap();
    match WorkerProgram::open(PROGRAM) {
        Err(ProgramError::Owner { owner, .. }) => assert_eq!(owner, overflow),
        other => panic!("{other:?}"),
    }
    println!("refused");
}
