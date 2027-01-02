//! A main process that is under a filter itself, as Flatpak's programs are. Its children inherit the
//! filter and `no_new_privs`, so a worker that did nothing at all looks filtered.

use std::process::Command;

use asya_connect_sandbox::{LockPart, linux::probe};

use crate::{Aim, Mode, WorkerExit, assert_seen, end, hear, say, start};

/// The first argument of the main process under a filter.
pub(super) const UNDER_FILTER: &str = "__under_filter__";

/// The first argument of the main process under a filter that answers as Flatpak's does.
pub(super) const LIKE_FLATPAK: &str = "__like_flatpak__";

const NOT_ITS_OWN: &str = "no seccomp filter of its own";

/// What is missing from a worker without a filter, as this test may run in a container.
pub(super) fn missing() -> &'static str {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    if status.lines().any(|line| line == "Seccomp:\t0") {
        "no seccomp filter"
    } else {
        NOT_ITS_OWN
    }
}

pub(super) fn a_filter_of_somebody_else_is_not_the_workers() {
    assert_eq!(said_by(UNDER_FILTER), "3 workers\n");
}

/// Inside Flatpak there is no `clone3` and no namespace of our own. The rest of the lock holds there,
/// and is enough or is not, as the kernel has it.
pub(super) fn a_worker_can_be_locked_in_inside_flatpak() {
    assert_eq!(said_by(LIKE_FLATPAK), "locked in like Flatpak\n");
}

/// What a main process of its own says, which must end well.
fn said_by(which: &str) -> String {
    let ended = Command::new(std::env::current_exe().unwrap())
        .arg(which)
        .output()
        .unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    String::from_utf8(ended.stdout).unwrap()
}

/// The process itself. It panics if it takes a worker for another than it is.
pub(super) fn main_process_under_a_filter() {
    take_filter(&mut [give(libc::SECCOMP_RET_ALLOW)]);
    assert_eq!(missing(), NOT_ITS_OWN);
    let cases = [
        (Mode::Liar, "ready true true", Some(NOT_ITS_OWN)),
        (
            Mode::Without(LockPart::Filter),
            crate::NO_WALLS,
            Some(NOT_ITS_OWN),
        ),
        (Mode::Locked, "ready true true", None),
    ];
    for (mode, word, missing) in cases {
        let aim = Aim::new(0);
        let started = start(mode, "wait", &aim.targets, false);
        assert_eq!(started.word, word, "{mode:?}");
        assert_seen(&started, missing, &format!("{mode:?}"));
    }
    println!("{} workers", cases.len());
}

/// What Flatpak's filter answers to the calls that our start and our lock could make
/// (`common/flatpak-run.c`, 1.18). `clone` is asked about its flags besides.
const LIKE_FLATPAKS: &[(libc::c_long, i32)] = &[
    (libc::SYS_clone3, libc::ENOSYS),
    (libc::SYS_open_tree, libc::ENOSYS),
    (libc::SYS_move_mount, libc::ENOSYS),
    (libc::SYS_fsopen, libc::ENOSYS),
    (libc::SYS_fsconfig, libc::ENOSYS),
    (libc::SYS_fsmount, libc::ENOSYS),
    (libc::SYS_fspick, libc::ENOSYS),
    (libc::SYS_mount_setattr, libc::ENOSYS),
    (libc::SYS_unshare, libc::EPERM),
    (libc::SYS_setns, libc::EPERM),
    (libc::SYS_mount, libc::EPERM),
    (libc::SYS_umount2, libc::EPERM),
    (libc::SYS_pivot_root, libc::EPERM),
    (libc::SYS_chroot, libc::EPERM),
    (libc::SYS_ptrace, libc::EPERM),
];

/// The process itself. Its workers are locked in by Landlock, seccomp and the limits, or not at all.
pub(super) fn main_process_like_flatpaks() {
    take_filter(&mut like_flatpak());
    // SAFETY: neither call takes memory, and the filter answers both.
    let (clone3, unshare) = unsafe {
        let clone3 = libc::syscall(libc::SYS_clone3, 0, 0);
        let clone3 = (clone3, std::io::Error::last_os_error().raw_os_error());
        let unshare = libc::unshare(libc::CLONE_NEWUSER);
        (
            clone3,
            (unshare, std::io::Error::last_os_error().raw_os_error()),
        )
    };
    assert_eq!(clone3, (-1, Some(libc::ENOSYS)));
    assert_eq!(unshare, (-1, Some(libc::EPERM)));

    let aim = Aim::new(0);
    let mut started = start(Mode::Locked, "read_system_file", &aim.targets, false);
    if probe().landlock_abi.is_some_and(|abi| abi >= 4) {
        assert_eq!(started.word, "ready true true");
        assert_seen(&started, None, "like Flatpak");
        say(&mut started.stream, "go").unwrap();
        assert_eq!(
            hear(&mut started.stream).unwrap(),
            format!("failed {}", libc::EACCES)
        );
        assert_eq!(end(&mut started.worker), WorkerExit::Exited(0));
        // And an attack that the filter ends.
        let mut started = start(Mode::Locked, "start_program", &aim.targets, false);
        assert_eq!(started.word, "ready true true");
        say(&mut started.stream, "go").unwrap();
        assert_eq!(hear(&mut started.stream).unwrap_or_default(), "");
        assert_eq!(end(&mut started.worker), WorkerExit::StoppedBySandbox);
    } else {
        assert!(
            started.word.starts_with(
                "not locked: the file system and the network cannot both be walled off"
            ) && started.word.ends_with("reduced isolation was not allowed"),
            "{}",
            started.word
        );
    }
    println!("locked in like Flatpak");
}

fn like_flatpak() -> Vec<libc::sock_filter> {
    // The first field of `seccomp_data` is the call's number; its first argument lies behind the
    // architecture and the address, its lower half first.
    const NUMBER: u32 = 0;
    const FIRST_ARGUMENT: u32 = 16;
    let load = |from| step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, from);
    let is = |number: libc::c_long, otherwise| {
        let number = u32::try_from(number).unwrap();
        step(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            otherwise,
            number,
        )
    };
    let refuse = |errno: i32| give(libc::SECCOMP_RET_ERRNO | u32::try_from(errno).unwrap());

    let mut program = vec![load(NUMBER)];
    for &(number, errno) in LIKE_FLATPAKS {
        program.extend([is(number, 1), refuse(errno)]);
    }
    program.extend([
        is(libc::SYS_clone, 3),
        load(FIRST_ARGUMENT),
        step(
            libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K,
            1,
            u32::try_from(libc::CLONE_NEWUSER).unwrap(),
        ),
        refuse(libc::EPERM),
        give(libc::SECCOMP_RET_ALLOW),
    ]);
    program
}

/// The end of a filter.
fn give(answer: u32) -> libc::sock_filter {
    step(libc::BPF_RET | libc::BPF_K, 0, answer)
}

/// One instruction; `otherwise` is how many a comparison skips that is not true.
fn step(code: u32, otherwise: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: u16::try_from(code).unwrap(),
        jt: 0,
        jf: otherwise,
        k,
    }
}

/// Puts this process under a filter.
fn take_filter(program: &mut [libc::sock_filter]) {
    let program = libc::sock_fprog {
        len: u16::try_from(program.len()).unwrap(),
        filter: program.as_mut_ptr(),
    };
    // SAFETY: plain numbers, and a program that lives until the calls are over.
    unsafe {
        let (yes, none): (libc::c_ulong, libc::c_ulong) = (1, 0);
        assert_eq!(
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, yes, none, none, none),
            0
        );
        assert_eq!(
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::c_ulong::from(libc::SECCOMP_MODE_FILTER),
                &raw const program,
            ),
            0
        );
    }
}
