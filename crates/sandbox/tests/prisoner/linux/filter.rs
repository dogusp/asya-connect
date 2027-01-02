//! A main process that is under a filter itself, as Flatpak's programs are. Its children inherit the
//! filter and `no_new_privs`, so a worker that did nothing at all looks filtered.

use std::process::Command;

use asya_connect_sandbox::LockPart;

use crate::{Aim, Mode, assert_seen, start};

/// The first argument of the main process under a filter.
pub(super) const UNDER_FILTER: &str = "__under_filter__";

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
    let ended = Command::new(std::env::current_exe().unwrap())
        .arg(UNDER_FILTER)
        .output()
        .unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    assert_eq!(ended.stdout, b"3 workers\n");
}

/// The process itself. It panics if it takes a worker for another than it is.
pub(super) fn main_process_under_a_filter() {
    take_filter();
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

/// A filter that allows everything.
fn take_filter() {
    let mut program = [libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    }];
    let program = libc::sock_fprog {
        len: 1,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: plain numbers, and a program of one instruction that lives until the calls are over.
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
