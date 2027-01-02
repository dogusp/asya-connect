//! What is asked of the lock on Windows besides the attacks.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use asya_connect_sandbox::{InspectError, LockPart};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::PARTS;
use super::watch::{PROCESS_RIGHTS, open_process, open_thread, threads};
use crate::{Aim, Mode, end, find, hear, idle, say, start, start_missing};

pub(crate) const CASES: &[(&str, fn())] = &[
    (
        "each_part_is_missed_from_inside_and_from_outside",
        each_part_is_missed_from_inside_and_from_outside,
    ),
    (
        "the_container_alone_keeps_the_network_out",
        the_container_alone_keeps_the_network_out,
    ),
    (
        "other_programs_cannot_get_into_a_worker",
        other_programs_cannot_get_into_a_worker,
    ),
];

/// The common case asks whether both checks together stop a worker. Here each has to do it alone.
fn each_part_is_missed_from_inside_and_from_outside() {
    for &part in PARTS {
        // Trying is the worker's own affair; nobody sees from outside whether it did.
        if part == LockPart::Tries {
            continue;
        }
        let aim = Aim::new(0);
        // A worker that says nothing about it.
        let started = start(Mode::Without(part), "wait", &aim.targets, false);
        assert!(!started.word.starts_with("not locked"), "{}", started.word);
        let inspected = started.worker.inspect();
        assert!(
            matches!(inspected, Err(InspectError::NotLocked { .. })),
            "{part:?}: {inspected:?}"
        );
        // A worker that was started without it, and looks. Only it can give up its token.
        if part == LockPart::StartToken {
            continue;
        }
        let started = start_missing(part, &aim.targets);
        assert!(
            started
                .word
                .starts_with("not locked: the worker was started without"),
            "{part:?}: {}",
            started.word
        );
    }
}

/// The two walls do not rest on one another. Without the restricted token the system's network
/// library works, and what refuses is the container.
fn the_container_alone_keeps_the_network_out() {
    for name in ["connect_ipv4", "send_udp"] {
        let attack = find(name).unwrap();
        let aim = Aim::new(0);
        let mode = Mode::Without(LockPart::Token);
        let mut started = start(mode, attack.name, &aim.targets, false);
        assert!(started.word.starts_with("ready"), "{}", started.word);
        say(&mut started.stream, "go").unwrap();
        let answer = hear(&mut started.stream).unwrap();
        end(&mut started.worker);
        assert!(answer.starts_with("failed"), "{name}: {answer}");
        aim.assert_untouched(name);
    }
}

/// Another program of the same user can wait for a worker, look who it is and end it. It cannot
/// read its memory, take its handles, or change what its threads do.
fn other_programs_cannot_get_into_a_worker() {
    /// End it, ask who it is, wait, and read the access list.
    const HARMLESS: u32 = 0x0001 | 0x1000 | 0x0010_0000 | 0x0002_0000;
    /// End, suspend, read and set its registers, set and ask about it, its token, act in its name,
    /// and the rights to take over.
    const THREAD_RIGHTS: [u32; 12] = [
        0x0001,
        0x0002,
        0x0008,
        0x0010,
        0x0020,
        0x0040,
        0x0080,
        0x0100,
        0x0200,
        0x0001_0000,
        0x0004_0000,
        0x0008_0000,
    ];
    give_up_debugging();
    let denied = |tried: io::Result<OwnedHandle>, what: String| match tried {
        Ok(_) => panic!("{what} was allowed"),
        Err(error) => assert_eq!(
            error.raw_os_error(),
            Some(ERROR_ACCESS_DENIED.cast_signed()),
            "{what}"
        ),
    };
    // That opening works at all: this process, with every right.
    for &right in PROCESS_RIGHTS {
        open_process(std::process::id(), right).unwrap();
    }
    let started = idle();
    let id = started.worker.id();
    for &right in PROCESS_RIGHTS {
        if right & HARMLESS == 0 {
            denied(open_process(id, right), format!("the process, {right:#x}"));
        }
    }
    let all = threads(id);
    assert!(!all.is_empty());
    // The first was given its access list; the others have the token's default one.
    for (number, thread) in all.into_iter().enumerate() {
        for right in THREAD_RIGHTS {
            denied(
                open_thread(thread, right),
                format!("thread {number}, {right:#x}"),
            );
        }
    }
}

/// An administrator's process may have the privilege to open everything, which has nothing to do
/// with access lists. This one goes without it.
fn give_up_debugging() {
    let mut token = null_mut();
    let mut number = LUID::default();
    // SAFETY: this process, a constant name with its end mark, and places for the answers; the
    // token is ours and closed once.
    unsafe {
        let opened = OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token);
        assert_ne!(opened, 0, "{}", io::Error::last_os_error());
        let token = OwnedHandle::from_raw_handle(token);
        let found = LookupPrivilegeValueW(null(), SE_DEBUG_NAME, &mut number);
        assert_ne!(found, 0, "{}", io::Error::last_os_error());
        let off = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: number,
                Attributes: 0,
            }],
        };
        // It also succeeds where the privilege is not there.
        let done = AdjustTokenPrivileges(token.as_raw_handle(), 0, &off, 0, null_mut(), null_mut());
        assert_ne!(done, 0, "{}", io::Error::last_os_error());
    }
}
