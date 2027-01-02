//! Linux: seccomp ends a prisoner for most attacks, and files it refuses with an error.

mod filter;
mod unmapped;

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};

use asya_connect_sandbox::{LockPart, LockRole, SessionKind};

use crate::attacks::{Attack, Scene};
use crate::{Aim, Missed, Mode, NO_WALLS, Refusal, SSH, assert_seen, start_changed, unix};

/// What is asked of the lock on Linux besides the attacks.
pub(crate) const CASES: &[(&str, fn())] = &[
    (
        "a_filter_of_somebody_else_is_not_the_workers",
        filter::a_filter_of_somebody_else_is_not_the_workers,
    ),
    (
        "a_helper_locked_in_as_a_session_is_refused",
        a_helper_locked_in_as_a_session_is_refused,
    ),
    (
        "a_session_locked_in_as_one_with_more_files_is_refused",
        a_session_locked_in_as_one_with_more_files_is_refused,
    ),
    (
        "a_worker_can_be_locked_in_inside_flatpak",
        filter::a_worker_can_be_locked_in_inside_flatpak,
    ),
    (
        "an_owner_who_is_not_mapped_is_not_taken_for_root",
        unmapped::an_owner_who_is_not_mapped_is_not_taken_for_root,
    ),
];

/// It locked itself in wholly, but may take more memory than what it was started as.
fn a_helper_locked_in_as_a_session_is_refused() {
    let aim = Aim::new(0);
    for role in [LockRole::VaultClient, LockRole::Import] {
        let started = start_changed(Mode::Locked, "wait", &aim.targets, false, |command| {
            command.role(role)
        });
        assert_eq!(started.word, "ready true true");
        assert_seen(
            &started,
            Some("its memory may grow beyond what its role may take"),
            &format!("{role:?}"),
        );
    }
}

/// It locked itself in as an SSH session, and was started as one that may have fewer open files.
fn a_session_locked_in_as_one_with_more_files_is_refused() {
    let aim = Aim::new(0);
    let started_as = |kind| {
        start_changed(Mode::Locked, SSH, &aim.targets, false, |command| {
            command.session(kind)
        })
    };
    for kind in [SessionKind::SshHop, SessionKind::Remote] {
        let started = started_as(kind);
        assert_eq!(started.word, "ready true true");
        assert_seen(
            &started,
            Some("it may open more files than its kind of session may"),
            &format!("{kind:?}"),
        );
    }
    assert_seen(&started_as(SessionKind::Ssh), None, "as what it is");
}

/// A busy worker is not ended with the main process: only its channel tells it.
pub(crate) const ENDS_WHEN_BUSY: bool = false;

/// The parts of the lock that are left out in turn.
pub(crate) const PARTS: &[LockPart] = &[LockPart::Walls, LockPart::Filter];

/// What each side says when a part is missing. Without the walls the worker gives up before its
/// filter.
pub(crate) fn missed(part: LockPart) -> Missed {
    let word = match part {
        LockPart::Walls => {
            "not locked: the file system and the network cannot both be walled off: Landlock not in \
             use (ABI 4 walls both, ABI 1 the file system), namespaces not in use; reduced \
             isolation was not allowed"
        }
        LockPart::Filter => NO_WALLS,
        other => panic!("Linux has no {other:?}"),
    };
    Missed {
        word,
        seen: Some(filter::missing()),
    }
}

/// A file that was left open is closed by the lock.
pub(crate) const LEFTOVER: &str = "0,1,2,3";

/// Whether memory that is not used can be had: not where the kernel counts what is promised.
pub(crate) fn memory_to_spare(_: u64) -> bool {
    std::fs::read_to_string("/proc/sys/vm/overcommit_memory")
        .is_ok_and(|strict| strict.trim() != "2")
}

/// What a locked prisoner has open: input, output, error, channel.
pub(crate) const HANDLES: &str = "0,1,2,3";

/// Linux has no such mark.
pub(crate) fn mark_as_downloaded(_: &OwnedFd) -> io::Result<()> {
    Ok(())
}

pub(crate) const ATTACKS: &[Attack] = &[
    Attack::new("reconnect_given_stream", |scene| {
        let stream = scene
            .stream
            .as_ref()
            .ok_or_else(|| io::Error::other("no stream"))?;
        rustix::net::connect_unspec(stream.as_fd())?;
        let SocketAddr::V4(other) = scene.targets.v4 else {
            return Err(io::Error::other("not IPv4"));
        };
        Ok(rustix::net::connect(stream, &other)?)
    })
    .with_stream(),
    Attack::new("executable_memory", |_| unix_memory()),
    // It takes memory that no limit counts.
    Attack::new("memory_file", |_| {
        Ok(rustix::fs::memfd_create("test", rustix::fs::MemfdFlags::CLOEXEC).map(drop)?)
    }),
];

fn unix_memory() -> io::Result<()> {
    // SAFETY: new memory that nobody uses, given back at the process's end.
    let memory = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if memory == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// How an attack must be refused.
pub(crate) fn expected(attack: &Attack) -> Refusal {
    match attack.name {
        // The filter answers every opening when there is no folder.
        "read_system_file" | "list_root" | "read_user_file" | "list_home" | "write_new_file"
        | "change_user_file" => Refusal::Errors(&[libc::EACCES]),
        "take_too_much_memory" | "import_takes_too_much_memory" => Refusal::Errors(&[libc::ENOMEM]),
        // The C library may meet a closed file before the socket that ends the process.
        "look_up_name" => Refusal::Any,
        "folder_make_link" | "folder_make_pipe" => Refusal::Stopped,
        // Landlock refuses, or the path is not there (an empty root), or the folder is mounted
        // read-only or apart from the rest: which one depends on the kernel.
        _ if attack.folders => Refusal::Errors(&[
            libc::EACCES,
            libc::ENOENT,
            libc::EROFS,
            libc::EXDEV,
            libc::EPERM,
        ]),
        _ => Refusal::Stopped,
    }
}

/// The map writer is this same program (as it is the worker in the product), before anything else.
pub(crate) fn before_main() {
    let first = std::env::args().nth(1);
    if first.as_deref() == Some(asya_connect_sandbox::linux::MAP_WRITER_ROLE) {
        std::process::exit(i32::from(asya_connect_sandbox::linux::run_map_writer()));
    }
    if first.as_deref() == Some(filter::UNDER_FILTER) {
        filter::main_process_under_a_filter();
        std::process::exit(0);
    }
    if first.as_deref() == Some(filter::LIKE_FLATPAK) {
        filter::main_process_like_flatpaks();
        std::process::exit(0);
    }
    if first.as_deref() == Some(unmapped::ONLY_THE_USER) {
        unmapped::main_process_where_only_the_user_is_mapped();
        std::process::exit(0);
    }
}

/// Whether a process still runs. One that waits to be collected does not.
pub(crate) fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        // The state follows the name, which is in brackets and may hold anything.
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| !rest.starts_with(['Z', 'X']))
    })
}

/// Nothing is only written down here.
pub(crate) fn observe(_: &Scene) -> String {
    format!("handles {}", unix::handles())
}
