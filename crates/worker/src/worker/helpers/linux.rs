//! What this program does on Linux besides the roles of every system: it writes the sandbox's ID maps,
//! looks names up for the broker, and talks to the desktop's portals. Each has a lock of its own, in the
//! crate that has its code.

use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd};
use std::process::ExitCode;

use asya_connect_ipc::{Channel, ChannelStart};
use asya_connect_sandbox::{CHANNEL_NUMBER, ProcessError, linux};
use asya_connect_worker::{Role, exit_code};
use rustix::io::FdFlags;
use rustix::process::{Resource, Rlimit};

/// The map writer that the sandbox starts from this executable for the namespace wall: a fresh program
/// that holds nothing of the worker's and must stay dumpable to write its own ID maps, so it comes
/// before everything else. `None` if this is another process.
pub(crate) fn map_writer() -> Option<ExitCode> {
    let first = std::env::args_os().nth(1)?;
    (first == linux::MAP_WRITER_ROLE).then(|| ExitCode::from(linux::run_map_writer()))
}

/// The portal helper must stay dumpable for the portal to accept its calls (it holds no secret,
/// `asya_connect_platform::portal`), so it only gets no core dumps. Everybody else, also one that was
/// started wrongly, gets everything.
pub(crate) fn hygiene(role: Option<Role>) -> Result<(), ProcessError> {
    if role != Some(Role::Portal) {
        return asya_connect_sandbox::hygiene();
    }
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    rustix::process::setrlimit(Resource::Core, none).map_err(|error| ProcessError::Hygiene {
        step: "turning memory dumps off",
        source: error.into(),
    })
}

/// Runs the helper `role` names.
pub(crate) fn run(role: Role) -> ExitCode {
    match role {
        // Its own hardening, request and answer (`asya_connect_broker::helper`), and no channel of
        // `asya_connect_ipc`.
        Role::Resolver => match take_descriptor() {
            Some(descriptor) => asya_connect_broker::run_resolver_helper(descriptor),
            None => ExitCode::from(exit_code::USAGE),
        },
        // Its own handshake, lock and protocol (`asya_connect_platform::portal`).
        Role::Portal => match Channel::take(ChannelStart::Fixed) {
            Ok(channel) => asya_connect_platform::portal::run_portal_helper(channel),
            Err(_) => ExitCode::from(exit_code::USAGE),
        },
        Role::Session | Role::Ssh | Role::SshHop | Role::VaultClient => {
            ExitCode::from(exit_code::USAGE)
        }
    }
}

/// Takes what is on [`CHANNEL_NUMBER`], once. `None` if nothing is.
fn take_descriptor() -> Option<OwnedFd> {
    // A `BorrowedFd` may only be made for an open descriptor, so the number is checked first, with a
    // call that takes a bare number.
    // SAFETY: F_GETFD only reads the flags of a descriptor number; on a number that is not open it
    // fails with EBADF and touches nothing.
    if unsafe { libc::fcntl(CHANNEL_NUMBER, libc::F_GETFD) } < 0 {
        return None;
    }
    // SAFETY: it is open (checked just above, and nothing in this single-threaded process closes
    // descriptors in between); the borrow ends before the descriptor is taken below.
    let borrowed = unsafe { BorrowedFd::borrow_raw(CHANNEL_NUMBER) };
    let flags = rustix::io::fcntl_getfd(borrowed).ok()?;
    rustix::io::fcntl_setfd(borrowed, flags | FdFlags::CLOEXEC).ok()?;
    // SAFETY: it is open (checked above) and nothing else in this process owns it: the main process
    // placed it there for this program, the standard library opens only descriptors 0 to 2 before
    // `main`, and this is called once, before anything else here opens one.
    Some(unsafe { OwnedFd::from_raw_fd(CHANNEL_NUMBER) })
}
