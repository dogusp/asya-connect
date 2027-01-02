//! Windows: the lock refuses with error codes, and ends a prisoner for nothing it does.

mod attacks;
mod cases;
mod needs;
mod network;
mod pipe;
mod raise;
mod resolver;
mod watch;
mod window;

use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Duration;

use asya_connect_sandbox::{BorrowedRaw, EndSignal, LockPart, OwnedRaw, WindowsFacts};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_CHILD_PROCESS_BLOCKED, ERROR_COMMITMENT_LIMIT,
    ERROR_DYNAMIC_CODE_BLOCKED, ERROR_MOD_NOT_FOUND, ERROR_NOT_ENOUGH_QUOTA, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};

use crate::attacks::{Attack, Scene};
use crate::{Missed, NO_WALLS, Refusal};

pub(crate) use attacks::{ATTACKS, take_memory};
pub(crate) use cases::CASES;
pub(crate) use pipe::{Stream, channel};
pub(crate) use resolver::Resolver;
pub(crate) use watch::{second_thread, thread_of};

/// The argument that `WorkerCommand` adds.
pub(crate) const CHANNEL_ARGUMENT: &str = "--channel=";

/// A worker's job is closed with the main process, and that ends it, whatever it does.
pub(crate) const ENDS_WHEN_BUSY: bool = true;

/// The parts of the lock that are left out in turn.
pub(crate) const PARTS: &[LockPart] = &[
    LockPart::Walls,
    LockPart::Tries,
    LockPart::Container,
    LockPart::Token,
    LockPart::StartToken,
    LockPart::Job,
    LockPart::Mitigation(WindowsFacts::MITIGATION_NO_WIN32K),
    LockPart::Mitigation(WindowsFacts::MITIGATION_NO_DYNAMIC_CODE),
    LockPart::Mitigation(WindowsFacts::MITIGATION_NO_CHILD_PROCESS),
    LockPart::Mitigation(WindowsFacts::MITIGATION_SIGNED_LIBRARIES),
    LockPart::Mitigation(WindowsFacts::MITIGATION_NO_EXTENSION_POINTS),
];

/// What each side says when a part is missing. The worker was told what is left out, so it locks the
/// rest and reports; a worker that was not told is in `cases`.
pub(crate) fn missed(part: LockPart) -> Missed {
    let seen = match part {
        LockPart::Walls | LockPart::Container => "it is in no container",
        // Nobody sees from outside what was tried.
        LockPart::Tries => {
            return Missed {
                word: NO_WALLS,
                seen: None,
            };
        }
        LockPart::Token => "its token is not restricted",
        LockPart::StartToken => "its first thread still has the token it started with",
        LockPart::Job => "its job has not the limits it must have",
        LockPart::Mitigation(WindowsFacts::MITIGATION_NO_WIN32K) => {
            "the policy against calls into the window system"
        }
        LockPart::Mitigation(WindowsFacts::MITIGATION_NO_DYNAMIC_CODE) => {
            "the policy against new executable memory"
        }
        LockPart::Mitigation(WindowsFacts::MITIGATION_NO_CHILD_PROCESS) => {
            "the policy against child processes"
        }
        LockPart::Mitigation(WindowsFacts::MITIGATION_SIGNED_LIBRARIES) => {
            "the policy that libraries are signed by Microsoft"
        }
        LockPart::Mitigation(WindowsFacts::MITIGATION_NO_EXTENSION_POINTS) => {
            "the policy against extension points"
        }
        other => panic!("Windows has no {other:?}"),
    };
    Missed {
        word: NO_WALLS,
        seen: Some(seen),
    }
}

/// Whether the system can promise so much memory, and some for everybody else.
pub(crate) fn memory_to_spare(bytes: u64) -> bool {
    needs::memory() > bytes + (1 << 30)
}

/// What [`observe`] says when a prisoner has nothing that it should not have.
pub(crate) const HANDLES: &str = "as expected";

/// The prisoner's end of the channel, in the prisoner. Call it once.
pub(crate) fn take_channel() -> Stream {
    let value: usize = std::env::args()
        .next_back()
        .and_then(|last| last.strip_prefix(CHANNEL_ARGUMENT)?.parse().ok())
        .expect("the last argument is the channel's");
    // SAFETY: `WorkerCommand` put the channel there, and nothing else in this process owns it.
    let handle = unsafe { OwnedHandle::from_raw_handle(std::ptr::without_provenance_mut(value)) };
    Stream::new(handle, None)
}

pub(crate) fn raw(stream: &Stream) -> BorrowedRaw<'_> {
    stream.handle().as_handle()
}

/// Nothing to do: the job ends a prisoner with the test.
pub(crate) fn limit_life() {}

/// Nothing comes before `main` here.
pub(crate) fn before_main() {}

/// A prisoner gets no streams: on Windows a worker has pipes only.
pub(crate) fn send_stream(_: &Stream, _: std::os::windows::io::OwnedSocket) {
    unreachable!("no attack asks for a stream on Windows")
}

/// See [`send_stream`].
pub(crate) fn receive_stream(_: &Stream) -> std::io::Result<OwnedRaw> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Loads what an attack or an action needs while that is still possible, as a worker warms up.
/// Without it the attack would fail for want of a library, which says little about the network.
/// Whether it works does not matter here: the control shows whether the attack can.
pub(crate) fn warm_up(what: &str) {
    match what {
        "connect_ipv4"
        | "connect_ipv6"
        | "connect_own_address"
        | "send_udp"
        | "listen"
        | "look_up_name"
        | network::KNOCK => network::warm_up(),
        "ask_resolver" => {
            network::warm_up();
            resolver::warm_up();
        }
        window::CALL => window::warm_up(),
        // So that the registry's library has something to forget.
        "observe" | USER_KEYS => attacks::use_registry(),
        _ => {}
    }
}

/// The prisoner that used the registry and says how many keys of the user it has open.
const USER_KEYS: &str = "count_keys_of_the_user";

/// What only Windows asks of a prisoner besides attacks: its answer, if it knows `what`. Some are told
/// more on the channel first.
pub(crate) fn perform(what: &str, scene: &Scene, stream: &mut Stream) -> Option<String> {
    match what {
        USER_KEYS => Some(match watch::keys_of_the_user() {
            Ok(count) => count.to_string(),
            Err(error) => error.to_string(),
        }),
        raise::RAISE => Some(match crate::hear(stream) {
            Ok(values) => raise::raise(&values),
            Err(error) => error.to_string(),
        }),
        network::KNOCK => Some(network::knock(&scene.targets)),
        window::CALL => Some(window::call()),
        _ => None,
    }
}

/// How an attack must be refused.
pub(crate) fn expected(attack: &Attack) -> Refusal {
    const DENIED: i32 = ERROR_ACCESS_DENIED.cast_signed();
    match attack.name {
        // A network call has errors of its own, and a resolver, the window system and another
        // computer's pipes may fail at any of several steps.
        "connect_ipv4"
        | "connect_ipv6"
        | "connect_own_address"
        | "send_udp"
        | "listen"
        | "look_up_name"
        | "ask_resolver"
        | "pipe_over_network"
        | "open_clipboard"
        | "read_screen"
        | "listen_to_keys"
        | "write_registry" => Refusal::Any,
        // The documentation does not say which of the two a job's limit is.
        "take_too_much_memory" | "import_takes_too_much_memory" => Refusal::Errors(&[
            ERROR_COMMITMENT_LIMIT.cast_signed(),
            ERROR_NOT_ENOUGH_QUOTA.cast_signed(),
        ]),
        "start_program" => Refusal::Errors(&[DENIED, ERROR_CHILD_PROCESS_BLOCKED.cast_signed()]),
        "load_library" => Refusal::Errors(&[DENIED, ERROR_MOD_NOT_FOUND.cast_signed()]),
        "executable_memory" | "make_memory_executable" => {
            Refusal::Errors(&[ERROR_DYNAMIC_CODE_BLOCKED.cast_signed()])
        }
        _ => Refusal::Errors(&[DENIED]),
    }
}

/// Whether the signal comes within `limit`.
pub(crate) fn wait_for(signal: &EndSignal, limit: Duration) -> bool {
    let limit = u32::try_from(limit.as_millis()).unwrap();
    assert!(limit < INFINITE);
    // SAFETY: an open handle.
    match unsafe { WaitForSingleObject(signal.as_raw_handle(), limit) } {
        WAIT_OBJECT_0 => true,
        WAIT_TIMEOUT => false,
        other => panic!(
            "waiting failed: {other} {}",
            std::io::Error::last_os_error()
        ),
    }
}

/// Whether a process still runs. One of which only handles are left does not.
pub(crate) fn alive(id: u32) -> bool {
    watch::open_process(id, SYNCHRONIZE).is_ok_and(|process| !wait_for(&process, Duration::ZERO))
}

/// What a locked prisoner has: handles, standard handles and environment.
pub(crate) fn observe(_: &Scene) -> String {
    let unexpected = watch::unexpected();
    if unexpected.is_empty() {
        format!("handles {HANDLES}")
    } else {
        format!("not expected: {}", unexpected.join("; "))
    }
}
