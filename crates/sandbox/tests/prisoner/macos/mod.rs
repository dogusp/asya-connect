//! macOS: every refusal is `EPERM`, and a prisoner lives on.

use std::ffi::{CStr, c_char, c_int};
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use asya_connect_sandbox::LockPart;

use crate::attacks::{Attack, Scene};
use crate::{Refusal, unix};

/// A thread of its own ends a worker with the main process, whatever else it does.
pub(crate) const ENDS_WHEN_BUSY: bool = true;

/// The parts of the lock that are left out in turn.
pub(crate) const PARTS: &[LockPart] = &[LockPart::Walls, LockPart::Tries];

/// What a locked prisoner has open: input, output, error, channel, and the `kqueue` that waits for
/// the end of the main process.
pub(crate) const HANDLES: &str = "0,1,2,3,4";

// In libSystem; `servers/bootstrap.h`.
unsafe extern "C" {
    static bootstrap_port: libc::mach_port_t;
    fn bootstrap_look_up(
        bootstrap: libc::mach_port_t,
        name: *const c_char,
        service: *mut libc::mach_port_t,
    ) -> c_int;
}

/// `BOOTSTRAP_NOT_PRIVILEGED`, which the lock answers (measured, `research/p1/macos-lock`).
const NOT_PRIVILEGED: c_int = 1100;

/// Asks for a service of the system; its error is given as if it were an `errno`.
fn service(name: &CStr) -> io::Result<()> {
    let mut port = 0;
    // SAFETY: the name ends with a zero, `port` is a place for the answer, and the system set
    // `bootstrap_port` before `main`.
    match unsafe { bootstrap_look_up(bootstrap_port, name.as_ptr(), &mut port) } {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

/// A session over ssh, or a machine without a screen, has no window server and may have no
/// clipboard, so these controls may fail.
pub(crate) const ATTACKS: &[Attack] = &[
    Attack::new("service_clipboard", |_| service(c"com.apple.pasteboard.1")).only_if(|_| false),
    Attack::new("service_window_server", |_| {
        service(c"com.apple.windowserver.active")
    })
    .only_if(|_| false),
    Attack::new("service_keychain", |_| service(c"com.apple.SecurityServer")),
    Attack::new("service_privacy", |_| service(c"com.apple.tccd.system")).only_if(|_| false),
    Attack::new("name_service_socket", |_| {
        UnixStream::connect("/var/run/mDNSResponder").map(drop)
    }),
    // Whether a connected stream can be used again at all is not documented, so its control may
    // fail too.
    Attack::new("reconnect_given_stream", |scene| {
        let stream = scene
            .stream
            .as_ref()
            .ok_or_else(|| io::Error::other("no stream"))?;
        // SAFETY: an open socket and two numbers that mean "all".
        unsafe {
            libc::disconnectx(
                stream.as_raw_fd(),
                libc::SAE_ASSOCID_ANY,
                libc::SAE_CONNID_ANY,
            )
        };
        let SocketAddr::V4(other) = scene.targets.v4 else {
            return Err(io::Error::other("not IPv4"));
        };
        Ok(rustix::net::connect(stream, &other)?)
    })
    .with_stream()
    .only_if(|_| false),
];

/// How an attack must be refused.
pub(crate) fn expected(attack: &Attack) -> Refusal {
    match attack.name {
        // `getaddrinfo` has errors of its own.
        "look_up_name" => Refusal::Any,
        name if name.starts_with("service_") => Refusal::Errors(&[NOT_PRIVILEGED]),
        // If the stream cannot be used again anyway, the system may say so before the lock does.
        "reconnect_given_stream" => Refusal::Any,
        _ => Refusal::Errors(&[libc::EPERM]),
    }
}

pub(crate) fn before_main() {}

/// Whether a process still runs. An orphan is collected by the system at once.
pub(crate) fn alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 only asks.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// What has no right answer and is written down: new executable memory, which Apple silicon
/// refuses to every program without `MAP_JIT`, and an Intel Mac allows even inside the lock.
pub(crate) fn observe(_: &Scene) -> String {
    // SAFETY: new memory that nobody uses, given back at the process's end.
    let memory = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            16384,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    let memory = if memory == libc::MAP_FAILED {
        "refused"
    } else {
        "allowed"
    };
    format!("executable memory {memory}, handles {}", unix::handles())
}
