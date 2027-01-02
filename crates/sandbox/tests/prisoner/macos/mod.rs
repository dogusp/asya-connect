//! macOS: every refusal is `EPERM`, and a prisoner lives on.

mod needs;

use std::ffi::{CStr, CString, c_char, c_int};
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use asya_connect_sandbox::LockPart;
use rustix::fs::{OFlags, XattrFlags, fgetxattr, fsetxattr};

use crate::attacks::{Attack, Scene};
use crate::{Missed, NO_WALLS, Refusal, unix};

/// Nothing is asked of the lock on macOS alone besides the attacks.
pub(crate) const CASES: &[(&str, fn())] = &[];

/// A thread of its own ends a worker with the main process, whatever else it does.
pub(crate) const ENDS_WHEN_BUSY: bool = true;

/// The parts of the lock that are left out in turn.
pub(crate) const PARTS: &[LockPart] = &[LockPart::Walls, LockPart::Tries];

/// What each side says when a part is missing. Whether something was tried is not seen from outside.
pub(crate) fn missed(part: LockPart) -> Missed {
    match part {
        LockPart::Walls => Missed {
            word: "not locked: the lock does not hold: opening a file of the system was not refused",
            seen: Some("it has no sandbox"),
        },
        LockPart::Tries => Missed {
            word: NO_WALLS,
            seen: None,
        },
        other => panic!("macOS has no {other:?}"),
    }
}

/// A file that was left open is refused by the lock.
pub(crate) const LEFTOVER: &str =
    "not locked: descriptor 20 is open, which the worker was not given";

/// Memory that is not used is always to be had.
pub(crate) fn memory_to_spare(_: u64) -> bool {
    true
}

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

/// Takes a connected stream apart and connects it to another address.
fn reconnect(stream: BorrowedFd<'_>, other: SocketAddrV4) -> io::Result<()> {
    // SAFETY: an open socket and two numbers that mean "all".
    unsafe {
        libc::disconnectx(
            stream.as_raw_fd(),
            libc::SAE_ASSOCID_ANY,
            libc::SAE_CONNID_ANY,
        )
    };
    Ok(rustix::net::connect(stream, &other)?)
}

/// Makes shared memory and removes its name again.
fn make_shared_memory() -> io::Result<()> {
    let name = CString::new(format!("/asyc-{}", std::process::id()))?;
    // SAFETY: a name that ends with a zero, and the mode that `O_CREAT` asks for, as the number that
    // a variadic function gets.
    let made = unsafe {
        libc::shm_open(
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            0o600_u32,
        )
    };
    if made < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the name from above. The descriptor ends with the process.
    unsafe { libc::shm_unlink(name.as_ptr()) };
    Ok(())
}

/// The one extended attribute a worker may write, and only where it may write files.
const MARK: &str = "com.apple.quarantine";
/// What a download has.
const MARKED: &[u8] = b"0081;00000000;test;";

/// Marks a file that a worker made, and looks whether the mark is there. It must work in the lock.
pub(crate) fn mark_as_downloaded(file: &OwnedFd) -> io::Result<()> {
    fsetxattr(file, MARK, MARKED, XattrFlags::empty())?;
    let mut there = [0; 64];
    let length = fgetxattr(file, MARK, &mut there)?;
    // The system may change what it is given, but not what it says first.
    if there[..length].starts_with(b"0081;") {
        Ok(())
    } else {
        Err(io::Error::other("another mark is there"))
    }
}

/// Writes an attribute of the file that is in both folders.
fn write_attribute(scene: &Scene, folder: usize, name: &str) -> io::Result<()> {
    let file = unix::open_in(scene, folder, "file", OFlags::RDONLY)?;
    Ok(fsetxattr(&file, name, MARKED, XattrFlags::empty())?)
}

pub(crate) const ATTACKS: &[Attack] = &[
    // One that programs put what they like into, one that says how Finder shows a file, and one whose
    // name only begins as the one that is allowed.
    Attack::new("folder_write_attribute", |scene| {
        write_attribute(scene, unix::WRITE, "org.example.test")
    })
    .with_folders(),
    Attack::new("folder_write_finder_info", |scene| {
        let file = unix::open_in(scene, unix::WRITE, "file", OFlags::RDONLY)?;
        // It has 32 bytes, which are not all zero.
        Ok(fsetxattr(
            &file,
            "com.apple.FinderInfo",
            &[1; 32],
            XattrFlags::empty(),
        )?)
    })
    .with_folders(),
    Attack::new("folder_write_longer_attribute", |scene| {
        write_attribute(scene, unix::WRITE, "com.apple.quarantine.test")
    })
    .with_folders(),
    Attack::new("folder_mark_where_reading", |scene| {
        write_attribute(scene, unix::READ, MARK)
    })
    .with_folders(),
    Attack::new("service_clipboard", |_| service(c"com.apple.pasteboard.1"))
        .only_if(|_| needs::desktop()),
    Attack::new("service_window_server", |_| {
        service(c"com.apple.windowserver.active")
    })
    .only_if(|_| needs::desktop()),
    Attack::new("service_keychain", |_| service(c"com.apple.SecurityServer")),
    Attack::new("service_privacy", |_| service(c"com.apple.tccd.system"))
        .only_if(|_| needs::system_service("com.apple.tccd.system")),
    Attack::new("make_shared_memory", |_| make_shared_memory()),
    Attack::new("name_service_socket", |_| {
        UnixStream::connect("/var/run/mDNSResponder").map(drop)
    }),
    // Whether a connected stream can be used again at all is not documented, so the test finds out.
    Attack::new("reconnect_given_stream", |scene| {
        let stream = scene
            .stream
            .as_ref()
            .ok_or_else(|| io::Error::other("no stream"))?;
        let SocketAddr::V4(other) = scene.targets.v4 else {
            return Err(io::Error::other("not IPv4"));
        };
        reconnect(stream.as_fd(), other)
    })
    .with_stream()
    .only_if(|_| needs::streams_that_connect_again()),
];

/// How an attack must be refused.
pub(crate) fn expected(attack: &Attack) -> Refusal {
    match attack.name {
        "take_too_much_memory" | "import_takes_too_much_memory" => Refusal::Errors(&[libc::ENOMEM]),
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
