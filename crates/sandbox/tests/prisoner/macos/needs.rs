//! What this Mac has of what the attacks need. Asked on the test's side, and by another way than the
//! attack's own: where the answer is yes, an attack that does not work without the lock is a fault of
//! the attack.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::process::{Command, Stdio};

use super::reconnect;

const LAUNCHCTL: &str = "/bin/launchctl";

/// Whether this runs in the session of a user who is logged in at the screen (`Aqua`), which has a
/// clipboard and a window server; not over ssh or for a service.
pub(super) fn desktop() -> bool {
    let asked = Command::new(LAUNCHCTL).arg("managername").output().unwrap();
    assert!(asked.status.success(), "nobody says which session this is");
    asked.stdout.trim_ascii() == b"Aqua"
}

/// Whether the system has a service of this name.
pub(super) fn system_service(name: &str) -> bool {
    Command::new(LAUNCHCTL)
        .args(["print", &format!("system/{name}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// Whether this macOS lets a stream that was connected be connected again.
pub(super) fn streams_that_connect_again() -> bool {
    let listen = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (first, second) = (listen(), listen());
    let stream = TcpStream::connect(first.local_addr().unwrap()).unwrap();
    let _peer = first.accept().unwrap();
    let SocketAddr::V4(other) = second.local_addr().unwrap() else {
        unreachable!("the listener is at an IPv4 address")
    };
    reconnect(stream.as_fd(), other).is_ok()
}
