//! Linux and macOS: the socket goes to the worker, whose lock keeps it from connecting it to
//! anywhere else (seccomp and Seatbelt refuse `connect`).

use std::io;
use std::net::TcpStream;
use std::os::fd::{AsFd, BorrowedFd};

use asya_connect_ipc::{StreamHandles, StreamKind};

use super::Handover;
use crate::socket::BrokeredSocket;

pub(super) fn hand_over(stream: TcpStream) -> io::Result<Handover> {
    Ok(Handover {
        kind: StreamKind::Server,
        handles: StreamHandles::from_socket(stream.into()),
        relay: None,
    })
}

/// To ask the system about the socket, never to read or write.
impl AsFd for BrokeredSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}
