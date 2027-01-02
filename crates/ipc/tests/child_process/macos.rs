//! macOS: bytes the crate would never write, through `sendmsg`.

use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};

use asya_connect_ipc::framed::{FramingError, header};
use asya_connect_ipc::{Error, MAX_PACKET_BYTES, SandboxReport};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};

pub(crate) use crate::unix::{channel_start, connection, hold_the_channel_s_place, peer, spawn};
use crate::{Hostile, How, TestResult, ensure};

pub(crate) const REPORT: SandboxReport = SandboxReport::Macos {
    profile: true,
    tried: 0b1111,
};

/// Far more than a frame may have, in one message.
const MANY: usize = 250;

pub(crate) const HOSTILE: &[Hostile] = &[
    Hostile {
        name: "no header",
        send: How::Raw(|channel| send(channel, b"GET / HTTP/1.1", 0)),
        refused: |e| matches!(e, Error::Framing(FramingError::NotAHeader)),
    },
    Hostile {
        name: "a frame that is too large",
        send: How::Raw(|channel| send(channel, &header(0, MAX_PACKET_BYTES as u32 + 1), 0)),
        refused: |e| matches!(e, Error::Framing(FramingError::PayloadSize(_))),
    },
    Hostile {
        name: "an end inside a frame",
        send: How::Raw(|channel| {
            send(channel, &header(0, 10), 0)?;
            send(channel, b"half", 0)
        }),
        refused: |e| matches!(e, Error::Framing(FramingError::EndInside)),
    },
    Hostile {
        name: "a handle",
        send: How::Raw(|channel| send(channel, &header(1, 1), 1)),
        refused: |e| matches!(e, Error::Framing(_)),
    },
    Hostile {
        name: "more handles than any frame has",
        send: How::Raw(|channel| send(channel, &header(0, 1), MANY)),
        refused: |e| matches!(e, Error::Framing(_)),
    },
];

/// How many descriptors this process has open.
pub(crate) fn open_handles() -> io::Result<Option<usize>> {
    Ok(Some(std::fs::read_dir("/dev/fd")?.count()))
}

/// Writes `bytes` as they are, with `handles` descriptors beside the first.
fn send(channel: BorrowedFd<'_>, bytes: &[u8], handles: usize) -> TestResult {
    let (pipe, _write) = io::pipe()?;
    let handles = vec![pipe.as_fd(); handles];
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MANY))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !handles.is_empty() {
        ensure(
            control.push(SendAncillaryMessage::ScmRights(&handles)),
            "no room for the descriptors",
        )?;
    }
    let sent = rustix::net::sendmsg(
        channel,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::empty(),
    )?;
    ensure(sent == bytes.len(), "not everything was written")
}
