//! Linux: packets the crate would never send, through `sendmsg`.

use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};

use asya_connect_ipc::{
    Error, LandlockStatus, MAX_HANDLES_PER_PACKET, MAX_PACKET_BYTES, NamespaceStatus, SandboxReport,
};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};

pub(crate) use crate::unix::{channel_start, connection, hold_the_channel_s_place, peer, spawn};
use crate::{Hostile, How, TestResult, ensure};

pub(crate) const REPORT: SandboxReport = SandboxReport::Linux {
    landlock: LandlockStatus::Enforced { abi: 6 },
    seccomp: true,
    namespaces: NamespaceStatus::Full,
};

pub(crate) const HOSTILE: &[Hostile] = &[
    Hostile {
        name: "a packet that is too large",
        send: How::Raw(|channel| send(channel, &vec![0; MAX_PACKET_BYTES + 1], 0)),
        refused: |e| matches!(e, Error::Truncated { .. }),
    },
    Hostile {
        name: "an empty packet",
        send: How::Raw(|channel| {
            send(channel, &[], 0)?;
            // As the last thing before the end it could not be told from the end.
            send(channel, b"x", 0)
        }),
        refused: |e| matches!(e, Error::EmptyPacket),
    },
    Hostile {
        name: "a handle",
        send: How::Raw(|channel| send(channel, b"x", 1)),
        refused: |e| matches!(e, Error::HandleFromWorker),
    },
    Hostile {
        name: "more handles than any packet has",
        send: How::Raw(|channel| send(channel, b"x", MAX_HANDLES_PER_PACKET + 1)),
        refused: |e| matches!(e, Error::HandleFromWorker),
    },
];

/// How many descriptors this process has open.
pub(crate) fn open_handles() -> io::Result<Option<usize>> {
    Ok(Some(std::fs::read_dir("/proc/self/fd")?.count()))
}

/// Sends one packet as it is, with `handles` descriptors.
fn send(channel: BorrowedFd<'_>, bytes: &[u8], handles: usize) -> TestResult {
    let (pipe, _write) = io::pipe()?;
    let handles = vec![pipe.as_fd(); handles];
    let mut space =
        [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_HANDLES_PER_PACKET + 1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !handles.is_empty() {
        ensure(
            control.push(SendAncillaryMessage::ScmRights(&handles)),
            "no room for the descriptors",
        )?;
    }
    rustix::net::sendmsg(
        channel,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}
