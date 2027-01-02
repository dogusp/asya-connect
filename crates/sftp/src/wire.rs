//! SFTP version 3 as bytes: requests to bytes, answers to types (draft-ietf-secsh-filexfer-02, and
//! section 4 of OpenSSH's `PROTOCOL`).
//!
//! Nothing here reads or writes a stream. An answer borrows from its packet and is checked from end to
//! end before it is given out: every length against what is left of the packet, names and paths against
//! what they may hold, data against how much was asked for. Nothing is allocated for it.

mod answer;
mod request;
#[cfg(test)]
mod tests;

use std::fmt;

pub use answer::{
    Answer, Expects, Extensions, Item, Items, Room, ServerLimits, Status, Version, answer_id,
    decode,
};
pub(crate) use request::set_id;
pub use request::{Request, encode, open};

/// The version spoken. OpenSSH has no other (docs/SSH.md section 2.3).
pub const VERSION: u32 = 3;
/// The largest packet taken, its length field not counted: OpenSSH's `SFTP_MAX_MSG_LENGTH`.
pub const MAX_PACKET: usize = 256 * 1024;
/// The longest handle (draft section 6).
pub const MAX_HANDLE: usize = 256;
/// The longest path, `PATH_MAX` where OpenSSH's server runs.
pub const MAX_PATH: usize = 4096;
/// The longest name in a folder. No file system has longer ones: 255 UTF-16 units are 765 bytes of
/// UTF-8 at most.
pub const MAX_NAME: usize = 1024;
/// What is kept of the words in a status.
pub const MAX_MESSAGE: usize = 1024;

/// The numbers a status can have: draft section 7, and those of draft-ietf-secsh-filexfer-13 section 9.1
/// that servers send in version 3 too.
pub mod status {
    /// It worked.
    pub const OK: u32 = 0;
    /// The end of a file or a folder.
    pub const EOF: u32 = 1;
    /// It is not there.
    pub const NO_SUCH_FILE: u32 = 2;
    /// It is not allowed.
    pub const PERMISSION_DENIED: u32 = 3;
    /// It failed, for a reason that has no number.
    pub const FAILURE: u32 = 4;
    /// The server did not understand the request, or its system did not take a value in it.
    pub const BAD_MESSAGE: u32 = 5;
    /// The server cannot do this.
    pub const OP_UNSUPPORTED: u32 = 8;
    /// A folder of the path is not there (version 4 and later).
    pub const NO_SUCH_PATH: u32 = 10;
    /// The name is taken (version 4 and later).
    pub const FILE_ALREADY_EXISTS: u32 = 11;
    /// The disk is read-only (version 4 and later).
    pub const WRITE_PROTECT: u32 = 12;
    /// The disk is full (version 5 and later).
    pub const NO_SPACE: u32 = 14;
    /// The user's share of the disk is used up (version 5 and later).
    pub const QUOTA_EXCEEDED: u32 = 15;
}

/// The numbers of the packets (draft section 3).
mod kind {
    pub(super) const INIT: u8 = 1;
    pub(super) const VERSION: u8 = 2;
    pub(super) const OPEN: u8 = 3;
    pub(super) const CLOSE: u8 = 4;
    pub(super) const READ: u8 = 5;
    pub(super) const WRITE: u8 = 6;
    pub(super) const LSTAT: u8 = 7;
    pub(super) const FSTAT: u8 = 8;
    pub(super) const SETSTAT: u8 = 9;
    pub(super) const FSETSTAT: u8 = 10;
    pub(super) const OPENDIR: u8 = 11;
    pub(super) const READDIR: u8 = 12;
    pub(super) const REMOVE: u8 = 13;
    pub(super) const MKDIR: u8 = 14;
    pub(super) const RMDIR: u8 = 15;
    pub(super) const REALPATH: u8 = 16;
    pub(super) const STAT: u8 = 17;
    pub(super) const RENAME: u8 = 18;
    pub(super) const READLINK: u8 = 19;
    pub(super) const STATUS: u8 = 101;
    pub(super) const HANDLE: u8 = 102;
    pub(super) const DATA: u8 = 103;
    pub(super) const NAME: u8 = 104;
    pub(super) const ATTRS: u8 = 105;
    pub(super) const EXTENDED: u8 = 200;
    pub(super) const EXTENDED_REPLY: u8 = 201;
}

/// The bits that say which attributes are there (draft section 5).
mod attr {
    pub(super) const SIZE: u32 = 0x0000_0001;
    pub(super) const UIDGID: u32 = 0x0000_0002;
    pub(super) const PERMISSIONS: u32 = 0x0000_0004;
    pub(super) const ACMODTIME: u32 = 0x0000_0008;
    pub(super) const EXTENDED: u32 = 0x8000_0000;
}

/// The extensions that are used, by the names and versions in OpenSSH's `PROTOCOL` section 4.
mod extension {
    pub(super) const POSIX_RENAME: &[u8] = b"posix-rename@openssh.com";
    pub(super) const STATVFS: &[u8] = b"statvfs@openssh.com";
    pub(super) const FSTATVFS: &[u8] = b"fstatvfs@openssh.com";
    pub(super) const HARDLINK: &[u8] = b"hardlink@openssh.com";
    pub(super) const FSYNC: &[u8] = b"fsync@openssh.com";
    pub(super) const LIMITS: &[u8] = b"limits@openssh.com";
    pub(super) const LSETSTAT: &[u8] = b"lsetstat@openssh.com";
}

/// What is wrong with what a server sent. Each ends the file service. None quotes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// A packet of no bytes, or of more than [`MAX_PACKET`].
    #[error("a packet of {0} bytes")]
    Length(u32),
    /// A packet ends before what it says it holds.
    #[error("a packet ends before its content")]
    Short,
    /// A kind of packet that does not answer what was asked.
    #[error("a packet of kind {0} that does not fit the request")]
    Kind(u8),
    /// An answer to a request that was not made, or that has its answer.
    #[error("an answer to a request that does not wait for one")]
    UnknownId,
    /// A version that is not 3.
    #[error("version {0}")]
    Version(u32),
    /// Success, without what was asked for.
    #[error("success without an answer")]
    Empty,
    /// A handle of no bytes, or of more than [`MAX_HANDLE`].
    #[error("a handle of {0} bytes")]
    Handle(usize),
    /// More data than was asked for.
    #[error("more data than was asked for")]
    TooMuch,
    /// A name that no entry of a folder can have: none, one with a slash or a NUL, or one of more than
    /// [`MAX_NAME`] bytes.
    #[error("a name that nothing in a folder can have")]
    Name,
    /// Another number of paths than one, or one that is empty, holds a NUL or is longer than
    /// [`MAX_PATH`].
    #[error("an answer that is not one path")]
    Path,
    /// An attribute version 3 does not know (draft section 5: "a protocol error").
    #[error("unknown attributes")]
    Attributes,
}

/// What is in a file. Shown in no message, no log and no panic: only its length is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Contents<'a>(
    /// The bytes.
    pub &'a [u8],
);

impl fmt::Debug for Contents<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Contents({} bytes)", self.0.len())
    }
}

/// A name, a path or a handle for `Debug`: how long it is, and not what it says. A handle counts too, as
/// a server may make it out of the path.
pub(crate) struct Length<'a>(pub(crate) &'a [u8]);

impl fmt::Debug for Length<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} bytes]", self.0.len())
    }
}

/// A path that is kept, and that no `Debug` shows.
pub(crate) struct OwnPath(pub(crate) Vec<u8>);

impl fmt::Debug for OwnPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&Length(&self.0), f)
    }
}

/// What a server says of a file, or is to make of it (draft section 5). What is not there was not said,
/// or stays as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Attributes {
    /// Its size.
    pub size: Option<u64>,
    /// The numbers of its owner and its group.
    pub owner: Option<(u32, u32)>,
    /// Its mode as POSIX has it, with the bits of its kind or without.
    pub mode: Option<u32>,
    /// Its last use and its last change, in seconds since 1970.
    pub times: Option<(u32, u32)>,
}

impl Attributes {
    /// Nothing but a mode.
    pub fn with_mode(mode: u32) -> Self {
        Attributes {
            mode: Some(mode),
            ..Attributes::default()
        }
    }

    /// Its last change, in seconds since 1970.
    pub fn modified(&self) -> Option<u32> {
        self.times.map(|(_, modified)| modified)
    }
}
