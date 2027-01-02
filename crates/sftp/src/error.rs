//! What can go wrong: with the file service as a whole, and with one thing asked of it.

use std::io;

use crate::wire::{WireError, status};

/// Why the file service is over. Nothing more can be asked of it; the rest of the SSH connection goes
/// on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SftpError {
    /// The server closed the channel.
    #[error("the file service ended")]
    Ended,
    /// The server did not answer, or did not take what was sent, for as long as is waited.
    #[error("the file service does not answer")]
    NoAnswer,
    /// What came first is not SFTP.
    #[error("what came is not SFTP")]
    NotSftp {
        /// It begins with text: most likely a start file of the shell prints something.
        text: bool,
    },
    /// The server speaks an older version than 3.
    #[error("the file service speaks version {version}, which is older than 3")]
    TooOld {
        /// The version it speaks.
        version: u32,
    },
    /// The server broke the protocol.
    #[error("the file service broke the protocol")]
    Broken(#[from] WireError),
    /// The stream failed.
    #[error("the connection to the file service failed: {0}")]
    Io(io::ErrorKind),
    /// Every [`Files`](crate::Files) was dropped: nobody needs the client any more.
    #[error("the file service is no longer needed")]
    Unneeded,
}

/// Why one thing asked of the file service failed.
///
/// Version 3 has few numbers for what went wrong: `SSH_FX_FAILURE` stands for a name that is taken and
/// for a full disk alike (draft section 7). Where it matters the client looks again and says which.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// It is not there.
    #[error("it is not there")]
    NotFound,
    /// The server does not allow it.
    #[error("the server does not allow it")]
    Denied,
    /// Something with this name is there.
    #[error("something with this name is already there")]
    Exists,
    /// The server's disk is full.
    #[error("the server has no space left")]
    NoSpace,
    /// The server cannot do this.
    #[error("the server cannot do this")]
    NotSupported,
    /// The server's file is not the one the transfer began with.
    #[error("the file is no longer the one the transfer began with")]
    Changed,
    /// It is a folder, a device, a pipe or a socket, and only the content of a file can be moved.
    #[error("it is not a file")]
    NotAFile,
    /// The server sends more than a file of the size it stated can have, or more than
    /// [`MAX_FILE`](crate::MAX_FILE).
    #[error("the file is larger than {most} bytes, the most that is taken")]
    TooLarge {
        /// The most that is taken.
        most: u64,
    },
    /// A path that is empty, holds a NUL or is longer than [`MAX_PATH`](crate::wire::MAX_PATH).
    #[error("this is not a path")]
    BadPath,
    /// Eight folders are being listed already.
    #[error("too many folders are open")]
    Busy,
    /// The server did not answer in time.
    #[error("the server did not answer in time")]
    Timeout,
    /// The file service is over; what [`Client::run`](crate::Client::run) returned says why.
    #[error("the file service ended")]
    Ended,
    /// What the server answered is valid and leads nowhere: again and again nothing.
    #[error("the server's answers make no sense")]
    Nonsense,
    /// The file that was to be replaced lies under another name, and could not be given its own again.
    #[error("the file could not be replaced, and the old one was left under another name: {why}")]
    Displaced {
        /// The path the old file has now.
        at: Vec<u8>,
        /// Why it was not replaced.
        why: Box<FileError>,
    },
    /// Anything else the server said.
    #[error("the server answered with number {code}")]
    Server {
        /// Its number (draft section 7).
        code: u32,
        /// Its words, as they came: to be made plain before anybody sees them.
        text: String,
    },
}

impl FileError {
    /// What a status other than success says. Numbers over 8 belong to later versions
    /// (draft-ietf-secsh-filexfer-13 section 9.1); servers that speak those send some of them in
    /// version 3 too.
    pub(crate) fn from_status(code: u32, text: String) -> Self {
        match code {
            status::NO_SUCH_FILE | status::NO_SUCH_PATH => FileError::NotFound,
            status::PERMISSION_DENIED | status::WRITE_PROTECT => FileError::Denied,
            status::OP_UNSUPPORTED => FileError::NotSupported,
            status::FILE_ALREADY_EXISTS => FileError::Exists,
            status::NO_SPACE | status::QUOTA_EXCEEDED => FileError::NoSpace,
            _ => FileError::Server { code, text },
        }
    }

    /// The server gave no reason, and looking again may find one.
    pub(crate) fn is_vague(&self) -> bool {
        matches!(
            self,
            FileError::Server {
                code: status::FAILURE,
                ..
            }
        )
    }
}
