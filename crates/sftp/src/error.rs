//! What can go wrong: with the file service as a whole, and with one thing asked of it.

use std::{fmt, io};

use asya_connect_terminal_wire::text::plain;

use crate::wire::{Length, MAX_MESSAGE, WireError, status};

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

/// What a server said in words, plain: control characters and what draws nothing are made visible,
/// characters that turn the direction of text around are gone
/// ([`plain`]), and it has [`MAX_MESSAGE`] bytes at most.
///
/// There is no other way to one than through that function. Its `Debug` says how long it is and not what
/// it says.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ServerText(String);

impl ServerText {
    /// `words` made plain. What is not UTF-8 in them becomes U+FFFD.
    pub fn new(words: &[u8]) -> Self {
        ServerText(plain(&String::from_utf8_lossy(words), MAX_MESSAGE))
    }

    /// The words, to be shown as plain text and as the server's.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ServerText {
    fn from(words: &str) -> Self {
        Self::new(words.as_bytes())
    }
}

impl fmt::Debug for ServerText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[text of {} bytes]", self.0.len())
    }
}

/// Why one thing asked of the file service failed.
///
/// Version 3 has few numbers for what went wrong: `SSH_FX_FAILURE` stands for a name that is taken and
/// for a full disk alike (draft section 7). Where it matters the client looks again and says which.
///
/// Neither `Debug` nor `Display` shows a server's words or a path.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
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
    /// What lies there is not what was there before: another file than the one a transfer began with, or
    /// a link where there was none. Whoever asked starts again. For an upload
    /// ([`Files::put`](crate::Files::put)) that is with a new name, and what lies there is left alone:
    /// it is somebody else's.
    #[error("it is no longer what was there before")]
    Changed,
    /// A file ended before the size the server stated when it was opened. Everything it gave was given
    /// out. Either it was cut meanwhile, or it lies in a file system that only makes sizes up, as Linux'
    /// `/sys` does: then there is no more.
    #[error("the file ended after {arrived} of {stated} bytes")]
    Short {
        /// The size the server stated.
        stated: u64,
        /// Where the file ended.
        arrived: u64,
    },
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
        /// Its words.
        text: ServerText,
    },
}

impl fmt::Debug for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            FileError::NotFound => "NotFound",
            FileError::Denied => "Denied",
            FileError::Exists => "Exists",
            FileError::NoSpace => "NoSpace",
            FileError::NotSupported => "NotSupported",
            FileError::Changed => "Changed",
            FileError::Short { .. } => "Short",
            FileError::NotAFile => "NotAFile",
            FileError::TooLarge { .. } => "TooLarge",
            FileError::BadPath => "BadPath",
            FileError::Busy => "Busy",
            FileError::Timeout => "Timeout",
            FileError::Ended => "Ended",
            FileError::Nonsense => "Nonsense",
            FileError::Displaced { .. } => "Displaced",
            FileError::Server { .. } => "Server",
        };
        // Without a field it writes the name alone.
        let mut shown = f.debug_struct(name);
        match self {
            FileError::Short { stated, arrived } => {
                shown.field("stated", stated).field("arrived", arrived);
            }
            FileError::TooLarge { most } => {
                shown.field("most", most);
            }
            FileError::Displaced { at, why } => {
                shown.field("at", &Length(at));
                shown.field("why", why);
            }
            FileError::Server { code, text } => {
                shown.field("code", code).field("text", text);
            }
            _ => {}
        }
        shown.finish()
    }
}

impl FileError {
    /// What a status other than success says. Numbers over 8 belong to later versions
    /// (draft-ietf-secsh-filexfer-13 section 9.1); servers that speak those send some of them in
    /// version 3 too.
    pub(crate) fn from_status(code: u32, text: ServerText) -> Self {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_servers_words_are_plain_and_short() {
        let words = b"no\x1b[2J\n\xe2\x80\xaegpj\xe2\x80\x8b\xff";
        let plain = "no\u{241b}[2J\u{240a}gpj\u{fffd}\u{fffd}";
        assert_eq!(ServerText::new(words).as_str(), plain);
        // Each becomes three bytes, and none is cut in two.
        let many = ServerText::new(&[b'\n'; 5000]);
        assert_eq!(many.as_str().len(), MAX_MESSAGE / 3 * 3);
    }

    #[test]
    fn no_error_shows_words_or_paths() {
        let server = FileError::Server {
            code: 4,
            text: "hunter2".into(),
        };
        assert_eq!(
            format!("{server:?}"),
            "Server { code: 4, text: [text of 7 bytes] }"
        );
        assert_eq!(server.to_string(), "the server answered with number 4");
        let displaced = FileError::Displaced {
            at: b"/srv/.hunter2.0.old".to_vec(),
            why: Box::new(server),
        };
        assert_eq!(
            format!("{displaced:?}"),
            "Displaced { at: [19 bytes], why: Server { code: 4, text: [text of 7 bytes] } }"
        );
        assert!(!displaced.to_string().contains("hunter2"));
        // The others are shown as a derived one would.
        assert_eq!(format!("{:?}", FileError::Changed), "Changed");
        let short = FileError::Short {
            stated: 9,
            arrived: 2,
        };
        assert_eq!(format!("{short:?}"), "Short { stated: 9, arrived: 2 }");
        assert_eq!(short.to_string(), "the file ended after 2 of 9 bytes");
        let large = FileError::TooLarge { most: 5 };
        assert_eq!(format!("{large:?}"), "TooLarge { most: 5 }");
    }
}
