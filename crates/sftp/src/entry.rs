//! What a thing on the server is, in the words of docs/SSH.md section 9.1.

use crate::wire::Attributes;

/// The bits of a mode that say what a thing is, as POSIX systems have them (`S_IFMT`). The draft says
/// only "as defined by posix"; every server that sets them uses these.
const KIND: u32 = 0o170_000;
const FILE: u32 = 0o100_000;
const FOLDER: u32 = 0o040_000;
const LINK: u32 = 0o120_000;

/// A thing on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name: the server's bytes, without a slash or a NUL. Empty only for the top folder and when a
    /// path ends in a slash only.
    pub name: Vec<u8>,
    /// What it is.
    pub kind: Kind,
    /// Its size, if the server says it.
    pub size: Option<u64>,
    /// Its mode as the server says it, with or without the bits of its kind.
    pub mode: Option<u32>,
    /// The number of its owner.
    pub uid: Option<u32>,
    /// The number of its group.
    pub gid: Option<u32>,
    /// Its last change, in seconds since 1970.
    pub modified: Option<u32>,
    /// What is written in a link: 1 to [`MAX_PATH`](crate::wire::MAX_PATH) bytes without a NUL.
    pub link: Option<Vec<u8>>,
}

impl Entry {
    pub(crate) fn new(name: &[u8], attributes: &Attributes) -> Self {
        Entry {
            name: name.to_vec(),
            kind: Kind::of(attributes),
            size: attributes.size,
            mode: attributes.mode,
            uid: attributes.owner.map(|(user, _)| user),
            gid: attributes.owner.map(|(_, group)| group),
            modified: attributes.modified(),
            link: None,
        }
    }

    pub(crate) fn is_link(&self) -> bool {
        matches!(self.kind, Kind::Link { .. })
    }
}

/// What a thing is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A regular file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link.
    Link {
        /// What it leads to.
        to: LinkTo,
    },
    /// A device, a pipe, a socket, or what the server does not say.
    Other,
}

impl Kind {
    /// What the mode says; [`Kind::Other`] where there is none, or none with the bits for it.
    pub fn of(attributes: &Attributes) -> Self {
        match attributes.mode.map(|mode| mode & KIND) {
            Some(FILE) => Kind::File,
            Some(FOLDER) => Kind::Folder,
            Some(LINK) => Kind::Link {
                to: LinkTo::Unknown,
            },
            _ => Kind::Other,
        }
    }
}

/// Whether content can be moved: a file, or a thing of which the server does not say what it is. A pipe
/// is never opened, as that would stop a server that does one thing after the other.
pub(crate) fn may_be_a_file(attributes: &Attributes) -> bool {
    match attributes.mode.map(|mode| mode & KIND) {
        None | Some(0 | FILE) => true,
        Some(_) => false,
    }
}

/// What a link leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkTo {
    /// A file.
    File,
    /// A folder.
    Folder,
    /// Nothing that is there.
    Nothing,
    /// Something else, or the server did not say.
    Unknown,
}

/// What a file was, to see later whether it is still the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mark {
    /// Its size.
    pub size: u64,
    /// Its last change, in seconds since 1970.
    pub modified: Option<u32>,
}

impl Mark {
    /// The mark of a file; none if the server does not say its size.
    pub fn of(attributes: &Attributes) -> Option<Self> {
        Some(Mark {
            size: attributes.size?,
            modified: attributes.modified(),
        })
    }
}
