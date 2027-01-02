//! What a server sends.

use std::fmt;

use super::{
    Attributes, Contents, Length, MAX_HANDLE, MAX_MESSAGE, MAX_NAME, MAX_PATH, VERSION, WireError,
    attr, extension, kind, status,
};

/// The least an entry of a folder takes in a packet: two empty strings and no attributes.
const LEAST_ITEM: usize = 12;
/// The least an extended attribute takes: two empty strings.
const LEAST_PAIR: usize = 8;

/// What a request can be answered with. Each but [`Expects::Version`] can also be answered with a
/// [`Status`] that says what went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expects {
    /// The server's first packet, the only one without an id.
    Version,
    /// Nothing but whether it worked.
    Done,
    /// A handle.
    Handle,
    /// Data, and no more than was asked for.
    Data {
        /// How much was asked for.
        most: u32,
    },
    /// Entries of a folder.
    Items,
    /// One path.
    Path,
    /// Attributes.
    Attributes,
    /// The answer to `limits@openssh.com`.
    Limits,
    /// The answer to `fstatvfs@openssh.com`.
    Room,
}

/// A server's answer, checked from end to end.
///
/// `Debug` says how long handles, paths, names, words and data are, and not what they are.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer<'a> {
    /// The server's first packet.
    Version(Version),
    /// How it ended. Success only where [`Expects::Done`] was expected.
    Status(Status<'a>),
    /// A handle, of 1 to [`MAX_HANDLE`] bytes.
    Handle(&'a [u8]),
    /// Data. It can be less than was asked for, and nothing at all.
    Data(Contents<'a>),
    /// Entries of a folder.
    Items(Items<'a>),
    /// A path: 1 to [`MAX_PATH`] bytes without a NUL. Nothing says that it begins with a slash.
    Path(&'a [u8]),
    /// Attributes.
    Attributes(Attributes),
    /// What the server takes at once.
    Limits(ServerLimits),
    /// The room on a disk.
    Room(Room),
}

impl fmt::Debug for Answer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Answer::Version(version) => f.debug_tuple("Version").field(version).finish(),
            Answer::Status(status) => f.debug_tuple("Status").field(status).finish(),
            Answer::Handle(handle) => f.debug_tuple("Handle").field(&Length(handle)).finish(),
            Answer::Data(data) => f.debug_tuple("Data").field(data).finish(),
            Answer::Items(items) => f.debug_tuple("Items").field(items).finish(),
            Answer::Path(path) => f.debug_tuple("Path").field(&Length(path)).finish(),
            Answer::Attributes(attributes) => {
                f.debug_tuple("Attributes").field(attributes).finish()
            }
            Answer::Limits(limits) => f.debug_tuple("Limits").field(limits).finish(),
            Answer::Room(room) => f.debug_tuple("Room").field(room).finish(),
        }
    }
}

/// The server's first packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// What it can do beyond version 3.
    pub can: Extensions,
    /// It answers `limits@openssh.com`.
    pub limits: bool,
}

/// What a server can do beyond version 3, as far as it is of use here. Each only in the version that is
/// known, as OpenSSH's `PROTOCOL` section 4.2 demands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Extensions {
    /// Rename in place of what is there (`posix-rename@openssh.com`, 1).
    pub posix_rename: bool,
    /// Flush a file to its disk (`fsync@openssh.com`, 1).
    pub fsync: bool,
    /// A second name for a file (`hardlink@openssh.com`, 1).
    pub hardlink: bool,
    /// The room on a disk, by a path (`statvfs@openssh.com`, 2).
    pub statvfs: bool,
    /// The same, by an open file (`fstatvfs@openssh.com`, 2).
    pub fstatvfs: bool,
    /// Change a thing without following a link (`lsetstat@openssh.com`, 1).
    pub lsetstat: bool,
}

/// How a request ended.
///
/// `Debug` says how long the server's words are, and not what they say.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Status<'a> {
    /// A number of [`status`].
    pub code: u32,
    /// The server's words as they came, [`MAX_MESSAGE`] bytes of them at most; should be UTF-8 and need
    /// not be. [`ServerText`](crate::ServerText) makes them fit to be shown.
    pub message: &'a [u8],
}

impl fmt::Debug for Status<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Status")
            .field("code", &self.code)
            .field("message", &Length(self.message))
            .finish()
    }
}

/// What a server takes at once (`limits@openssh.com`), as it says it. 0 is "no limit of mine".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    /// A whole packet.
    pub packet: u64,
    /// One read.
    pub read: u64,
    /// One write.
    pub write: u64,
    /// Open handles.
    pub handles: u64,
}

/// The room on a disk, out of `statvfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// The size of a block (`f_frsize`).
    pub block: u64,
    /// The blocks that are free for everybody (`f_bavail`).
    pub free: u64,
}

impl Room {
    /// The free bytes.
    pub fn bytes(&self) -> u64 {
        self.block.saturating_mul(self.free)
    }
}

/// An entry of a folder. What the server writes of it for people (`longname`) is not read: clients
/// "SHOULD NOT attempt to parse" it (draft section 7).
///
/// `Debug` says how long its name is, and not what it says.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Item<'a> {
    /// Its name: 1 to [`MAX_NAME`] bytes without a slash or a NUL. `.` and `..` are names too.
    pub name: &'a [u8],
    /// What the server says of it.
    pub attributes: Attributes,
}

impl fmt::Debug for Item<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("name", &Length(self.name))
            .field("attributes", &self.attributes)
            .finish()
    }
}

/// The entries of a folder in one answer. They were all checked before this was given out.
///
/// `Debug` says how many are left.
#[derive(Clone, PartialEq, Eq)]
pub struct Items<'a> {
    left: u32,
    rest: Reader<'a>,
}

impl fmt::Debug for Items<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Items")
            .field("left", &self.left)
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for Items<'a> {
    type Item = Item<'a>;

    fn next(&mut self) -> Option<Item<'a>> {
        self.left = self.left.checked_sub(1)?;
        self.rest.item().ok()
    }
}

/// The id of an answer, its second field (draft section 7).
///
/// # Errors
///
/// [`WireError::Short`].
pub fn answer_id(packet: &[u8]) -> Result<u32, WireError> {
    let mut reader = Reader(packet);
    reader.u8()?;
    reader.u32()
}

/// Reads one packet, without its length field, as the answer to a request that expects `expects`. Whose
/// answer it is, [`answer_id`] says.
///
/// What lies behind the last known field is left alone, as OpenSSH does on both sides.
///
/// # Errors
///
/// [`WireError`] for everything that is no such answer.
pub fn decode(packet: &[u8], expects: Expects) -> Result<Answer<'_>, WireError> {
    let mut reader = Reader(packet);
    let found = reader.u8()?;
    if expects == Expects::Version {
        return if found == kind::VERSION {
            reader.version().map(Answer::Version)
        } else {
            Err(WireError::Kind(found))
        };
    }
    reader.u32()?;
    if found == kind::STATUS {
        let status = reader.status()?;
        return if status.code == status::OK && expects != Expects::Done {
            Err(WireError::Empty)
        } else {
            Ok(Answer::Status(status))
        };
    }
    match (expects, found) {
        (Expects::Handle, kind::HANDLE) => {
            let handle = reader.string()?;
            if handle.is_empty() || handle.len() > MAX_HANDLE {
                return Err(WireError::Handle(handle.len()));
            }
            Ok(Answer::Handle(handle))
        }
        (Expects::Data { most }, kind::DATA) => {
            let data = reader.string()?;
            if u32::try_from(data.len()).map_or(true, |length| length > most) {
                return Err(WireError::TooMuch);
            }
            Ok(Answer::Data(Contents(data)))
        }
        (Expects::Items, kind::NAME) => reader.items().map(Answer::Items),
        (Expects::Path, kind::NAME) => {
            if reader.u32()? != 1 {
                return Err(WireError::Path);
            }
            let path = reader.string()?;
            if path.is_empty() || path.len() > MAX_PATH || path.contains(&0) {
                return Err(WireError::Path);
            }
            reader.string()?;
            reader.attributes()?;
            Ok(Answer::Path(path))
        }
        (Expects::Attributes, kind::ATTRS) => reader.attributes().map(Answer::Attributes),
        (Expects::Limits, kind::EXTENDED_REPLY) => Ok(Answer::Limits(ServerLimits {
            packet: reader.u64()?,
            read: reader.u64()?,
            write: reader.u64()?,
            handles: reader.u64()?,
        })),
        (Expects::Room, kind::EXTENDED_REPLY) => reader.room().map(Answer::Room),
        _ => Err(WireError::Kind(found)),
    }
}

/// What is left of a packet.
#[derive(Clone, PartialEq, Eq)]
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let (now, rest) = self.0.split_first_chunk::<N>().ok_or(WireError::Short)?;
        self.0 = rest;
        Ok(*now)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        self.array().map(u8::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        self.array().map(u64::from_be_bytes)
    }

    fn string(&mut self) -> Result<&'a [u8], WireError> {
        let length = usize::try_from(self.u32()?).map_err(|_| WireError::Short)?;
        let (now, rest) = self.0.split_at_checked(length).ok_or(WireError::Short)?;
        self.0 = rest;
        Ok(now)
    }

    /// A count of things that each take `least` bytes or more: one that cannot be there is refused
    /// before the first of them is read.
    fn count(&mut self, least: usize) -> Result<u32, WireError> {
        let count = self.u32()?;
        match usize::try_from(count) {
            Ok(number) if number <= self.0.len() / least => Ok(count),
            _ => Err(WireError::Short),
        }
    }

    fn version(&mut self) -> Result<Version, WireError> {
        let version = self.u32()?;
        // Section 4: the server answers with the lower of both versions, so never with more than 3.
        if version != VERSION {
            return Err(WireError::Version(version));
        }
        let mut can = Extensions::default();
        let mut limits = false;
        while !self.0.is_empty() {
            let name = self.string()?;
            let data = self.string()?;
            match (name, data) {
                (extension::POSIX_RENAME, b"1") => can.posix_rename = true,
                (extension::FSYNC, b"1") => can.fsync = true,
                (extension::HARDLINK, b"1") => can.hardlink = true,
                (extension::STATVFS, b"2") => can.statvfs = true,
                (extension::FSTATVFS, b"2") => can.fstatvfs = true,
                (extension::LSETSTAT, b"1") => can.lsetstat = true,
                (extension::LIMITS, b"1") => limits = true,
                // "MUST silently ignore any extensions whose name they do not recognize".
                _ => {}
            }
        }
        Ok(Version { can, limits })
    }

    /// The words and their language came with version 3; a server that leaves them out is understood.
    fn status(&mut self) -> Result<Status<'a>, WireError> {
        let code = self.u32()?;
        let mut message: &[u8] = b"";
        if !self.0.is_empty() {
            message = self.string()?;
        }
        if !self.0.is_empty() {
            self.string()?;
        }
        Ok(Status {
            code,
            message: message.get(..MAX_MESSAGE).unwrap_or(message),
        })
    }

    fn attributes(&mut self) -> Result<Attributes, WireError> {
        const KNOWN: u32 =
            attr::SIZE | attr::UIDGID | attr::PERMISSIONS | attr::ACMODTIME | attr::EXTENDED;
        let flags = self.u32()?;
        if flags & !KNOWN != 0 {
            return Err(WireError::Attributes);
        }
        let mut attributes = Attributes::default();
        if flags & attr::SIZE != 0 {
            attributes.size = Some(self.u64()?);
        }
        if flags & attr::UIDGID != 0 {
            attributes.owner = Some((self.u32()?, self.u32()?));
        }
        if flags & attr::PERMISSIONS != 0 {
            attributes.mode = Some(self.u32()?);
        }
        if flags & attr::ACMODTIME != 0 {
            attributes.times = Some((self.u32()?, self.u32()?));
        }
        if flags & attr::EXTENDED != 0 {
            for _ in 0..self.count(LEAST_PAIR)? {
                self.string()?;
                self.string()?;
            }
        }
        Ok(attributes)
    }

    fn item(&mut self) -> Result<Item<'a>, WireError> {
        let name = self.string()?;
        if name.is_empty()
            || name.len() > MAX_NAME
            || name.iter().any(|byte| matches!(byte, b'/' | 0))
        {
            return Err(WireError::Name);
        }
        self.string()?;
        Ok(Item {
            name,
            attributes: self.attributes()?,
        })
    }

    fn items(&mut self) -> Result<Items<'a>, WireError> {
        let left = self.count(LEAST_ITEM)?;
        let items = Items {
            left,
            rest: self.clone(),
        };
        for _ in 0..left {
            self.item()?;
        }
        Ok(items)
    }

    fn room(&mut self) -> Result<Room, WireError> {
        let _preferred_block = self.u64()?;
        let block = self.u64()?;
        let _blocks = self.u64()?;
        let _free_for_root = self.u64()?;
        let free = self.u64()?;
        // Files, free files, free files for everybody, the disk's id, its flags, the longest name.
        for _ in 0..6 {
            self.u64()?;
        }
        Ok(Room { block, free })
    }
}
