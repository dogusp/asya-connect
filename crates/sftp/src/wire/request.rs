//! What the client sends.

use std::fmt;

use super::{Attributes, Contents, Expects, Length, MAX_PACKET, VERSION, attr, extension, kind};

/// How a file is opened (`SSH_FXF_…`, draft section 6.3).
pub mod open {
    /// To be read.
    pub const READ: u32 = 0x01;
    /// To be written.
    pub const WRITE: u32 = 0x02;
    /// Made if it is not there.
    pub const CREATE: u32 = 0x08;
    /// Refused if it is there; only with [`CREATE`].
    pub const EXCLUSIVE: u32 = 0x20;
}

/// Everything the client asks (draft sections 4, 6 and 8; OpenSSH's `PROTOCOL` section 4).
///
/// `Debug` says how long paths, handles and data are, and not what they are.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// The client's first packet, the only one without an id.
    Init,
    /// Open a file.
    Open {
        /// Which.
        path: &'a [u8],
        /// The bits of [`open`].
        flags: u32,
        /// The rights of a new one.
        mode: Option<u32>,
    },
    /// Close a file or a folder.
    Close {
        /// Its handle, which is invalid from here on.
        handle: &'a [u8],
    },
    /// Read from a file.
    Read {
        /// Its handle.
        handle: &'a [u8],
        /// From where.
        offset: u64,
        /// How much at most.
        length: u32,
    },
    /// Write into a file.
    Write {
        /// Its handle.
        handle: &'a [u8],
        /// Where.
        offset: u64,
        /// What.
        data: Contents<'a>,
    },
    /// What a thing is; a link is the link.
    LinkStat {
        /// The thing.
        path: &'a [u8],
    },
    /// What a thing is; a link is what it leads to.
    Stat {
        /// The thing.
        path: &'a [u8],
    },
    /// What an open file is.
    FileStat {
        /// Its handle.
        handle: &'a [u8],
    },
    /// Change a thing.
    SetStat {
        /// The thing.
        path: &'a [u8],
        /// What changes.
        attributes: Attributes,
    },
    /// Change an open file.
    FileSetStat {
        /// Its handle.
        handle: &'a [u8],
        /// What changes.
        attributes: Attributes,
    },
    /// Open a folder to be listed.
    OpenFolder {
        /// The folder.
        path: &'a [u8],
    },
    /// Its next entries.
    ReadFolder {
        /// Its handle.
        handle: &'a [u8],
    },
    /// Remove anything but a folder.
    Remove {
        /// The thing.
        path: &'a [u8],
    },
    /// Make a folder.
    MakeFolder {
        /// The folder.
        path: &'a [u8],
        /// Its rights.
        mode: u32,
    },
    /// Remove an empty folder.
    RemoveFolder {
        /// The folder.
        path: &'a [u8],
    },
    /// The full path of a path.
    RealPath {
        /// The path.
        path: &'a [u8],
    },
    /// Rename; "it is an error if there already exists a file" with the new name.
    Rename {
        /// What.
        from: &'a [u8],
        /// Its new path.
        to: &'a [u8],
    },
    /// What is written in a link.
    ReadLink {
        /// The link.
        path: &'a [u8],
    },
    /// Rename in place of what is there (`posix-rename@openssh.com`).
    PosixRename {
        /// What.
        from: &'a [u8],
        /// Its new path.
        to: &'a [u8],
    },
    /// Change a thing; a link is the link (`lsetstat@openssh.com`).
    LinkSetStat {
        /// The thing.
        path: &'a [u8],
        /// What changes. A size is refused.
        attributes: Attributes,
    },
    /// Flush a file to its disk (`fsync@openssh.com`).
    Sync {
        /// Its handle.
        handle: &'a [u8],
    },
    /// The room on the disk of an open file (`fstatvfs@openssh.com`).
    Room {
        /// Its handle.
        handle: &'a [u8],
    },
    /// What the server takes at once (`limits@openssh.com`).
    Limits,
}

impl Request<'_> {
    /// What its answer can be.
    pub fn expects(&self) -> Expects {
        match self {
            Request::Init => Expects::Version,
            Request::Open { .. } | Request::OpenFolder { .. } => Expects::Handle,
            Request::Read { length, .. } => Expects::Data { most: *length },
            Request::LinkStat { .. } | Request::Stat { .. } | Request::FileStat { .. } => {
                Expects::Attributes
            }
            Request::ReadFolder { .. } => Expects::Items,
            Request::RealPath { .. } | Request::ReadLink { .. } => Expects::Path,
            Request::Room { .. } => Expects::Room,
            Request::Limits => Expects::Limits,
            Request::Close { .. }
            | Request::Write { .. }
            | Request::SetStat { .. }
            | Request::FileSetStat { .. }
            | Request::Remove { .. }
            | Request::MakeFolder { .. }
            | Request::RemoveFolder { .. }
            | Request::Rename { .. }
            | Request::PosixRename { .. }
            | Request::LinkSetStat { .. }
            | Request::Sync { .. } => Expects::Done,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Request::Init => "Init",
            Request::Open { .. } => "Open",
            Request::Close { .. } => "Close",
            Request::Read { .. } => "Read",
            Request::Write { .. } => "Write",
            Request::LinkStat { .. } => "LinkStat",
            Request::Stat { .. } => "Stat",
            Request::FileStat { .. } => "FileStat",
            Request::SetStat { .. } => "SetStat",
            Request::FileSetStat { .. } => "FileSetStat",
            Request::OpenFolder { .. } => "OpenFolder",
            Request::ReadFolder { .. } => "ReadFolder",
            Request::Remove { .. } => "Remove",
            Request::MakeFolder { .. } => "MakeFolder",
            Request::RemoveFolder { .. } => "RemoveFolder",
            Request::RealPath { .. } => "RealPath",
            Request::Rename { .. } => "Rename",
            Request::ReadLink { .. } => "ReadLink",
            Request::PosixRename { .. } => "PosixRename",
            Request::LinkSetStat { .. } => "LinkSetStat",
            Request::Sync { .. } => "Sync",
            Request::Room { .. } => "Room",
            Request::Limits => "Limits",
        }
    }

    fn kind(&self) -> u8 {
        match self {
            Request::Init => kind::INIT,
            Request::Open { .. } => kind::OPEN,
            Request::Close { .. } => kind::CLOSE,
            Request::Read { .. } => kind::READ,
            Request::Write { .. } => kind::WRITE,
            Request::LinkStat { .. } => kind::LSTAT,
            Request::Stat { .. } => kind::STAT,
            Request::FileStat { .. } => kind::FSTAT,
            Request::SetStat { .. } => kind::SETSTAT,
            Request::FileSetStat { .. } => kind::FSETSTAT,
            Request::OpenFolder { .. } => kind::OPENDIR,
            Request::ReadFolder { .. } => kind::READDIR,
            Request::Remove { .. } => kind::REMOVE,
            Request::MakeFolder { .. } => kind::MKDIR,
            Request::RemoveFolder { .. } => kind::RMDIR,
            Request::RealPath { .. } => kind::REALPATH,
            Request::Rename { .. } => kind::RENAME,
            Request::ReadLink { .. } => kind::READLINK,
            Request::PosixRename { .. }
            | Request::LinkSetStat { .. }
            | Request::Sync { .. }
            | Request::Room { .. }
            | Request::Limits => kind::EXTENDED,
        }
    }
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct(self.name());
        match *self {
            Request::Init | Request::Limits => {}
            Request::Open { path, flags, mode } => {
                shown.field("path", &Length(path));
                shown.field("flags", &flags).field("mode", &mode);
            }
            Request::Close { handle }
            | Request::FileStat { handle }
            | Request::ReadFolder { handle }
            | Request::Sync { handle }
            | Request::Room { handle } => {
                shown.field("handle", &Length(handle));
            }
            Request::Read {
                handle,
                offset,
                length,
            } => {
                shown.field("handle", &Length(handle));
                shown.field("offset", &offset).field("length", &length);
            }
            Request::Write {
                handle,
                offset,
                data,
            } => {
                shown.field("handle", &Length(handle));
                shown.field("offset", &offset).field("data", &data);
            }
            Request::LinkStat { path }
            | Request::Stat { path }
            | Request::OpenFolder { path }
            | Request::Remove { path }
            | Request::RemoveFolder { path }
            | Request::RealPath { path }
            | Request::ReadLink { path } => {
                shown.field("path", &Length(path));
            }
            Request::SetStat { path, attributes } | Request::LinkSetStat { path, attributes } => {
                shown.field("path", &Length(path));
                shown.field("attributes", &attributes);
            }
            Request::FileSetStat { handle, attributes } => {
                shown.field("handle", &Length(handle));
                shown.field("attributes", &attributes);
            }
            Request::MakeFolder { path, mode } => {
                shown.field("path", &Length(path)).field("mode", &mode);
            }
            Request::Rename { from, to } | Request::PosixRename { from, to } => {
                shown.field("from", &Length(from));
                shown.field("to", &Length(to));
            }
        }
        shown.finish()
    }
}

/// Where the id of a packet lies: behind its length and its kind.
const ID: std::ops::Range<usize> = 5..9;

/// Appends `request` to `out` as a whole packet, its length field included. [`Request::Init`] has no id.
///
/// Handles, paths and data of more than [`MAX_PACKET`] bytes are cut there, so that what is written is
/// always a packet. The client itself never comes near.
pub fn encode(request: &Request<'_>, id: u32, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend([0; 4]);
    out.push(request.kind());
    let id = if *request == Request::Init {
        VERSION
    } else {
        id
    };
    put_u32(out, id);
    match *request {
        Request::Init => {}
        Request::Open { path, flags, mode } => {
            put_string(out, path);
            put_u32(out, flags);
            let attributes = Attributes {
                mode,
                ..Attributes::default()
            };
            put_attributes(out, &attributes);
        }
        Request::Close { handle }
        | Request::FileStat { handle }
        | Request::ReadFolder { handle } => put_string(out, handle),
        Request::Read {
            handle,
            offset,
            length,
        } => {
            put_string(out, handle);
            put_u64(out, offset);
            put_u32(out, length);
        }
        Request::Write {
            handle,
            offset,
            data,
        } => {
            put_string(out, handle);
            put_u64(out, offset);
            put_string(out, data.0);
        }
        Request::LinkStat { path }
        | Request::Stat { path }
        | Request::OpenFolder { path }
        | Request::Remove { path }
        | Request::RemoveFolder { path }
        | Request::RealPath { path }
        | Request::ReadLink { path } => put_string(out, path),
        Request::SetStat { path, attributes } => {
            put_string(out, path);
            put_attributes(out, &attributes);
        }
        Request::FileSetStat { handle, attributes } => {
            put_string(out, handle);
            put_attributes(out, &attributes);
        }
        Request::MakeFolder { path, mode } => {
            put_string(out, path);
            put_attributes(out, &Attributes::with_mode(mode));
        }
        Request::Rename { from, to } => {
            put_string(out, from);
            put_string(out, to);
        }
        Request::PosixRename { from, to } => {
            put_string(out, extension::POSIX_RENAME);
            put_string(out, from);
            put_string(out, to);
        }
        Request::LinkSetStat { path, attributes } => {
            put_string(out, extension::LSETSTAT);
            put_string(out, path);
            put_attributes(out, &attributes);
        }
        Request::Sync { handle } => {
            put_string(out, extension::FSYNC);
            put_string(out, handle);
        }
        Request::Room { handle } => {
            put_string(out, extension::FSTATVFS);
            put_string(out, handle);
        }
        Request::Limits => put_string(out, extension::LIMITS),
    }
    let length = length_of(out.len() - start - 4);
    if let Some(place) = out.get_mut(start..start + 4) {
        place.copy_from_slice(&length.to_be_bytes());
    }
}

/// Gives a packet that [`encode`] wrote another id.
pub(crate) fn set_id(packet: &mut [u8], id: u32) {
    if let Some(place) = packet.get_mut(ID) {
        place.copy_from_slice(&id.to_be_bytes());
    }
}

/// Everything that is measured was cut to [`MAX_PACKET`] before, so it always fits.
fn length_of(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend(value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend(value.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let bytes = bytes.get(..MAX_PACKET).unwrap_or(bytes);
    put_u32(out, length_of(bytes.len()));
    out.extend_from_slice(bytes);
}

fn put_attributes(out: &mut Vec<u8>, attributes: &Attributes) {
    let mut flags = 0;
    if attributes.size.is_some() {
        flags |= attr::SIZE;
    }
    if attributes.owner.is_some() {
        flags |= attr::UIDGID;
    }
    if attributes.mode.is_some() {
        flags |= attr::PERMISSIONS;
    }
    if attributes.times.is_some() {
        flags |= attr::ACMODTIME;
    }
    put_u32(out, flags);
    if let Some(size) = attributes.size {
        put_u64(out, size);
    }
    if let Some((user, group)) = attributes.owner {
        put_u32(out, user);
        put_u32(out, group);
    }
    if let Some(mode) = attributes.mode {
        put_u32(out, mode);
    }
    if let Some((used, modified)) = attributes.times {
        put_u32(out, used);
        put_u32(out, modified);
    }
}
