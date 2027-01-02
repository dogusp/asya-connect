//! Folders and files on Windows: everything by `NtCreateFile` with the open folder and one name.
//!
//! - To **use** a file or folder it is opened with `OBJ_DONT_REPARSE`: a symbolic link or a
//!   junction stops the call. What the system itself resolves without leaving the name (OneDrive's
//!   files, deduplicated ones) is opened as usual.
//! - To **look at, rename or remove** an entry it is opened with `FILE_OPEN_REPARSE_POINT`: the
//!   entry itself, whatever it is.
//! - Everything is opened sharing it with everybody, so we never keep another program from it.

use std::fs::{File, OpenOptions};
use std::io;
use std::ops::ControlFlow;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, BorrowedHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ADAP_HDW_ERR, ERROR_ALREADY_EXISTS, ERROR_BAD_NET_NAME,
    ERROR_BAD_NET_RESP, ERROR_BAD_NETPATH, ERROR_CANT_ACCESS_FILE, ERROR_CANT_RESOLVE_FILENAME,
    ERROR_CONNECTION_ABORTED, ERROR_CONNECTION_REFUSED, ERROR_DELETE_PENDING, ERROR_DEV_NOT_EXIST,
    ERROR_DEVICE_NOT_CONNECTED, ERROR_DIR_NOT_EMPTY, ERROR_DIRECTORY, ERROR_FILE_EXISTS,
    ERROR_FILE_NOT_FOUND, ERROR_GRACEFUL_DISCONNECT, ERROR_HOST_UNREACHABLE, ERROR_IO_DEVICE,
    ERROR_LOCK_VIOLATION, ERROR_NETNAME_DELETED, ERROR_NETWORK_BUSY, ERROR_NETWORK_UNREACHABLE,
    ERROR_NO_NET_OR_BAD_PATH, ERROR_NO_NETWORK, ERROR_NO_SUCH_DEVICE, ERROR_NOT_READY,
    ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD, ERROR_REM_NOT_LIST, ERROR_SEM_TIMEOUT,
    ERROR_SHARING_VIOLATION, ERROR_STOPPED_ON_SYMLINK, ERROR_UNEXP_NET_ERR, ERROR_USER_MAPPED_FILE,
    ERROR_VC_DISCONNECTED, ERROR_WRITE_PROTECT, GENERIC_READ, GENERIC_WRITE, OBJ_CASE_INSENSITIVE,
    OBJ_DONT_REPARSE, STATUS_DELETE_PENDING, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_IO_REPARSE_TAG_NOT_HANDLED, STATUS_NOT_A_DIRECTORY, STATUS_REPARSE_POINT_ENCOUNTERED,
    STATUS_STOPPED_ON_SYMLINK,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_TRAVERSE, SECURITY_IDENTIFICATION, SYNCHRONIZE,
};
use windows_sys::Win32::System::SystemServices::{FILE_READ_ONLY_VOLUME, IO_REPARSE_TAG_AF_UNIX};

use super::{Doing, Links, read_to_end};
use crate::Privacy;
use crate::entry::{Entry, EntryKind, FileId, Signature};
use crate::error::FsError;
use crate::name::{FileName, RawName};
use crate::raw::{self, Descriptor, How, NtStatus, code_of};
use crate::rights;

/// What a handle of a folder may do. Nothing that changes it: that is asked for when needed.
const DIR_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
/// What it takes to look at an entry. With this alone no other program's sharing is in the way.
const LOOK_ACCESS: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
/// The bit of a reparse tag that says "this name stands for another one"
/// (`IsReparseTagNameSurrogate`).
const NAME_SURROGATE: u32 = 0x2000_0000;
/// Pipes and devices that the Windows Subsystem for Linux makes (`IO_REPARSE_TAG_LX_FIFO`, `_CHR`,
/// `_BLK`).
const LX_FIRST: u32 = 0x8000_0024;
const LX_LAST: u32 = 0x8000_0026;
/// How much of a folder's listing is asked for at a time, in units of 8 bytes: 64 KiB, the most
/// SMB gives at once.
const LISTING: usize = 8 * 1024;
/// 1970 in the time of Windows, which counts 100 nanoseconds since 1601.
const UNIX_EPOCH: i128 = 116_444_736_000_000_000;

/// An open folder.
#[derive(Debug)]
pub(crate) struct Dir {
    handle: OwnedHandle,
}

impl Dir {
    /// Opens the folder at a path.
    pub(crate) fn open(path: &Path, links: Links) -> Result<Self, FsError> {
        let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
        if links == Links::Refused {
            flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        }
        // The standard library takes paths of any length.
        let file = OpenOptions::new()
            .access_mode(DIR_ACCESS)
            .share_mode(raw::SHARE_ALL)
            .custom_flags(flags)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(path)
            .map_err(from_io)?;
        match entry_of(&file)?.kind {
            EntryKind::Folder => Ok(Self {
                handle: file.into(),
            }),
            EntryKind::Link => Err(FsError::Link),
            _ => Err(FsError::NotAFolder),
        }
    }

    /// The same open folder, to keep.
    pub(crate) fn try_clone(&self) -> Result<Self, FsError> {
        let handle = self.handle.try_clone().map_err(from_io)?;
        Ok(Self { handle })
    }

    /// Opens the folder `name` in this one.
    pub(crate) fn sub(&self, name: &FileName) -> Result<Self, FsError> {
        self.use_entry(name, DIR_ACCESS, FILE_OPEN, FILE_DIRECTORY_FILE, None)
            .map(|handle| Self { handle })
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }

    /// Which folder this is.
    pub(crate) fn id(&self) -> Result<FileId, FsError> {
        Ok(self.signature()?.id)
    }

    /// Which version of this folder is there.
    pub(crate) fn signature(&self) -> Result<Signature, FsError> {
        Ok(entry_of_handle(self.handle())?.signature)
    }

    /// Opens or makes what `name` stands for, but not through a link.
    fn use_entry(
        &self,
        name: &FileName,
        access: u32,
        disposition: u32,
        options: u32,
        security: Option<&Descriptor>,
    ) -> Result<OwnedHandle, FsError> {
        let how = How {
            access,
            disposition,
            options: options | FILE_SYNCHRONOUS_IO_NONALERT,
            attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            security,
        };
        match raw::open_at(self.handle(), &raw::wide(name.as_os_str()), &how) {
            Ok(handle) => Ok(handle),
            Err(NtStatus(
                STATUS_REPARSE_POINT_ENCOUNTERED
                | STATUS_STOPPED_ON_SYMLINK
                | STATUS_IO_REPARSE_TAG_NOT_HANDLED,
            )) => Err(match self.look(name)? {
                Some(entry) if entry.kind == EntryKind::Link => FsError::Link,
                _ if options & FILE_DIRECTORY_FILE != 0 => FsError::NotAFolder,
                _ => FsError::NotAFile,
            }),
            Err(status) => Err(from_status(status)),
        }
    }

    /// Opens the entry `name` itself, a link too.
    pub(crate) fn entry(&self, name: &FileName, access: u32) -> Result<OwnedHandle, FsError> {
        let how = How {
            access: access | LOOK_ACCESS,
            disposition: FILE_OPEN,
            options: FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            attributes: OBJ_CASE_INSENSITIVE,
            security: None,
        };
        raw::open_at(self.handle(), &raw::wide(name.as_os_str()), &how).map_err(from_status)
    }

    /// What `name` is.
    pub(crate) fn look(&self, name: &FileName) -> Result<Option<Entry>, FsError> {
        match self.entry(name, 0) {
            Ok(handle) => entry_of_handle(handle.as_handle()).map(Some),
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Opens the ordinary file `name` to read it; `None` when there is none.
    pub(crate) fn open_to_read(&self, name: &FileName) -> Result<Option<(File, Entry)>, FsError> {
        let access = GENERIC_READ | SYNCHRONIZE;
        let file = match self.use_entry(name, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE, None) {
            Ok(handle) => File::from(handle),
            Err(FsError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let found = entry_of(&file)?;
        if found.kind != EntryKind::File {
            return Err(FsError::NotAFile);
        }
        Ok(Some((file, found)))
    }

    /// Reads the ordinary file `name`; `None` when there is none.
    pub(crate) fn read(
        &self,
        name: &FileName,
        max: u64,
    ) -> Result<Option<(Vec<u8>, Signature)>, FsError> {
        let Some((file, found)) = self.open_to_read(name)? else {
            return Ok(None);
        };
        let bytes = read_to_end(&file, found.signature.len, max)?;
        Ok(Some((bytes, found.signature)))
    }

    /// Makes the file `name` to write to; never one that is there already. A private one has its own
    /// access list from the moment it exists.
    pub(crate) fn create(&self, name: &FileName, privacy: Privacy) -> Result<File, FsError> {
        let access = GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let security = match privacy {
            Privacy::Private => Some(rights::private_list(EntryKind::File)?),
            Privacy::AsTheFolder => None,
        };
        // An existing link is a name that is taken, as anything else is.
        let options = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
        self.use_entry(name, access, FILE_CREATE, options, security.as_ref())
            .map(File::from)
    }

    /// Opens the lock file `name`, made private to the user if it is missing.
    pub(crate) fn open_lock(&self, name: &FileName) -> Result<File, FsError> {
        let access = GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE;
        let security = rights::private_list(EntryKind::File)?;
        let options = FILE_NON_DIRECTORY_FILE;
        self.use_entry(name, access, FILE_OPEN_IF, options, Some(&security))
            .map(File::from)
    }

    /// Makes the folder `name`.
    pub(crate) fn make(&self, name: &FileName, privacy: Privacy) -> Result<(), FsError> {
        let security = match privacy {
            Privacy::Private => Some(rights::private_list(EntryKind::Folder)?),
            Privacy::AsTheFolder => None,
        };
        let options = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
        self.use_entry(name, LOOK_ACCESS, FILE_CREATE, options, security.as_ref())
            .map(drop)
    }

    /// Opens this folder once more, with a handle of its own.
    fn again(&self, access: u32) -> Result<OwnedHandle, FsError> {
        let how = How {
            access,
            disposition: FILE_OPEN,
            options: FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            attributes: OBJ_CASE_INSENSITIVE,
            security: None,
        };
        raw::open_at(self.handle(), &[], &how).map_err(from_status)
    }

    /// Calls `each` for every name, in the order the folder gives them, until it says to stop.
    /// Only one part of the listing is kept at a time.
    pub(crate) fn each(
        &self,
        each: &mut dyn FnMut(RawName<'_>) -> ControlFlow<()>,
    ) -> Result<(), FsError> {
        // A handle remembers how far its listing is, so each listing has its own.
        let folder = self.again(DIR_ACCESS)?;
        let mut buffer = vec![0_u64; LISTING];
        while raw::list(folder.as_handle(), &mut buffer).map_err(from_io)? {
            let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
            for name in names_in(&bytes) {
                let name = name?;
                if each(RawName(&name)).is_break() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Removes `name`, which is not a folder; a link itself, not what it points to.
    pub(crate) fn unlink(&self, name: &FileName) -> Result<(), FsError> {
        let handle = self.entry(name, DELETE)?;
        if entry_of_handle(handle.as_handle())?.kind == EntryKind::Folder {
            return Err(FsError::NotAFile);
        }
        raw::delete(handle.as_handle()).map_err(from_status)
    }

    /// Removes the empty folder `name`.
    pub(crate) fn unlink_folder(&self, name: &FileName) -> Result<(), FsError> {
        let handle = self.entry(name, DELETE)?;
        if entry_of_handle(handle.as_handle())?.kind != EntryKind::Folder {
            return Err(FsError::NotAFolder);
        }
        raw::delete(handle.as_handle()).map_err(from_status)
    }

    /// Whether the user may make files here: asked by opening the folder with that right.
    pub(crate) fn is_writable(&self) -> Result<bool, FsError> {
        // Some servers do not say; then opening it does.
        if raw::volume_flags(self.handle()).is_ok_and(|flags| flags & FILE_READ_ONLY_VOLUME != 0) {
            return Ok(false);
        }
        match self.again(FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | SYNCHRONIZE) {
            Ok(_) => Ok(true),
            Err(FsError::Denied(_) | FsError::ReadOnly(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// The names in one part of a listing: `FILE_FULL_DIR_INFO`, one after the other, each saying how far
/// it is to the next. Read as plain bytes, so a part that is not what it should be is an error and
/// not a read outside of it.
fn names_in(bytes: &[u8]) -> impl Iterator<Item = Result<Vec<u16>, FsError>> + '_ {
    /// Where the fields are: `NextEntryOffset`, `FileNameLength` (in bytes), `FileName`.
    const NEXT: usize = 0;
    const LENGTH: usize = 60;
    const NAME: usize = 68;
    let number = move |at: usize| {
        let bytes = bytes.get(at..at.checked_add(4)?)?;
        usize::try_from(u32::from_ne_bytes(bytes.try_into().ok()?)).ok()
    };
    let read = move |at: usize| {
        let next = number(at.checked_add(NEXT)?)?;
        let length = number(at.checked_add(LENGTH)?)?;
        let start = at.checked_add(NAME)?;
        let name = bytes.get(start..start.checked_add(length)?)?;
        let name = name
            .chunks_exact(2)
            .map(|unit| u16::from_ne_bytes([unit[0], unit[1]]))
            .collect::<Vec<_>>();
        let next = match next {
            0 => None,
            next => Some(at.checked_add(next)?),
        };
        Some((name, next))
    };
    let mut at = Some(0);
    std::iter::from_fn(move || {
        let Some((name, next)) = read(at?) else {
            at = None;
            return Some(Err(FsError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "the system's listing of the folder is damaged",
            ))));
        };
        at = next;
        Some(Ok(name))
    })
    .filter(|name| !is_dots(name))
}

/// `.` and `..`, which a listing holds as well.
fn is_dots(name: &Result<Vec<u16>, FsError>) -> bool {
    const DOT: u16 = b'.' as u16;
    matches!(name.as_deref(), Ok([DOT] | [DOT, DOT]))
}

/// What an open file is.
pub(crate) fn entry_of(file: &File) -> Result<Entry, FsError> {
    entry_of_handle(file.as_handle())
}

/// What is open.
pub(crate) fn entry_of_handle(handle: BorrowedHandle<'_>) -> Result<Entry, FsError> {
    if !raw::is_on_disk(handle) {
        // A pipe, a console, a serial port: it has none of what follows.
        return Ok(Entry {
            kind: EntryKind::Other,
            signature: Signature {
                id: FileId { volume: 0, file: 0 },
                len: 0,
                modified: 0,
                changed: 0,
            },
            links: 0,
        });
    }
    let info = raw::by_handle(handle).map_err(from_io)?;
    let times = raw::basic(handle).map_err(from_io)?;
    let attributes = info.dwFileAttributes;
    let tag = if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        0
    } else {
        raw::reparse_tag(handle).map_err(from_io)?
    };
    // The 128-bit number where there is one: on ReFS the 64-bit one is not unique.
    let id = match raw::id_info(handle) {
        Ok(id) => FileId {
            volume: id.VolumeSerialNumber,
            file: u128::from_ne_bytes(id.FileId.Identifier),
        },
        Err(_) => FileId {
            volume: u64::from(info.dwVolumeSerialNumber),
            file: u128::from(join(info.nFileIndexHigh, info.nFileIndexLow)),
        },
    };
    Ok(Entry {
        kind: kind(attributes, tag),
        signature: Signature {
            id,
            len: join(info.nFileSizeHigh, info.nFileSizeLow),
            modified: unix_nanos(times.LastWriteTime),
            changed: unix_nanos(times.ChangeTime),
        },
        links: u64::from(info.nNumberOfLinks),
    })
}

fn join(high: u32, low: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

fn unix_nanos(ticks: i64) -> i128 {
    (i128::from(ticks) - UNIX_EPOCH) * 100
}

fn kind(attributes: u32, tag: u32) -> EntryKind {
    if tag & NAME_SURROGATE != 0 {
        EntryKind::Link
    } else if attributes & FILE_ATTRIBUTE_DEVICE != 0
        || tag == IO_REPARSE_TAG_AF_UNIX
        || (LX_FIRST..=LX_LAST).contains(&tag)
    {
        EntryKind::Other
    } else if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        EntryKind::Folder
    } else {
        EntryKind::File
    }
}

/// Opens the file at a path to read it, through any links; `None` when there is none.
pub(crate) fn open_file(path: &Path) -> Result<Option<File>, FsError> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(raw::SHARE_ALL)
        // So that a folder is opened too, and can be told from a file the user may not read.
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        // If the path is a pipe, its server cannot act as the user.
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
        .map_err(from_io);
    match file {
        Ok(file) => Ok(Some(file)),
        Err(FsError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Opens the file or folder at a path, which has no links in it, only to ask about it: the user need
/// not be allowed to list a folder above their own.
pub(crate) fn open_to_look(path: &Path) -> Result<File, FsError> {
    let file = OpenOptions::new()
        .access_mode(LOOK_ACCESS)
        .share_mode(raw::SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
        .map_err(from_io)?;
    match entry_of(&file)?.kind {
        EntryKind::Link => Err(FsError::Link),
        _ => Ok(file),
    }
}

/// Virus scanners, search and backup open new files for a moment, and some do not share them. A file
/// that is being removed, or has another program's view mapped, is refused as "access denied".
pub(crate) fn passes(error: &FsError, doing: Doing) -> bool {
    match doing {
        Doing::Reading => matches!(error, FsError::InUse(_)),
        Doing::Changing => matches!(error, FsError::InUse(_) | FsError::Denied(_)),
        Doing::RemovingEmptied => matches!(
            error,
            FsError::InUse(_) | FsError::Denied(_) | FsError::NotEmpty
        ),
    }
}

/// An error of `ntdll`, in our words.
pub(crate) fn from_status(status: NtStatus) -> FsError {
    match status.0 {
        // Win32 calls these two "access denied".
        STATUS_FILE_IS_A_DIRECTORY => FsError::NotAFile,
        STATUS_DELETE_PENDING => FsError::InUse(status.to_io()),
        STATUS_NOT_A_DIRECTORY => FsError::NotAFolder,
        _ => from_io(status.to_io()),
    }
}

/// The system's error, in our words.
pub(crate) fn from_io(error: io::Error) -> FsError {
    let Some(code) = code_of(&error) else {
        return FsError::Io(error);
    };
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => FsError::NotFound,
        ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS => FsError::AlreadyExists,
        ERROR_STOPPED_ON_SYMLINK | ERROR_CANT_RESOLVE_FILENAME => FsError::Link,
        ERROR_CANT_ACCESS_FILE => FsError::NotAFile,
        ERROR_DIRECTORY => FsError::NotAFolder,
        ERROR_DIR_NOT_EMPTY => FsError::NotEmpty,
        ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => FsError::Denied(error),
        ERROR_WRITE_PROTECT => FsError::ReadOnly(error),
        ERROR_SHARING_VIOLATION
        | ERROR_LOCK_VIOLATION
        | ERROR_USER_MAPPED_FILE
        | ERROR_DELETE_PENDING => FsError::InUse(error),
        ERROR_NOT_READY
        | ERROR_REM_NOT_LIST
        | ERROR_BAD_NETPATH
        | ERROR_DEV_NOT_EXIST
        | ERROR_UNEXP_NET_ERR
        | ERROR_NETNAME_DELETED
        | ERROR_BAD_NET_NAME
        | ERROR_SEM_TIMEOUT
        | ERROR_NO_SUCH_DEVICE
        | ERROR_IO_DEVICE
        | ERROR_DEVICE_NOT_CONNECTED
        | ERROR_NO_NET_OR_BAD_PATH
        | ERROR_NO_NETWORK
        | ERROR_CONNECTION_REFUSED
        | ERROR_NETWORK_UNREACHABLE
        | ERROR_HOST_UNREACHABLE
        | ERROR_CONNECTION_ABORTED
        // What an SMB server's answer that got lost is called besides.
        | ERROR_NETWORK_BUSY
        | ERROR_ADAP_HDW_ERR
        | ERROR_BAD_NET_RESP
        | ERROR_VC_DISCONNECTED
        | ERROR_GRACEFUL_DISCONNECT => FsError::Unreachable(error),
        _ => FsError::Io(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One entry of a listing, `next` bytes long in all (0 for the last).
    fn listed(next: u32, name: &str) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_ne_bytes).collect();
        let mut entry = vec![0; 68];
        entry[0..4].copy_from_slice(&next.to_ne_bytes());
        entry[60..64].copy_from_slice(&u32::try_from(name.len()).unwrap().to_ne_bytes());
        entry.extend(name);
        entry.resize(entry.len().max(next as usize), 0);
        entry
    }

    #[test]
    fn a_listing_is_read_without_the_dots() {
        let mut part = listed(72, ".");
        part.extend(listed(72, ".."));
        part.extend(listed(80, "a.txt"));
        part.extend(listed(0, "ünlü"));
        let names: Vec<String> = names_in(&part)
            .map(|name| String::from_utf16(&name.unwrap()).unwrap())
            .collect();
        assert_eq!(names, ["a.txt", "ünlü"]);
    }

    #[test]
    fn a_damaged_listing_is_an_error_and_ends() {
        let mut too_long = listed(0, "a");
        too_long[60..64].copy_from_slice(&u32::MAX.to_ne_bytes());
        for damaged in [
            Vec::new(),
            vec![0; 10],
            too_long,
            listed(4096, "a")[..72].to_vec(),
        ] {
            let names: Vec<_> = names_in(&damaged).collect();
            assert!(names.last().unwrap().is_err());
            assert!(names.len() <= 2);
        }
    }

    #[test]
    fn what_leads_elsewhere_is_a_link_and_a_cloud_file_is_a_file() {
        const SYMLINK: u32 = 0xA000_000C;
        const JUNCTION: u32 = 0xA000_0003;
        const CLOUD: u32 = 0x9000_001A;
        const REPARSE: u32 = FILE_ATTRIBUTE_REPARSE_POINT;
        assert_eq!(kind(REPARSE, SYMLINK), EntryKind::Link);
        assert_eq!(
            kind(REPARSE | FILE_ATTRIBUTE_DIRECTORY, JUNCTION),
            EntryKind::Link
        );
        assert_eq!(kind(REPARSE, CLOUD), EntryKind::File);
        assert_eq!(
            kind(REPARSE | FILE_ATTRIBUTE_DIRECTORY, CLOUD),
            EntryKind::Folder
        );
        assert_eq!(kind(REPARSE, IO_REPARSE_TAG_AF_UNIX), EntryKind::Other);
    }

    /// The numbers as Microsoft lists them: after each of these a change may have been made.
    #[test]
    fn a_server_that_went_away_is_out_of_reach() {
        for code in [
            21, 51, 53, 54, 55, 57, 58, 59, 64, 67, 121, 240, 433, 1117, 1167, 1203, 1222, 1225,
            1226, 1231, 1232, 1236,
        ] {
            let error = from_io(io::Error::from_raw_os_error(code));
            assert!(error.is_unreachable(), "{code}: {error:?}");
        }
        for code in [2, 5, 32, 87, 112] {
            let error = from_io(io::Error::from_raw_os_error(code));
            assert!(!error.is_unreachable(), "{code}: {error:?}");
        }
    }

    #[test]
    fn times_start_in_1970() {
        assert_eq!(unix_nanos(116_444_736_000_000_000), 0);
        assert_eq!(unix_nanos(116_444_736_000_000_001), 100);
    }
}
