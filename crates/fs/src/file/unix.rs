//! Folders and files on Linux and macOS: everything by `openat` and its relatives, one name at a
//! time, with `O_NOFOLLOW`.
//!
//! Files are opened `O_NONBLOCK`, so a pipe put in a file's place cannot make us wait, and checked
//! to be ordinary files on the descriptor itself. A call that a signal interrupts (on FUSE and some
//! network disks) is made again.

use std::fs::File;
use std::io;
use std::ops::ControlFlow;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{
    Access, AtFlags, CWD, FileType, Mode, OFlags, Stat, StatVfsMountFlags, accessat, fchmod, fstat,
    fstatvfs, mkdirat, openat, stat, statat, unlinkat,
};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::geteuid;

use super::{Doing, Links, read_to_end};
use crate::Privacy;
use crate::entry::{Entry, EntryKind, FileId, Signature};
use crate::error::FsError;
use crate::name::{FileName, RawName};
use crate::{trust, volume};

/// For a file that is read, or whose lock is taken.
const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);
/// For a folder.
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// What opening a socket, or a device that nothing drives, is refused with: the disk is there, and
/// what has the name is no file. The same numbers can also mean that the disk is gone, so whoever
/// gets one looks at the name.
const NOT_TO_BE_OPENED: [Errno; 4] = [Errno::NXIO, Errno::NODEV, Errno::NOTSUP, Errno::OPNOTSUPP];

/// An open folder.
#[derive(Debug)]
pub(crate) struct Dir {
    fd: OwnedFd,
}

impl Dir {
    /// Opens the folder at a path.
    pub(crate) fn open(path: &Path, links: Links) -> Result<Self, FsError> {
        let flags = match links {
            Links::Followed => DIR_FLAGS,
            Links::Refused => DIR_FLAGS | OFlags::NOFOLLOW,
        };
        let fd = retry_on_intr(|| openat(CWD, path, flags, Mode::empty())).map_err(from_errno)?;
        Ok(Self { fd })
    }

    /// The same open folder, to keep.
    pub(crate) fn try_clone(&self) -> Result<Self, FsError> {
        let fd = self.fd.try_clone().map_err(from_io)?;
        Ok(Self { fd })
    }

    /// Opens, and with `O_CREAT` makes, what is called `name`.
    fn open_entry(&self, name: &FileName, flags: OFlags, mode: Mode) -> Result<OwnedFd, FsError> {
        let errno = match retry_on_intr(|| openat(&self.fd, name.as_os_str(), flags, mode)) {
            Ok(fd) => return Ok(fd),
            Err(errno) => errno,
        };
        if NOT_TO_BE_OPENED.contains(&errno)
            && let Some(found) = self.look(name)?
            && found.kind == EntryKind::Other
        {
            return Err(FsError::NotAFile);
        }
        Err(from_errno(errno))
    }

    /// Opens the folder `name` in this one.
    pub(crate) fn sub(&self, name: &FileName) -> Result<Self, FsError> {
        let flags = DIR_FLAGS | OFlags::NOFOLLOW;
        match self.open_entry(name, flags, Mode::empty()) {
            Ok(fd) => Ok(Self { fd }),
            // A link is "not a folder" to Linux and "a loop" to macOS.
            Err(FsError::NotAFolder | FsError::NotAFile) => match self.look(name)? {
                Some(entry) if entry.kind == EntryKind::Link => Err(FsError::Link),
                _ => Err(FsError::NotAFolder),
            },
            Err(error) => Err(error),
        }
    }

    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub(crate) fn stat(&self) -> Result<Stat, FsError> {
        retry_on_intr(|| fstat(&self.fd)).map_err(from_errno)
    }

    /// Which folder this is.
    pub(crate) fn id(&self) -> Result<FileId, FsError> {
        Ok(file_id(&self.stat()?))
    }

    /// Which version of this folder is there.
    pub(crate) fn signature(&self) -> Result<Signature, FsError> {
        Ok(signature(&self.stat()?))
    }

    /// `fstatat` of a name, a link itself and not what it points to.
    pub(crate) fn stat_at(&self, name: &FileName) -> Result<Option<Stat>, FsError> {
        let found = retry_on_intr(|| statat(&self.fd, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW));
        match found {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(errno) => Err(from_errno(errno)),
        }
    }

    /// What `name` is. The file is **not opened**: closing it again would drop every POSIX lock this
    /// process holds on it, SQLite's included.
    pub(crate) fn look(&self, name: &FileName) -> Result<Option<Entry>, FsError> {
        Ok(self.stat_at(name)?.as_ref().map(entry))
    }

    /// Reads the ordinary file `name`; `None` when there is none.
    pub(crate) fn read(
        &self,
        name: &FileName,
        max: u64,
    ) -> Result<Option<(Vec<u8>, Signature)>, FsError> {
        let file = match self.open_to_read(name) {
            Ok(file) => file,
            Err(FsError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let found = entry_of(&file)?;
        if found.kind != EntryKind::File {
            return Err(FsError::NotAFile);
        }
        let bytes = read_to_end(&file, found.signature.len, max)?;
        Ok(Some((bytes, found.signature)))
    }

    /// Opens `name` to read it, or what belongs to it; whatever it is, but not through a link.
    pub(crate) fn open_to_read(&self, name: &FileName) -> Result<File, FsError> {
        let flags = FILE_FLAGS | OFlags::RDONLY;
        self.open_entry(name, flags, Mode::empty()).map(File::from)
    }

    /// Makes the file `name` to write to. It is never one that is there already, nor one a link
    /// there points to (`O_EXCL`).
    pub(crate) fn create(&self, name: &FileName, privacy: Privacy) -> Result<File, FsError> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | FILE_FLAGS;
        let mode = match privacy {
            Privacy::Private => Mode::from_raw_mode(0o600),
            // The umask takes away what the user does not share.
            Privacy::AsTheFolder => Mode::from_raw_mode(0o666),
        };
        let fd = self.open_entry(name, flags, mode)?;
        if privacy == Privacy::Private {
            // A umask may have taken the user's own rights away too. Only then: a FAT disk takes
            // no change of the mode, and gives the user these rights anyway.
            let stat = retry_on_intr(|| fstat(&fd)).map_err(from_errno)?;
            if stat.st_mode & 0o600 != 0o600 {
                retry_on_intr(|| fchmod(&fd, Mode::from_raw_mode(0o600))).map_err(from_errno)?;
            }
        }
        Ok(File::from(fd))
    }

    /// Opens the lock file `name`, made private to the user if it is missing.
    pub(crate) fn open_lock(&self, name: &FileName) -> Result<File, FsError> {
        let flags = OFlags::RDWR | OFlags::CREATE | FILE_FLAGS;
        let mode = Mode::from_raw_mode(0o600);
        let fd = self.open_entry(name, flags, mode)?;
        // A folder that is not ours alone can have given it an access list (macOS), which counts
        // more than the mode. Somebody else's file is not ours to change.
        let stat = retry_on_intr(|| fstat(&fd)).map_err(from_errno)?;
        if stat.st_uid == geteuid().as_raw() {
            trust::clear_list(fd.as_fd())?;
        }
        Ok(File::from(fd))
    }

    /// Makes the folder `name`.
    pub(crate) fn make(&self, name: &FileName, privacy: Privacy) -> Result<(), FsError> {
        let mode = match privacy {
            Privacy::Private => Mode::from_raw_mode(0o700),
            Privacy::AsTheFolder => Mode::from_raw_mode(0o777),
        };
        retry_on_intr(|| mkdirat(&self.fd, name.as_os_str(), mode)).map_err(from_errno)?;
        if privacy == Privacy::Private {
            // On macOS a folder can get an access list from the one above it, which counts more
            // than the mode. The folder is empty and ours: nobody can have put anything in it
            // that matters before the list is gone.
            trust::clear_list(self.sub(name)?.fd())?;
        }
        Ok(())
    }

    /// Calls `each` for every name, in the order the folder gives them, until it says to stop.
    /// Nothing is kept, so a folder of any size costs no memory.
    pub(crate) fn each(
        &self,
        each: &mut dyn FnMut(RawName<'_>) -> ControlFlow<()>,
    ) -> Result<(), FsError> {
        // Reads through a descriptor of its own, so two readers do not take each other's names.
        for item in rustix::fs::Dir::read_from(&self.fd).map_err(from_errno)? {
            let item = item.map_err(from_errno)?;
            let name = item.file_name().to_bytes();
            if name != b"." && name != b".." && each(RawName(name)).is_break() {
                break;
            }
        }
        Ok(())
    }

    /// Removes `name`, which is not a folder; a link itself, not what it points to.
    pub(crate) fn unlink(&self, name: &FileName) -> Result<(), FsError> {
        match retry_on_intr(|| unlinkat(&self.fd, name.as_os_str(), AtFlags::empty())) {
            Ok(()) => Ok(()),
            // POSIX lets a system refuse a folder with EPERM, which macOS does.
            Err(errno @ (Errno::PERM | Errno::ISDIR)) => match self.look(name)? {
                Some(entry) if entry.kind == EntryKind::Folder => Err(FsError::NotAFile),
                _ => Err(from_errno(errno)),
            },
            Err(errno) => Err(from_errno(errno)),
        }
    }

    /// Removes the empty folder `name`.
    pub(crate) fn unlink_folder(&self, name: &FileName) -> Result<(), FsError> {
        retry_on_intr(|| unlinkat(&self.fd, name.as_os_str(), AtFlags::REMOVEDIR))
            .map_err(from_errno)
    }

    /// Whether the user may make files here, as far as the system says before it is tried.
    pub(crate) fn is_writable(&self) -> Result<bool, FsError> {
        let mount = retry_on_intr(|| fstatvfs(&self.fd)).map_err(from_errno)?;
        if mount.f_flag.contains(StatVfsMountFlags::RDONLY) {
            return Ok(false);
        }
        let access = Access::WRITE_OK | Access::EXEC_OK;
        match retry_on_intr(|| accessat(&self.fd, ".", access, AtFlags::empty())) {
            Ok(()) => Ok(true),
            Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => Ok(false),
            Err(errno) => Err(from_errno(errno)),
        }
    }
}

/// What an open file is.
pub(crate) fn entry_of(file: &File) -> Result<Entry, FsError> {
    Ok(entry(&retry_on_intr(|| fstat(file)).map_err(from_errno)?))
}

/// Opens the file at a path to read it, through any links; `None` when there is none.
pub(crate) fn open_file(path: &Path) -> Result<Option<File>, FsError> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    match retry_on_intr(|| openat(CWD, path, flags, Mode::empty())) {
        Ok(fd) => Ok(Some(File::from(fd))),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) if NOT_TO_BE_OPENED.contains(&errno) => {
            let found = retry_on_intr(|| stat(path)).map_err(from_errno)?;
            Err(match entry(&found).kind {
                EntryKind::Other => FsError::NotAFile,
                _ => from_errno(errno),
            })
        }
        Err(errno) => Err(from_errno(errno)),
    }
}

/// Nothing passes by itself here: no other program can keep a file from being opened, renamed or
/// removed.
pub(crate) fn passes(_error: &FsError, _doing: Doing) -> bool {
    false
}

fn entry(stat: &Stat) -> Entry {
    let kind = match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => EntryKind::File,
        FileType::Directory => EntryKind::Folder,
        FileType::Symlink => EntryKind::Link,
        _ => EntryKind::Other,
    };
    Entry {
        kind,
        signature: signature(stat),
        links: links(stat),
    }
}

/// `st_nlink`, which has another width on each system and processor.
#[allow(clippy::useless_conversion)]
fn links(stat: &Stat) -> u64 {
    u64::from(stat.st_nlink)
}

/// The disk and the inode. `st_dev` is signed on macOS and unsigned on Linux; only whether two are
/// equal matters, so its bits are taken.
#[allow(clippy::unnecessary_cast)]
fn file_id(stat: &Stat) -> FileId {
    FileId {
        volume: stat.st_dev as u64,
        file: u128::from(stat.st_ino),
    }
}

fn signature(stat: &Stat) -> Signature {
    Signature {
        id: file_id(stat),
        len: u64::try_from(stat.st_size).unwrap_or(0),
        modified: nanos(i128::from(stat.st_mtime), i128::from(stat.st_mtime_nsec)),
        changed: nanos(i128::from(stat.st_ctime), i128::from(stat.st_ctime_nsec)),
    }
}

fn nanos(seconds: i128, nanos: i128) -> i128 {
    seconds * 1_000_000_000 + nanos
}

/// The system's error, in our words.
pub(crate) fn from_errno(errno: Errno) -> FsError {
    match errno {
        Errno::NOENT => FsError::NotFound,
        Errno::EXIST => FsError::AlreadyExists,
        // `O_NOFOLLOW` on a link. (Also a path through too many links.)
        Errno::LOOP => FsError::Link,
        Errno::ISDIR => FsError::NotAFile,
        Errno::NOTDIR => FsError::NotAFolder,
        Errno::NOTEMPTY => FsError::NotEmpty,
        Errno::ACCESS | Errno::PERM => FsError::Denied(errno.into()),
        Errno::ROFS => FsError::ReadOnly(errno.into()),
        // The disk failed, or the server of a network disk went away.
        Errno::IO
        | Errno::STALE
        | Errno::NOTCONN
        | Errno::HOSTDOWN
        | Errno::HOSTUNREACH
        | Errno::TIMEDOUT
        | Errno::NETDOWN
        | Errno::NETUNREACH
        | Errno::CONNRESET
        | Errno::CONNABORTED
        | Errno::NODEV
        | Errno::NXIO
        | Errno::SHUTDOWN => FsError::Unreachable(errno.into()),
        errno if volume::ALSO_UNREACHABLE.contains(&errno) => FsError::Unreachable(errno.into()),
        errno => FsError::Io(errno.into()),
    }
}

/// [`from_errno`] for an error of the standard library.
pub(crate) fn from_io(error: io::Error) -> FsError {
    match error.raw_os_error() {
        Some(code) => from_errno(Errno::from_raw_os_error(code)),
        None => FsError::Io(error),
    }
}
