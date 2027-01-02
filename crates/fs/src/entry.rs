//! What is known of a file, a folder or a disk without reading any contents.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What a name in a folder is. Nothing is followed to find out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// An ordinary file. On Windows also one whose contents the system brings from elsewhere when
    /// it is read (a file OneDrive keeps in the cloud, a deduplicated file): it is a file under its
    /// own name, and leads nowhere else.
    File,
    /// A folder.
    Folder,
    /// A name that stands for another one: a symbolic link, on Windows also a junction.
    Link,
    /// A pipe, a socket, a device…
    Other,
}

/// A name in a folder, as [`crate::Folder::look`] finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// What it is.
    pub kind: EntryKind,
    /// Which version of it is there.
    pub signature: Signature,
    /// How many names (hard links) the file has. 1 is usual; what it is for a folder depends on
    /// the file system.
    pub links: u64,
}

/// What people other than the user can do with a file ([`crate::Folder::others`]). Those who administer
/// the computer are not counted; they can do everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Others {
    /// Nothing.
    Nothing,
    /// Read it.
    Read,
    /// Change it, or give themselves that right. What it says may be theirs.
    Write,
}

/// Which file or folder it is, whatever it is called: the disk and the number the disk gives it.
///
/// Two names with the same identity are the same file **while it exists**; a number is given away
/// again after a file is deleted. On FAT and exFAT, and through some network servers, the number is
/// made up from where the entry lies, and changes when the file is renamed or the disk is mounted
/// again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId {
    pub(crate) volume: u64,
    pub(crate) file: u128,
}

/// What identifies one version of a file without reading it: which file it is, its size, and when
/// its contents and its entry changed. A file replaced by [`crate::Folder::write`] is another file;
/// one changed in place has another time.
///
/// A change within the same tick of the disk's clock can leave it as it was: FAT counts the time in
/// steps of two seconds, others in steps of a few milliseconds. So a file changed less than two
/// seconds ago is read again rather than trusted. Comparable only with others from the same disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature {
    pub(crate) id: FileId,
    pub(crate) len: u64,
    /// Nanoseconds since 1970.
    pub(crate) modified: i128,
    /// Nanoseconds since 1970: `ctime`, on Windows the "change time" (FAT has none there).
    pub(crate) changed: i128,
}

impl Signature {
    /// Which file this is a version of.
    pub fn id(&self) -> FileId {
        self.id
    }

    /// The size in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the file is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether this is the same version of the contents, as far as can be told without reading
    /// them: the same file, as long, and changed at the same time. Unlike `==`, it is that also after
    /// somebody changed who may open it, or gave it another name.
    ///
    /// Of a folder it is whether the same names are in it, where the disk keeps when they changed
    /// (FAT does not).
    pub fn same_contents(&self, other: &Self) -> bool {
        self.id == other.id && self.len == other.len && self.modified == other.modified
    }

    /// When the contents changed last; `None` for a time before 1970.
    pub fn modified(&self) -> Option<SystemTime> {
        let nanos = u128::try_from(self.modified).ok()?;
        let seconds = u64::try_from(nanos / 1_000_000_000).ok()?;
        let rest = u32::try_from(nanos % 1_000_000_000).ok()?;
        UNIX_EPOCH.checked_add(Duration::new(seconds, rest))
    }
}

/// The disk a folder is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    /// Where the disk is.
    pub kind: VolumeKind,
    /// Whether it keeps who may open a file.
    pub rights: Rights,
    /// Whether nothing can be written to it.
    pub read_only: bool,
}

/// Where a disk is, as far as the system says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VolumeKind {
    /// In this computer, or plugged into it.
    Local,
    /// A share of an NFS server.
    Nfs,
    /// A share of Windows or Samba.
    Smb,
    /// A file system made by a program (Linux: sshfs, rclone, gvfs, ntfs-3g…). It may be local or
    /// not; it is treated as not.
    Fuse,
    /// Another network or cluster file system, by name.
    Network(&'static str),
    /// The system did not say; treated as not local.
    Unknown,
}

impl VolumeKind {
    /// Whether everything that changes it goes through this computer. If not: changes made
    /// elsewhere are not reported, memory shared through a file (SQLite's `-shm`) is not shared
    /// with other computers, and locks and atomic steps are as good as the server makes them.
    pub fn is_local(self) -> bool {
        matches!(self, Self::Local)
    }
}

/// Whether a disk keeps who may open a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rights {
    /// It does.
    Kept,
    /// It does not (FAT, exFAT; on macOS also a disk set to "ignore ownership", as external ones
    /// usually are): everybody who can reach the disk can read everything on it.
    NotKept,
    /// Somebody else decides: the server of a share, or the program that makes the file system.
    Unsure,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(modified: i128) -> Signature {
        Signature {
            id: FileId { volume: 1, file: 2 },
            len: 3,
            modified,
            changed: modified,
        }
    }

    #[test]
    fn times_are_read_back_to_the_nanosecond() {
        assert_eq!(at(0).modified(), Some(UNIX_EPOCH));
        assert_eq!(
            at(1_700_000_000_123_456_789).modified(),
            UNIX_EPOCH.checked_add(Duration::new(1_700_000_000, 123_456_789))
        );
        assert_eq!(at(-1).modified(), None);
        assert_eq!(at(i128::MAX).modified(), None);
    }

    #[test]
    fn only_a_local_disk_is_local() {
        assert!(VolumeKind::Local.is_local());
        for other in [
            VolumeKind::Nfs,
            VolumeKind::Smb,
            VolumeKind::Fuse,
            VolumeKind::Network("9p"),
            VolumeKind::Unknown,
        ] {
            assert!(!other.is_local(), "{other:?}");
        }
    }
}
