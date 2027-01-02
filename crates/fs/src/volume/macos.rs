//! `fstatfs`: whether the disk is in this computer (`MNT_LOCAL`), what it is (`f_fstypename`), and
//! whether it keeps owners (`MNT_IGNORE_OWNERSHIP`, `mount(8)` "noowners").

use rustix::fs::{StatVfsMountFlags, fstatfs, fstatvfs};
use rustix::io::Errno;

use crate::entry::{Rights, Volume, VolumeKind};
use crate::error::FsError;
use crate::file::{Dir, from_io};

/// Errors that mean the disk is out of reach and that only macOS has: none.
pub(crate) const ALSO_UNREACHABLE: &[Errno] = &[];

/// Whether a private folder is refused on a disk that does not keep rights: on a disk mounted
/// "noowners" every user of the Mac is shown as the owner of every file.
pub(crate) const PRIVATE_NEEDS_RIGHTS: bool = true;

/// Whether the rights a server or a program shows for its files are checked. The mode a mount shows is what this
/// Mac goes by.
pub(crate) const RIGHTS_OF_SERVERS_COUNT: bool = true;

/// The disk of a folder.
pub(crate) fn volume(dir: &Dir) -> Result<Volume, FsError> {
    let disk = fstatfs(dir.fd()).map_err(|errno| from_io(errno.into()))?;
    let mount = fstatvfs(dir.fd()).map_err(|errno| from_io(errno.into()))?;
    let name: String = disk
        .f_fstypename
        .iter()
        .take_while(|&&byte| byte != 0)
        // File-system names are ASCII; `c_char` is signed on both processors of a Mac.
        .map(|&byte| char::from(byte.cast_unsigned()))
        .collect();
    let (kind, rights) = classify(
        &name,
        disk.f_flags & libc::MNT_LOCAL.cast_unsigned() != 0,
        disk.f_flags & libc::MNT_IGNORE_OWNERSHIP.cast_unsigned() != 0,
    );
    Ok(Volume {
        kind,
        rights,
        read_only: mount.f_flag.contains(StatVfsMountFlags::RDONLY),
    })
}

fn classify(name: &str, local: bool, ignores_owners: bool) -> (VolumeKind, Rights) {
    let kind = match name {
        "nfs" => VolumeKind::Nfs,
        "smbfs" => VolumeKind::Smb,
        "afpfs" => VolumeKind::Network("AFP"),
        "webdav" => VolumeKind::Network("WebDAV"),
        "ftp" => VolumeKind::Network("FTP"),
        // macFUSE and FUSE-T, which may call themselves local.
        name if name.contains("fuse") => VolumeKind::Fuse,
        _ if local => VolumeKind::Local,
        _ => VolumeKind::Network("network"),
    };
    let rights = match (name, kind) {
        _ if ignores_owners => Rights::NotKept,
        ("msdos" | "exfat", _) => Rights::NotKept,
        (_, VolumeKind::Local | VolumeKind::Nfs) => Rights::Kept,
        _ => Rights::Unsure,
    };
    (kind, rights)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disks_are_known_by_name_and_flags() {
        assert_eq!(
            classify("apfs", true, false),
            (VolumeKind::Local, Rights::Kept)
        );
        assert_eq!(
            classify("apfs", true, true),
            (VolumeKind::Local, Rights::NotKept)
        );
        assert_eq!(
            classify("exfat", true, false),
            (VolumeKind::Local, Rights::NotKept)
        );
        assert_eq!(
            classify("smbfs", false, false),
            (VolumeKind::Smb, Rights::Unsure)
        );
        assert_eq!(
            classify("macfuse", true, false),
            (VolumeKind::Fuse, Rights::Unsure)
        );
        assert!(!classify("unheard-of", false, false).0.is_local());
    }
}
