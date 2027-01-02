//! `fstatfs`: the kind of file system by its magic number (`linux/magic.h` and the file systems'
//! own sources), and whether its mount is read-only.

use rustix::fs::{StatVfsMountFlags, fstatfs, fstatvfs};
use rustix::io::Errno;

use crate::entry::{Rights, Volume, VolumeKind};
use crate::error::FsError;
use crate::file::{Dir, from_io};

/// Errors that mean the disk is out of reach and that only Linux has.
pub(crate) const ALSO_UNREACHABLE: &[Errno] = &[Errno::REMOTEIO];

/// Whether a private folder is refused on a disk that does not keep rights. Not on Linux: a memory
/// stick there is mounted for one user, in a folder only they can enter, and Asya Connect has always
/// opened a vault on one. What is then not promised is in the crate's documentation.
pub(crate) const PRIVATE_NEEDS_RIGHTS: bool = false;

/// Whether the rights a server or a program shows for its files are checked. The mode a mount shows is what this
/// computer goes by, for NFS as for SMB and FUSE.
pub(crate) const RIGHTS_OF_SERVERS_COUNT: bool = true;

/// The disk of a folder.
pub(crate) fn volume(dir: &Dir) -> Result<Volume, FsError> {
    let disk = fstatfs(dir.fd()).map_err(|errno| from_io(errno.into()))?;
    let mount = fstatvfs(dir.fd()).map_err(|errno| from_io(errno.into()))?;
    // `f_type` is a signed word on some processors; every magic number fits 32 bits.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let (kind, rights) = from_magic(disk.f_type as u32);
    Ok(Volume {
        kind,
        rights,
        read_only: mount.f_flag.contains(StatVfsMountFlags::RDONLY),
    })
}

/// The kind of file system with this magic number. One that is not known to be remote is taken as
/// local.
fn from_magic(magic: u32) -> (VolumeKind, Rights) {
    let network = |name| (VolumeKind::Network(name), Rights::Unsure);
    match magic {
        0x0000_6969 => (VolumeKind::Nfs, Rights::Kept),
        0x0000_517B | 0xFF53_4D42 | 0xFE53_4D42 => (VolumeKind::Smb, Rights::Unsure),
        0x6573_5546 => (VolumeKind::Fuse, Rights::Unsure),
        0x0102_1997 => network("9p"),
        0x00C3_6400 => network("Ceph"),
        0x5346_414F | 0x6B41_4653 => network("AFS"),
        0x7375_7245 => network("Coda"),
        0x0116_1970 => network("GFS2"),
        0x7461_636F => network("OCFS2"),
        0x0BD0_0BD0 => network("Lustre"),
        0x4750_4653 => network("GPFS"),
        0x786F_4256 => network("VirtualBox shared folder"),
        0x2003_0528 => network("OrangeFS"),
        0x0000_564C => network("NCP"),
        // FAT, exFAT.
        0x0000_4D44 | 0x2011_BAB0 => (VolumeKind::Local, Rights::NotKept),
        _ => (VolumeKind::Local, Rights::Kept),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_file_systems_are_known_by_their_magic() {
        assert_eq!(from_magic(0x6969).0, VolumeKind::Nfs);
        assert_eq!(from_magic(0xFF53_4D42).0, VolumeKind::Smb);
        assert_eq!(from_magic(0xFE53_4D42).0, VolumeKind::Smb);
        assert_eq!(from_magic(0x6573_5546).0, VolumeKind::Fuse);
        assert_eq!(from_magic(0x00C3_6400).0, VolumeKind::Network("Ceph"));
        // ext4, btrfs, xfs, tmpfs, overlayfs.
        for magic in [0xEF53, 0x9123_683E, 0x5846_5342, 0x0102_1994, 0x794C_7630] {
            assert_eq!(
                from_magic(magic),
                (VolumeKind::Local, Rights::Kept),
                "{magic:#x}"
            );
        }
        assert_eq!(from_magic(0x4D44), (VolumeKind::Local, Rights::NotKept));
    }
}
