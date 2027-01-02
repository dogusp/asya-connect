//! `fstatfs`: the kind of file system by its magic number (`linux/magic.h` and the file systems'
//! own sources), and whether its mount is read-only.

use rustix::fs::{StatVfsMountFlags, fstatfs, fstatvfs};
use rustix::io::Errno;

use crate::entry::{Rights, Volume, VolumeKind};
use crate::error::FsError;
use crate::file::{Dir, from_io};

/// Errors that mean the disk is out of reach and that only Linux has.
pub(crate) const ALSO_UNREACHABLE: &[Errno] = &[Errno::REMOTEIO];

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

/// File systems that are in this computer, by `linux/magic.h` and their own sources.
const LOCAL: &[u32] = &[
    0xEF53,      // ext2, ext3, ext4
    0x9123_683E, // btrfs
    0x5846_5342, // XFS
    0xF2F5_2010, // F2FS
    0xCA45_1A4E, // bcachefs
    0x2FC1_2FC1, // ZFS
    0x3153_464A, // JFS
    0x5265_4973, // ReiserFS
    0x3434,      // NILFS2
    0x0102_1994, // tmpfs
    0x8584_58F6, // ramfs
    0x794C_7630, // overlayfs
    0xF15F,      // eCryptfs
    0x5346_544E, // NTFS
    0x7366_746E, // NTFS ("ntfs3")
    0x4244,      // HFS
    0x482B,      // HFS+
    0x4858,      // HFSX
    0x9660,      // ISO 9660
    0x1501_3346, // UDF
    0x7371_7368, // SquashFS
    0xE0F5_E1E2, // EROFS
    0x2405_1905, // UBIFS
    0x72B6,      // JFFS2
];

/// The kind of file system with this magic number. One that is not known is told as that, and treated
/// as not local: a server's changes missed are worse than a local disk asked every few seconds. Its
/// rights are still the mode it shows, by which the kernel goes.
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
        magic if LOCAL.contains(&magic) => (VolumeKind::Local, Rights::Kept),
        _ => (VolumeKind::Unknown, Rights::Kept),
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
        for &magic in LOCAL {
            assert_eq!(
                from_magic(magic),
                (VolumeKind::Local, Rights::Kept),
                "{magic:#x}"
            );
        }
        // One nobody knows is not said to be local.
        for magic in [0x1234_5678, 0] {
            assert_eq!(
                from_magic(magic),
                (VolumeKind::Unknown, Rights::Kept),
                "{magic:#x}"
            );
        }
        // FAT and exFAT.
        for magic in [0x4D44, 0x2011_BAB0] {
            assert_eq!(from_magic(magic), (VolumeKind::Local, Rights::NotKept));
        }
    }
}
