//! Where a disk is (`FileFsDeviceInformation`), by which protocol it comes
//! (`FileRemoteProtocolInfo`), and whether it keeps access lists (`FILE_PERSISTENT_ACLS`).

use windows_sys::Win32::Storage::InstallableFileSystems::{WNNC_NET_MS_NFS, WNNC_NET_SMB};
use windows_sys::Win32::System::SystemServices::{FILE_PERSISTENT_ACLS, FILE_READ_ONLY_VOLUME};

use crate::entry::{Rights, Volume, VolumeKind};
use crate::error::FsError;
use crate::file::{Dir, from_io, from_status};
use crate::raw;

/// Whether a private folder is refused on a disk that does not keep rights: Windows mounts a memory
/// stick for every user of the computer.
pub(crate) const PRIVATE_NEEDS_RIGHTS: bool = true;
/// Whether the access list of a file on a server says who can open it. It is in terms of the
/// server's users, which this computer cannot judge.
pub(crate) const RIGHTS_OF_SERVERS_COUNT: bool = false;

/// The disk of a folder.
pub(crate) fn volume(dir: &Dir) -> Result<Volume, FsError> {
    let handle = dir.handle();
    if raw::is_remote(handle).map_err(from_status)? {
        let kind = match raw::remote_protocol(handle) {
            Ok(WNNC_NET_SMB) => VolumeKind::Smb,
            Ok(WNNC_NET_MS_NFS) => VolumeKind::Nfs,
            // Not every redirector answers, and WebDAV, WSL's 9p and others have numbers of their
            // own. That it is remote is known.
            _ => VolumeKind::Network("network"),
        };
        return Ok(Volume {
            kind,
            rights: Rights::Unsure,
            // Not every server says; whether a write is refused shows when it is tried.
            read_only: raw::volume_flags(handle)
                .is_ok_and(|flags| flags & FILE_READ_ONLY_VOLUME != 0),
        });
    }
    let flags = raw::volume_flags(handle).map_err(from_io)?;
    Ok(Volume {
        kind: VolumeKind::Local,
        rights: if flags & FILE_PERSISTENT_ACLS == 0 {
            Rights::NotKept
        } else {
            Rights::Kept
        },
        read_only: flags & FILE_READ_ONLY_VOLUME != 0,
    })
}
