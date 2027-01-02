//! That changes of the vault were lost, kept on this computer until the user has read it. Without it, what
//! is lost while Asya Connect closes would be told to nobody: the window is gone by then.
//!
//! One small file in the private data folder, which holds one word and nothing of the vault. Like the
//! kept Undos it is read and written through `asya_connect_fs`: for the user alone, and whole.

use std::path::{Path, PathBuf};

use asya_connect_fs::{FileName, Folder, FsError, Replace};

/// The file's name in Asya Connect's data folder.
pub const LOSS_FILE: &str = "vault-loss";

const LOST: &[u8] = b"lost\n";
const NOT_KNOWN: &[u8] = b"not known\n";
/// More than either word; a longer file is not ours.
const MAX_BYTES: u64 = 64;

/// The file. Its calls wait for the disk, so they belong on a blocking thread.
#[derive(Clone, Debug)]
pub(super) struct Marker {
    folder: PathBuf,
}

fn name() -> Result<FileName, FsError> {
    FileName::new(LOSS_FILE).map_err(FsError::from)
}

fn missing(folder: &Path) -> bool {
    std::fs::symlink_metadata(folder)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

impl Marker {
    /// In `folder`, Asya Connect's own data folder. Neither need exist.
    pub(super) fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    /// Whether something was lost: `Some(true)` for certain, `Some(false)` when nobody knows.
    pub(super) fn read(&self) -> Result<Option<bool>, FsError> {
        // Reading makes no folder.
        if missing(&self.folder) {
            return Ok(None);
        }
        let read = Folder::claim(&self.folder)?.read(&name()?, MAX_BYTES)?;
        Ok(read.map(|(words, _)| words == LOST))
    }

    /// Keeps it. What is certain stays so.
    pub(super) fn set(&self, certain: bool) -> Result<(), FsError> {
        let certain = certain || matches!(self.read(), Ok(Some(true)));
        let words = if certain { LOST } else { NOT_KNOWN };
        Folder::claim(&self.folder)?
            .write(&name()?, words, Replace::Existing)
            .map(drop)
    }

    /// The user has read it.
    pub(super) fn clear(&self) -> Result<(), FsError> {
        if missing(&self.folder) {
            return Ok(());
        }
        Folder::claim(&self.folder)?.remove_file(&name()?).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loss_is_kept_until_it_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("data");
        let marker = Marker::new(folder.clone());
        assert_eq!(marker.read().unwrap(), None);
        marker.clear().unwrap();
        assert!(!folder.exists(), "looking makes no folder");

        marker.set(false).unwrap();
        assert_eq!(marker.read().unwrap(), Some(false));
        marker.set(true).unwrap();
        marker.set(false).unwrap();
        assert_eq!(Marker::new(folder).read().unwrap(), Some(true));
        marker.clear().unwrap();
        assert_eq!(marker.read().unwrap(), None);
    }
}
