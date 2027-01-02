//! A damaged vault makes room for a new one: its file, and its backup if there is one, get names of their
//! own beside it. Nothing is overwritten and nothing deleted, so that whoever finds a way to mend it still
//! can. They are old copies from then on ([`OwnVault::old_copies`](super::OwnVault::old_copies)), under
//! the names of `docs/VAULT-FORMAT.md` section 5.1.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use asya_connect_fs::{Folder, FsError, NameProblem, Place, Privacy, Signature, Synced, place_of};
use asya_connect_vault::{IoStep, Vault, VaultError};

/// So many names are tried for one second.
const NAMES: u32 = 1000;

fn failed(step: IoStep) -> impl Fn(FsError) -> VaultError {
    move |error| match error {
        FsError::Unsafe(why) => VaultError::UnsafeFolder(why),
        FsError::HeldHere => VaultError::InUse,
        error => VaultError::Io {
            step,
            source: error.into(),
        },
    }
}

fn bad_name(problem: NameProblem) -> VaultError {
    failed(IoStep::ResolvePath)(problem.into())
}

fn find(path: &Path) -> Result<(Folder, Place), VaultError> {
    let place = place_of(path).map_err(failed(IoStep::ResolvePath))?;
    let folder = match Folder::open(&place.folder, Privacy::Private) {
        Err(FsError::NotFound) => return Err(VaultError::NotFound),
        folder => folder.map_err(failed(IoStep::CheckFolder))?,
    };
    Ok((folder, place))
}

/// Which version of the vault file is there now.
pub(super) fn version(path: &Path) -> Option<Signature> {
    let (folder, place) = find(path).ok()?;
    Some(folder.look(&place.name).ok()??.signature)
}

/// Gives the damaged vault at `path` and its backup other names.
///
/// That the file is damaged is looked at here, with the vault's lock held. Some damage is seen only with the
/// key that opens it: `found` is the version of the file of which opening said so.
///
/// # Errors
/// [`VaultError::AlreadyExists`]: the vault, or its backup, is not damaged, and stays where it is.
/// [`VaultError::InUse`]. When only the backup could not be moved, the vault is under its new name; asking
/// again does the rest.
pub(super) fn set_aside(path: &Path, found: Option<Signature>) -> Result<(), VaultError> {
    let (folder, place) = find(path)?;
    let name = &place.name;
    let sibling = |suffix: &str| name.with("", suffix).map_err(bad_name);
    let lock = folder
        .lock(&sibling(".lock")?)
        .map_err(failed(IoStep::Lock))?;
    if !lock.try_exclusive().map_err(failed(IoStep::Lock))? {
        return Err(VaultError::InUse);
    }
    match Vault::info(path) {
        Err(VaultError::Damaged { .. }) => {}
        Ok(_) if found.is_some() && version(path) == found => {}
        Ok(_) => return Err(VaultError::AlreadyExists),
        Err(error) => return Err(error),
    }
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    for (from, step) in [
        (name.clone(), IoStep::MoveDamaged),
        (sibling(".bak")?, IoStep::MoveBackup),
    ] {
        let mut attempt = 0;
        loop {
            let to = if attempt == 0 {
                sibling(&format!(".damaged-{seconds}"))?
            } else {
                sibling(&format!(".damaged-{seconds}-{attempt}"))?
            };
            match folder.rename_new(&from, &folder, &to) {
                // A vault without a backup, or a backup whose vault is gone.
                Ok(()) | Err(FsError::NotFound) => break,
                Err(FsError::AlreadyExists) if attempt < NAMES => attempt += 1,
                Err(error) => return Err(failed(step)(error)),
            }
        }
    }
    match folder.sync().map_err(failed(IoStep::SyncFolder))? {
        Synced::Done | Synced::NotOffered => Ok(()),
        Synced::Failed => Err(failed(IoStep::SyncFolder)(FsError::Io(
            std::io::Error::other("the folder could not be written to the disk"),
        ))),
    }
}
