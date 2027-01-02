//! That changes of the vault are not in its file, kept on this computer until the user has read it. Without
//! it, what happens while Asya Connect closes would be told to nobody: the window is gone by then.
//!
//! One small file in the private data folder, which holds one word, and below it the names of the versions
//! beside the vault with changes that it does not have, and after `backup` those of the backups that were
//! moved aside and that nobody read of yet: nothing of the vault itself. Like the kept Undos it is
//! read and written through `asya_connect_fs`: for the user alone, and whole.

use std::path::{Path, PathBuf};

use asya_connect_fs::{FileName, Folder, FsError, Replace};

use super::VAULT_FILE;
use crate::view::vault::{Loss, Lost};

/// The file's name in Asya Connect's data folder.
pub const LOSS_FILE: &str = "vault-loss";

const KEPT: &str = "kept";
const LOST: &str = "lost";
const NOT_KNOWN: &str = "not known";
/// Before the name of a backup that was moved aside.
const BACKUP: &str = "backup ";
/// So many versions are remembered of each kind, the newest; the others are there all the same.
const MAX_COPIES: usize = 16;
/// More than all of them need; a longer file is not ours.
const MAX_BYTES: u64 = 4096;

/// What the file says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Mark {
    /// Whether changes were lost; not known also while changes wait to be saved.
    pub(super) lost: Lost,
    /// The names of the versions with changes that the vault does not have, oldest first.
    pub(super) copies: Vec<String>,
    /// Those of the backups that were moved aside and that the user has not read of, oldest first.
    pub(super) backups: Vec<String>,
}

/// The names of `paths` that are versions beside the vault: the last ones.
fn names(paths: &[PathBuf]) -> Vec<String> {
    let names = paths.iter().filter_map(|path| {
        let name = path.file_name()?.to_str()?;
        is_version(name).then(|| name.to_owned())
    });
    let mut names: Vec<String> = names.collect();
    names.drain(..names.len().saturating_sub(MAX_COPIES));
    names
}

/// Whether `name` is that of a version beside the vault.
fn is_version(name: &str) -> bool {
    let number = name
        .strip_prefix(VAULT_FILE)
        .and_then(|rest| rest.strip_prefix(".kept-"));
    number.is_some_and(|number| {
        (1..=64).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    })
}

impl Mark {
    /// What the next start has to find of `loss` and of the `backups` that were moved aside, while changes
    /// wait to be saved (`unsaved`) or not.
    pub(super) fn of(loss: Option<&Loss>, backups: &[PathBuf], unsaved: bool) -> Self {
        // If the process ends now, nobody sees what becomes of them.
        let waiting = if unsaved {
            Lost::NotKnown
        } else {
            Lost::Nothing
        };
        Self {
            lost: loss.map_or(Lost::Nothing, |loss| loss.lost).max(waiting),
            copies: loss.map_or_else(Vec::new, |loss| names(&loss.copies)),
            backups: names(backups),
        }
    }

    fn parse(words: &[u8]) -> Self {
        // A damaged file says at least that there was something.
        let words = std::str::from_utf8(words).unwrap_or_default();
        let mut lines = words.lines();
        let lost = match lines.next() {
            Some(KEPT) => Lost::Nothing,
            Some(LOST) => Lost::Certain,
            _ => Lost::NotKnown,
        };
        let mut mark = Self {
            lost,
            ..Self::default()
        };
        for line in lines {
            let (names, name) = match line.strip_prefix(BACKUP) {
                Some(name) => (&mut mark.backups, name),
                None => (&mut mark.copies, line),
            };
            if is_version(name) && names.len() < MAX_COPIES {
                names.push(name.to_owned());
            }
        }
        mark
    }

    fn words(&self) -> String {
        let word = match self.lost {
            Lost::Nothing => KEPT,
            Lost::NotKnown => NOT_KNOWN,
            Lost::Certain => LOST,
        };
        let copies = self.copies.iter().map(|name| ["", name.as_str()]);
        let backups = self.backups.iter().map(|name| [BACKUP, name.as_str()]);
        std::iter::once(["", word])
            .chain(copies)
            .chain(backups)
            .flat_map(|[what, line]| [what, line, "\n"])
            .collect()
    }
}

/// The file. Its calls wait for the disk, so they belong on a blocking thread.
#[derive(Clone, Debug)]
pub(super) struct Marker {
    folder: PathBuf,
}

fn name() -> Result<FileName, FsError> {
    FileName::new(LOSS_FILE).map_err(FsError::from)
}

fn is_missing(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

impl Marker {
    /// In `folder`, Asya Connect's own data folder. Neither need exist.
    pub(super) fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    /// What it says now.
    pub(super) fn read(&self) -> Result<Mark, FsError> {
        // Reading makes no folder.
        if is_missing(&self.folder) {
            return Ok(Mark::default());
        }
        let read = Folder::claim(&self.folder)?.read(&name()?, MAX_BYTES)?;
        Ok(read.map_or_else(Mark::default, |(words, _)| Mark::parse(&words)))
    }

    /// What `mark` tells the user now. A version that is no longer there, as the user took it away, is not
    /// told of.
    pub(super) fn loss(&self, mark: &Mark) -> Option<Loss> {
        let copies = self.those_there(&mark.copies);
        (mark.lost != Lost::Nothing || !copies.is_empty())
            .then(|| Loss::of_last_time(mark.lost, copies))
    }

    /// The backups that `mark` tells of and that are still there.
    pub(super) fn backups(&self, mark: &Mark) -> Vec<PathBuf> {
        self.those_there(&mark.backups)
    }

    fn those_there(&self, names: &[String]) -> Vec<PathBuf> {
        names
            .iter()
            .map(|name| self.folder.join(name))
            .filter(|path| !is_missing(path))
            .collect()
    }

    /// From now on it says `mark`. Nothing to tell: there is no file.
    pub(super) fn write(&self, mark: &Mark) -> Result<(), FsError> {
        if *mark == Mark::default() {
            return self.clear();
        }
        Folder::claim(&self.folder)?
            .write(&name()?, mark.words().as_bytes(), Replace::Existing)
            .map(drop)
    }

    fn clear(&self) -> Result<(), FsError> {
        if is_missing(&self.folder) {
            return Ok(());
        }
        Folder::claim(&self.folder)?.remove_file(&name()?).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark(lost: Lost, copies: &[&str]) -> Mark {
        Mark {
            lost,
            copies: copies.iter().map(|&name| name.to_owned()).collect(),
            backups: Vec::new(),
        }
    }

    #[test]
    fn a_loss_is_kept_until_it_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("data");
        let marker = Marker::new(folder.clone());
        assert_eq!(marker.read().unwrap(), Mark::default());
        marker.write(&Mark::default()).unwrap();
        assert!(!folder.exists(), "looking makes no folder");

        for mark in [
            mark(Lost::NotKnown, &[]),
            mark(Lost::Certain, &["vault.asyc.kept-1"]),
            mark(Lost::Nothing, &["vault.asyc.kept-1", "vault.asyc.kept-1-2"]),
            Mark {
                backups: vec!["vault.asyc.kept-5".to_owned()],
                ..mark(Lost::Nothing, &[])
            },
            Mark {
                backups: vec!["vault.asyc.kept-5".to_owned()],
                ..mark(Lost::NotKnown, &["vault.asyc.kept-1"])
            },
        ] {
            marker.write(&mark).unwrap();
            assert_eq!(Marker::new(folder.clone()).read().unwrap(), mark);
        }
        marker.write(&Mark::default()).unwrap();
        assert_eq!(marker.read().unwrap(), Mark::default());
        assert!(!folder.join(LOSS_FILE).exists());
    }

    /// Only files beside the vault are named, whatever the file says.
    #[test]
    fn a_file_that_something_else_wrote_names_nothing_outside() {
        let words = b"lost\n../elsewhere\nvault.asyc.kept-../x\nvault.asyc.kept-7\nvault.asyc\n";
        assert_eq!(
            Mark::parse(words),
            mark(Lost::Certain, &["vault.asyc.kept-7"])
        );
        let backups = Mark::parse(b"kept\nbackup ../x\nbackup vault.asyc.kept-3\nbackup\n");
        assert_eq!(backups.backups, ["vault.asyc.kept-3"]);
        assert!(backups.copies.is_empty());
        assert_eq!(Mark::parse(b""), mark(Lost::NotKnown, &[]));
        assert_eq!(Mark::parse(&[0xff, b'\n']), mark(Lost::NotKnown, &[]));
    }

    #[test]
    fn only_versions_that_are_still_there_are_told() {
        let dir = tempfile::tempdir().unwrap();
        let marker = Marker::new(dir.path().to_owned());
        let kept = mark(Lost::Nothing, &["vault.asyc.kept-1", "vault.asyc.kept-2"]);
        assert_eq!(marker.loss(&kept), None);
        let path = dir.path().join("vault.asyc.kept-2");
        std::fs::write(&path, b"made up").unwrap();
        assert_eq!(marker.loss(&kept).unwrap().copies, [path.clone()]);
        assert!(marker.loss(&mark(Lost::NotKnown, &[])).is_some());

        // A backup that was moved aside is no loss.
        let aside = Mark {
            backups: vec![
                "vault.asyc.kept-1".to_owned(),
                "vault.asyc.kept-2".to_owned(),
            ],
            ..Mark::default()
        };
        assert_eq!(marker.loss(&aside), None);
        assert_eq!(marker.backups(&aside), [path]);
    }

    #[test]
    fn what_waits_to_be_saved_is_marked_beside_what_happened() {
        let path = PathBuf::from("folder").join("vault.asyc.kept-3");
        let kept = Loss::of_last_time(Lost::Nothing, vec![path.clone()]);
        assert_eq!(Mark::of(None, &[], false), Mark::default());
        assert_eq!(Mark::of(None, &[], true), mark(Lost::NotKnown, &[]));
        assert_eq!(
            Mark::of(None, &[path], false),
            Mark {
                backups: vec!["vault.asyc.kept-3".to_owned()],
                ..Mark::default()
            }
        );
        assert_eq!(
            Mark::of(Some(&kept), &[], false),
            mark(Lost::Nothing, &["vault.asyc.kept-3"])
        );
        assert_eq!(
            Mark::of(Some(&kept), &[], true),
            mark(Lost::NotKnown, &["vault.asyc.kept-3"])
        );
        let many = (0..20).map(|n| PathBuf::from(format!("vault.asyc.kept-{n}")));
        let many = Loss::of_last_time(Lost::Certain, many.collect());
        let many = Mark::of(Some(&many), &[], true);
        assert_eq!(many.copies.len(), MAX_COPIES);
        assert_eq!(many.copies[15], "vault.asyc.kept-19");
        assert_eq!(many.lost, Lost::Certain);
    }
}
