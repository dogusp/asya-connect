//! Undos asked for and not done yet, kept on this computer (decided 2026-12-22: an Undo asked
//! for is never turned into a final delete). Each is written here before it is tried and
//! forgotten once it is done or its item is nowhere any more, so a crash, a kill or a power
//! loss in between loses nothing: the next start does what is left. While a source has one
//! here, or while the file cannot be read, nothing is swept in that source.
//!
//! One file in Asya Connect's private data folder (`undo-later` in `asya_connect_fs::Folders::data`),
//! one line per item: the source's folder, the folder the item is in and its hidden name, each in
//! hexadecimal, as a path may hold anything, a newline too. How the source's folder is written is the
//! system's own (`kept/unix.rs`, `kept/windows.rs`). It holds paths only, never a secret. It is read
//! and written through `asya_connect_fs`: for the user alone, never through a link, and whole, so that
//! a crash leaves the old version or the new one.
//!
//! Normally one Asya Connect runs, but not always: without a session bus nothing keeps a second one
//! from starting. Adding and forgetting read the file, change it and write it whole, so two doing that
//! at once would lose what the other wrote. A lock file next to it ([`LOCK_NAME`]) keeps them apart.
//! Reading alone needs no lock.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use asya_connect_fs::{FileName, Folder, FsError, LockFile, Replace, Synced};
use asya_connect_sources::ItemPath;

#[cfg_attr(unix, path = "kept/unix.rs")]
#[cfg_attr(windows, path = "kept/windows.rs")]
mod sys;

/// The file's name in Asya Connect's data folder.
pub const FILE_NAME: &str = "undo-later";

/// The lock file's name there. It stays empty.
pub const LOCK_NAME: &str = "undo-later.lock";

/// How long another Asya Connect is waited for. It holds the lock for one small file's writing.
const PATIENCE: Duration = Duration::from_secs(3);

/// How often the lock is asked for meanwhile.
const ASK_AGAIN: Duration = Duration::from_millis(20);

/// The largest the file may be (it holds a few lines): a larger one is not read, and nothing
/// is added that would make it larger.
const MAX_BYTES: u64 = 1024 * 1024;

/// One Undo to do later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The source's folder.
    pub root: PathBuf,
    /// The folder the item is in, inside the source.
    pub parent: ItemPath,
    /// The item's hidden name there.
    pub hidden: String,
}

/// Why the kept Undos could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum KeptError {
    /// The file or its folder, as the system says it.
    #[error(transparent)]
    File(#[from] FsError),
    /// There are more than Asya Connect keeps.
    #[error("too many Undos are kept already")]
    TooMany,
    /// Another Asya Connect is at the file and does not let go of it.
    #[error("another running Asya Connect is using the list of kept Undos")]
    Busy,
}

/// The file, shared by the sources' tasks (they write it one at a time). Its calls wait, for the disk
/// and for another Asya Connect, so they belong on a blocking thread.
#[derive(Clone, Debug)]
pub struct Kept {
    folder: PathBuf,
    lock: Arc<Mutex<()>>,
    patience: Duration,
}

impl Kept {
    /// The file called [`FILE_NAME`] in `folder`, Asya Connect's own data folder. Neither need exist.
    #[must_use]
    pub fn new(folder: PathBuf) -> Self {
        Self {
            folder,
            lock: Arc::new(Mutex::new(())),
            patience: PATIENCE,
        }
    }

    /// The Undos kept for the source at `root`. A line that cannot be read is skipped (and
    /// kept in the file). A file that cannot be read is an error: then nothing may be swept,
    /// as an Undo kept there may name an item the sweep would remove.
    pub fn for_source(&self, root: &Path) -> Result<Vec<Entry>, KeptError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(read(&self.folder)?
            .entries
            .into_iter()
            .filter(|entry| entry.root == root)
            .collect())
    }

    /// Keeps `entry`. If the file cannot be read, it is left as it is (never rewritten with
    /// only this entry) and the error says why.
    pub fn add(&self, entry: Entry) -> Result<(), KeptError> {
        self.change(|entries| {
            let new = !entries.contains(&entry);
            if new {
                entries.push(entry);
            }
            new
        })
    }

    /// Forgets `entry` (done, or its item is gone). If the file cannot be read, it is left as
    /// it is.
    pub fn remove(&self, entry: &Entry) -> Result<(), KeptError> {
        // No folder yet is no Undo yet, and forgetting makes none.
        if missing(&self.folder) {
            return Ok(());
        }
        self.change(|entries| {
            let before = entries.len();
            entries.retain(|kept| kept != entry);
            entries.len() != before
        })
    }

    /// Reads the file, lets `change` change it, and writes it if that says so; nobody else writes it
    /// in between.
    fn change(&self, change: impl FnOnce(&mut Vec<Entry>) -> bool) -> Result<(), KeptError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let _alone = self.alone()?;
        let mut file = read(&self.folder)?;
        if change(&mut file.entries) {
            write(&self.folder, &file)?;
        }
        Ok(())
    }

    /// Keeps every other Asya Connect from writing the file until the answer is dropped. `None` on a
    /// disk that cannot lock files: an Undo is kept there all the same, as losing it for certain is
    /// worse than losing it if two write at the same moment.
    fn alone(&self) -> Result<Option<LockFile>, KeptError> {
        let folder = Folder::claim(&self.folder)?;
        let name = FileName::new(LOCK_NAME).map_err(FsError::from)?;
        let started = Instant::now();
        loop {
            let asked = folder
                .lock(&name)
                .and_then(|lock| Ok(lock.try_exclusive()?.then_some(lock)));
            match asked {
                Ok(Some(lock)) => return Ok(Some(lock)),
                // Held by another program, or by another part of this one; or the lock file was
                // replaced just now.
                Ok(None) | Err(FsError::HeldHere | FsError::NotFound) => {}
                Err(FsError::NoLocks(error)) => {
                    tracing::warn!("the list of kept Undos is written without a lock: {error}");
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
            if started.elapsed() >= self.patience {
                return Err(KeptError::Busy);
            }
            std::thread::sleep(ASK_AGAIN);
        }
    }
}

/// The file as read.
#[derive(Default)]
struct File {
    entries: Vec<Entry>,
    /// Lines that could not be read, written back as they were.
    other: Vec<Vec<u8>>,
}

fn name() -> Result<FileName, KeptError> {
    FileName::new(FILE_NAME).map_err(|problem| FsError::from(problem).into())
}

/// Whether `folder` is not there. Anything else that is wrong with it is said by opening it.
fn missing(folder: &Path) -> bool {
    std::fs::symlink_metadata(folder)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn read(folder: &Path) -> Result<File, KeptError> {
    // No folder yet is no Undo yet, and reading makes none.
    if missing(folder) {
        return Ok(File::default());
    }
    let Some((bytes, _)) = Folder::claim(folder)?.read(&name()?, MAX_BYTES)? else {
        return Ok(File::default());
    };
    let mut file = File::default();
    for line in bytes.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
        match parse_line(line) {
            Some(entry) => file.entries.push(entry),
            None => {
                tracing::warn!("a line of the Undos kept for later cannot be read; it is kept");
                file.other.push(line.to_vec());
            }
        }
    }
    Ok(file)
}

fn parse_line(line: &[u8]) -> Option<Entry> {
    let text = std::str::from_utf8(line).ok()?;
    let mut fields = text.split(' ');
    let root = PathBuf::from(sys::from_bytes(unhex(fields.next()?)?)?);
    let parent = ItemPath::parse(&String::from_utf8(unhex(fields.next()?)?).ok()?)?;
    let hidden = String::from_utf8(unhex(fields.next()?)?).ok()?;
    if fields.next().is_some() || !root.is_absolute() || hidden.is_empty() || hidden.contains('/') {
        return None;
    }
    Some(Entry {
        root,
        parent,
        hidden,
    })
}

fn write(folder: &Path, file: &File) -> Result<(), KeptError> {
    let folder = Folder::claim(folder)?;
    if file.entries.is_empty() && file.other.is_empty() {
        folder.remove_file(&name()?)?;
        return Ok(());
    }
    let mut bytes: Vec<u8> = Vec::new();
    for line in &file.other {
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
    }
    for entry in &file.entries {
        let line = format!(
            "{} {} {}\n",
            hex(&sys::to_bytes(entry.root.as_os_str())),
            hex(entry.parent.as_str().as_bytes()),
            hex(entry.hidden.as_bytes())
        );
        bytes.extend_from_slice(line.as_bytes());
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Err(KeptError::TooMany);
    }
    let written = folder.write(&name()?, &bytes, Replace::Existing)?;
    if written.folder == Synced::Failed {
        tracing::warn!("the Undos kept for later are written, but the disk did not confirm it");
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    // `from_str_radix` alone would take a sign ("+f").
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use asya_connect_fs::{Others, Privacy};

    use super::*;
    use crate::library::rights::unreadable;

    #[cfg_attr(unix, path = "unix.rs")]
    #[cfg_attr(windows, path = "windows.rs")]
    mod sys;

    fn entry(root: &Path, parent: &str, hidden: &str) -> Entry {
        Entry {
            root: root.to_owned(),
            parent: ItemPath::parse(parent).unwrap(),
            hidden: hidden.to_owned(),
        }
    }

    fn root_hex(root: &Path) -> String {
        hex(&super::sys::to_bytes(root.as_os_str()))
    }

    #[test]
    fn entries_are_kept_per_source_and_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::new(dir.path().to_owned());
        let (first, second) = (dir.path().join("a b"), dir.path().join("other"));
        let a = entry(&first, "team/web", ".asya-connect-deleted.x.web-01.toml");
        let b = entry(&second, "", ".asya-connect-deleted.y.db");
        kept.add(a.clone()).unwrap();
        kept.add(a.clone()).unwrap();
        kept.add(b.clone()).unwrap();
        assert_eq!(kept.for_source(&first).unwrap(), std::slice::from_ref(&a));
        assert_eq!(kept.for_source(&second).unwrap(), std::slice::from_ref(&b));
        // For the user alone.
        let folder = Folder::open(dir.path(), Privacy::Private).unwrap();
        let others = folder.others(&FileName::new(FILE_NAME).unwrap()).unwrap();
        assert_eq!(others, Some(Others::Nothing));
        kept.remove(&a).unwrap();
        assert!(kept.for_source(&first).unwrap().is_empty());
        kept.remove(&b).unwrap();
        assert!(!dir.path().join(FILE_NAME).exists(), "no file once empty");
    }

    #[test]
    fn every_path_of_this_system_comes_back_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::new(dir.path().to_owned());
        for odd in sys::odd_roots() {
            let odd = entry(&odd, "", ".asya-connect-deleted.x.web");
            kept.add(odd.clone()).unwrap();
            assert_eq!(kept.for_source(&odd.root).unwrap(), [odd]);
        }
    }

    /// Before the first start there is no data folder, and asking makes none.
    #[test]
    fn without_a_folder_there_is_nothing_kept() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("not yet");
        let kept = Kept::new(folder.clone());
        assert!(kept.for_source(dir.path()).unwrap().is_empty());
        assert!(!folder.exists());
        let one = entry(dir.path(), "", "x");
        kept.remove(&one).unwrap();
        assert!(!folder.exists(), "nor does forgetting");
        kept.add(one).unwrap();
        assert_eq!(kept.for_source(dir.path()).unwrap().len(), 1);
    }

    /// Two Asya Connects at the same file, as two `Kept` that know nothing of each other.
    #[test]
    fn two_that_write_at_once_lose_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        std::thread::scope(|scope| {
            for writer in 0..2 {
                let (folder, root) = (dir.path().to_owned(), &root);
                scope.spawn(move || {
                    let mut kept = Kept::new(folder);
                    // What is asked here is that nothing is lost, not how long it takes.
                    kept.patience = Duration::from_secs(60);
                    for item in 0..5 {
                        kept.add(entry(root, "", &format!("{writer}-{item}")))
                            .unwrap();
                    }
                });
            }
        });
        let kept = Kept::new(dir.path().to_owned());
        assert_eq!(kept.for_source(&root).unwrap().len(), 10);
    }

    #[test]
    fn one_that_does_not_let_go_is_not_waited_for_without_end() {
        let dir = tempfile::tempdir().unwrap();
        let mut kept = Kept::new(dir.path().to_owned());
        kept.patience = Duration::from_millis(50);
        let first = entry(dir.path(), "", "first");
        kept.add(first.clone()).unwrap();

        let folder = Folder::open(dir.path(), Privacy::Private).unwrap();
        let other = folder.lock(&FileName::new(LOCK_NAME).unwrap()).unwrap();
        other.exclusive().unwrap();
        let second = entry(dir.path(), "", "second");
        assert!(matches!(kept.add(second.clone()), Err(KeptError::Busy)));
        assert!(matches!(kept.remove(&first), Err(KeptError::Busy)));
        // Reading does not wait.
        assert_eq!(
            kept.for_source(dir.path()).unwrap(),
            std::slice::from_ref(&first)
        );
        drop(other);
        kept.add(second.clone()).unwrap();
        assert_eq!(kept.for_source(dir.path()).unwrap(), [first, second]);
    }

    #[test]
    fn a_damaged_line_is_skipped_and_the_rest_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let source = dir.path().join("a");
        let root = root_hex(&source);
        let good = entry(&source, "", ".asya-connect-deleted.x.web");
        let line = format!(
            "{root} {} {}\n",
            hex(b""),
            hex(b".asya-connect-deleted.x.web")
        );
        let bad = [
            "zz 00 00\n".to_owned(),
            format!("{root} {}\n", hex(b"")),
            format!(
                "{} {} {}\n",
                root_hex(Path::new("relative")),
                hex(b""),
                hex(b"x")
            ),
            format!("{root} {} {}\n", hex(b"../up"), hex(b"x")),
            format!("{root} {} {}\n", hex(b""), hex(b"a/b")),
            // A sign is not a hexadecimal digit.
            format!("{root} {} +f\n", hex(b"")),
        ]
        .concat();
        std::fs::write(&path, format!("{bad}{line}")).unwrap();
        let kept = Kept::new(dir.path().to_owned());
        assert_eq!(
            kept.for_source(&source).unwrap(),
            std::slice::from_ref(&good)
        );
        // Forgetting an entry keeps the lines it could not read, as they were.
        kept.remove(&good).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_an_error_and_never_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let kept = Kept::new(dir.path().to_owned());
        let source = dir.path().join("a");
        let old = entry(&source, "", ".asya-connect-deleted.x.web");
        kept.add(old.clone()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let denied = unreadable(&path);
        assert!(kept.for_source(&source).is_err());
        assert!(
            kept.add(entry(&source, "", ".asya-connect-deleted.y.db"))
                .is_err()
        );
        assert!(kept.remove(&old).is_err());
        drop(denied);
        assert_eq!(std::fs::read(&path).unwrap(), before, "untouched");

        // Larger than Asya Connect ever writes it: an error too.
        std::fs::write(&path, vec![b'a'; usize::try_from(MAX_BYTES).unwrap() + 1]).unwrap();
        assert!(kept.for_source(&source).is_err());
    }
}
