//! One file that a worker writes or reads while this process keeps its own hands on it: a file that is
//! being transferred (docs/SSH.md 9.2).
//!
//! - **Linux and macOS** (`handed/unix.rs`): a descriptor that was handed over cannot be asked back.
//!   Whoever has it can never change the file's name, nor what kind of file it is, so there is nothing to
//!   wait for and nothing to look at. What a worker that was taken over can do at any time, also after it
//!   said that it is done: change the content of a file that it may write; move the place where the next
//!   read or write is, which both descriptors share; and, in a session with a shared folder, whose lock
//!   has to allow that, change the file's mode and times.
//! - **Windows** (`handed/windows.rs`): the right to write into a file is also the right to make a link
//!   of it (docs/PORT.md 3.3). So before the file gets its name, the worker's handle must be closed, and
//!   the file looked at again. A session's shared folders (`folder/windows.rs`) go by the same two
//!   functions.
//!
//! The caller needs no `cfg`: it asks [`given_back`](Handed::given_back) and then
//! [`as_it_is`](Handed::as_it_is) on every system.

use std::fs::File;
use std::io;
use std::time::Duration;

use asya_connect_ipc::OwnedRaw;

#[cfg_attr(unix, path = "handed/unix.rs")]
#[cfg_attr(windows, path = "handed/windows.rs")]
mod system;

#[cfg(windows)]
pub(crate) use system::{LOOK, READ, WRITE, what_it_became, worker_still_has_it};

/// The first wait between two looks at whether the worker has closed its handle, which an honest one
/// does before it says that it is done.
const FIRST_WAIT: Duration = Duration::from_millis(5);
/// The longest.
const LONGEST_WAIT: Duration = Duration::from_millis(100);

/// The worker did not close its file in time: it holds on to it. Discard the file, and end the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the session's process still has the file open")]
pub struct NotGivenBack;

/// What a file is after a worker had it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum FileNow {
    /// An ordinary file, by now or still.
    Ordinary,
    /// Something whose content is somewhere else, or nobody here knows where: discard it.
    SomethingElse,
}

/// This process's side of a file that a worker has: the same opening as the worker's.
#[derive(Debug)]
pub struct Handed {
    file: File,
}

impl Handed {
    /// Keeps `file`, and makes what the worker gets: a handle to the same opening, which can do no more
    /// than read and write its content, and of these only what `file` was opened for. Not inherited.
    ///
    /// Mark a file that is new before this
    /// ([`mark_downloaded`](asya_connect_fs::mark_downloaded)).
    ///
    /// # Errors
    ///
    /// The system gave no second handle.
    pub fn new(file: File) -> io::Result<(Self, OwnedRaw)> {
        let workers = system::workers(&file)?;
        Ok((Self { file }, workers))
    }

    /// Waits until the worker has closed its handle, `at_most` that long. On Linux and macOS nobody can
    /// know, and nothing depends on it: there this returns at once.
    ///
    /// The worker's handle counts until it was sent too: drop a handle that could not be sent first. A
    /// worker that ended has closed it.
    ///
    /// # Errors
    ///
    /// [`NotGivenBack`]; also when the system cannot tell.
    ///
    /// # Panics
    ///
    /// On Windows, outside a Tokio runtime with time.
    pub async fn given_back(&self, at_most: Duration) -> Result<(), NotGivenBack> {
        until(at_most, || !system::worker_has(&self.file)).await
    }

    /// Looks at what the file is now, and takes off what makes it a name for another place. Only after
    /// [`given_back`](Self::given_back), or the worker can do it again. Waits for the disk.
    ///
    /// # Errors
    ///
    /// The file cannot be looked at, as when it was removed: discard it.
    pub fn as_it_is(&self) -> io::Result<FileNow> {
        system::as_it_is(&self.file)
    }

    /// How large the file is, asked of the system and not of the worker. On Windows by another handle,
    /// as a question to this one can wait for what the worker does with its own. Waits for the disk.
    ///
    /// # Errors
    ///
    /// The file cannot be looked at.
    pub fn size(&self) -> io::Result<u64> {
        system::size(&self.file)
    }

    /// The file, to set its time and rights and to flush it. Only after
    /// [`given_back`](Self::given_back).
    pub fn into_file(self) -> File {
        self.file
    }
}

/// Asks `done` until it says so, seldom at the end.
async fn until(at_most: Duration, mut done: impl FnMut() -> bool) -> Result<(), NotGivenBack> {
    if done() {
        return Ok(());
    }
    let start = tokio::time::Instant::now();
    let mut wait = FIRST_WAIT;
    loop {
        let left = at_most.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(NotGivenBack);
        }
        tokio::time::sleep(wait.min(left)).await;
        if done() {
            return Ok(());
        }
        wait = (wait * 2).min(LONGEST_WAIT);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::{Read as _, Write as _};
    use std::path::Path;

    use super::*;

    /// A file to write into, as `asya_connect_fs` makes a download.
    fn new_file(path: &Path) -> File {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap()
    }

    #[tokio::test]
    async fn what_a_worker_wrote_is_there_and_given_back() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("new.part");
        let (kept, workers) = Handed::new(new_file(&path)).unwrap();
        let mut worker = File::from(workers);
        worker.write_all(b"from the server").unwrap();
        assert_eq!(kept.size().unwrap(), 15);
        drop(worker);
        kept.given_back(Duration::from_secs(5)).await.unwrap();
        assert_eq!(kept.as_it_is().unwrap(), FileNow::Ordinary);
        let file = kept.into_file();
        file.sync_all().unwrap();
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), b"from the server");
    }

    #[test]
    fn a_worker_gets_only_what_the_file_was_opened_for() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("file");
        let (_kept, workers) = Handed::new(new_file(&path)).unwrap();
        assert!(File::from(workers).read(&mut [0; 1]).is_err());
        std::fs::write(&path, b"content").unwrap();
        let (kept, workers) = Handed::new(File::open(&path).unwrap()).unwrap();
        let mut worker = File::from(workers);
        assert!(worker.write_all(b"x").is_err());
        let mut read = String::new();
        worker.read_to_string(&mut read).unwrap();
        assert_eq!(read, "content");
        assert_eq!(kept.size().unwrap(), 7);
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_when_it_is_done_or_when_its_time_is_over() {
        let start = tokio::time::Instant::now();
        assert_eq!(until(Duration::ZERO, || true).await, Ok(()));
        assert_eq!(start.elapsed(), Duration::ZERO);
        let looks = Cell::new(0);
        let third = || {
            looks.set(looks.get() + 1);
            looks.get() == 3
        };
        assert_eq!(until(Duration::from_secs(5), third).await, Ok(()));
        assert!(start.elapsed() < Duration::from_millis(50));
        let start = tokio::time::Instant::now();
        let most = Duration::from_secs(5);
        assert_eq!(until(most, || false).await, Err(NotGivenBack));
        assert!((most..most + LONGEST_WAIT).contains(&start.elapsed()));
    }
}
