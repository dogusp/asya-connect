//! Files on this computer: one thread reads and writes them, one thing after the other (docs/SSH.md
//! section 7.3). A slow disk or a folder in the network holds up no terminal and no answer to the
//! liveness check.
//!
//! The thread is one of the runtime's for work that blocks, and only one at a time: each of them takes
//! addresses, which the worker's limit of memory counts.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use asya_connect_ssh_wire::FileFailure;
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, oneshot};

/// How much of one transfer may wait to be written. Two run at once, so 8 MiB in all.
const WAITING: u32 = 4 * 1024 * 1024;

/// A piece counts as no less than this, so that no more than 128 of a transfer wait.
const LEAST_COUNTED: u32 = 32 * 1024;

/// What is read at once.
const PIECE: usize = 256 * 1024;

type Work = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Queue {
    work: VecDeque<Work>,
    /// A thread is at it.
    running: bool,
}

/// The one thread for files. Clones are the same one.
#[derive(Clone, Default)]
pub(crate) struct Disk(Arc<Mutex<Queue>>);

impl Disk {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does `work` after everything that was given before, whether somebody waits for it or not. There is no
    /// answer only if the process is ending.
    ///
    /// What waits here is bounded by whoever gives it.
    pub(crate) fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> oneshot::Receiver<T> {
        let (done, waiting) = oneshot::channel();
        let begins = {
            let mut queue = self.queue();
            queue.work.push_back(Box::new(move || {
                // What nobody waits for is dropped here, on this thread: a file, say.
                let _ = done.send(work());
            }));
            !std::mem::replace(&mut queue.running, true)
        };
        if begins {
            let disk = self.clone();
            match Handle::try_current() {
                Ok(runtime) => {
                    runtime.spawn_blocking(move || disk.work_off());
                }
                // Dropped after the runtime: nobody is held up any more.
                Err(_) => disk.work_off(),
            }
        }
        waiting
    }

    fn work_off(&self) {
        loop {
            let next = {
                let mut queue = self.queue();
                let next = queue.work.pop_front();
                queue.running = next.is_some();
                next
            };
            match next {
                Some(work) => work(),
                None => return,
            }
        }
    }
}

/// The system's number for what went wrong with a file here.
pub(crate) fn failure(error: &io::Error) -> FileFailure {
    FileFailure::LocalDisk(error.raw_os_error().unwrap_or(0))
}

/// How far a transfer is.
#[derive(Default)]
struct Progress {
    /// Everything before this has arrived.
    arrived: AtomicU64,
    /// The first thing that went wrong here. Nothing is written after it, which would leave a gap.
    failed: Mutex<Option<FileFailure>>,
}

impl Progress {
    fn failed(&self) -> MutexGuard<'_, Option<FileFailure>> {
        self.failed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The file on this computer that a transfer writes or reads.
///
/// [`close`](Self::close) says when everything is done. Dropped without it, it is closed after what was
/// given to it is written.
pub(crate) struct Local {
    disk: Disk,
    /// Shared with the work that waits; none once it is closed.
    file: Option<Arc<File>>,
    progress: Arc<Progress>,
    room: Arc<Semaphore>,
}

impl Local {
    /// A transfer that begins at `offset`.
    pub(crate) fn new(disk: Disk, file: File, offset: u64) -> Self {
        Self {
            disk,
            file: Some(Arc::new(file)),
            progress: Arc::new(Progress {
                arrived: AtomicU64::new(offset),
                failed: Mutex::new(None),
            }),
            room: Arc::new(Semaphore::new(WAITING as usize)),
        }
    }

    /// Everything before this has arrived where it goes, without a gap.
    pub(crate) fn arrived(&self) -> u64 {
        self.progress.arrived.load(Ordering::Relaxed)
    }

    /// For an upload, which knows itself how far the server is.
    pub(crate) fn set_arrived(&self, bytes: u64) {
        self.progress.arrived.store(bytes, Ordering::Relaxed);
    }

    fn file(&self) -> Result<Arc<File>, FileFailure> {
        self.file.clone().ok_or(FileFailure::Lost)
    }

    /// Goes to `offset`. With `cut`, what an earlier transfer wrote behind it is taken away: it may be of
    /// another content than what comes now.
    ///
    /// # Errors
    ///
    /// [`FileFailure::Changed`] if the file is shorter than that, so that no hole is made; or the system's.
    pub(crate) async fn go_to(&self, offset: u64, cut: bool) -> Result<(), FileFailure> {
        let file = self.file()?;
        let going = self.disk.run(move || {
            let mut file = &*file;
            // Not by its attributes: a handle that may only write cannot ask for them on Windows.
            let length = file.seek(SeekFrom::End(0))?;
            if length < offset {
                return Ok(false);
            }
            if cut && length > offset {
                file.set_len(offset)?;
            }
            file.seek(SeekFrom::Start(offset)).map(|_| true)
        });
        match going.await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(FileFailure::Changed),
            Ok(Err(error)) => Err(failure(&error)),
            Err(_) => Err(FileFailure::Lost),
        }
    }

    /// Gives `piece` to be written. Waits only while too much is waiting already.
    ///
    /// # Errors
    ///
    /// What went wrong with an earlier piece.
    pub(crate) async fn write(&self, piece: Vec<u8>) -> Result<(), FileFailure> {
        let counted = u32::try_from(piece.len()).unwrap_or(WAITING);
        let room = Arc::clone(&self.room)
            .acquire_many_owned(counted.clamp(LEAST_COUNTED, WAITING))
            .await
            .map_err(|_| FileFailure::Lost)?;
        if let Some(why) = self.progress.failed().clone() {
            return Err(why);
        }
        let (file, progress) = (self.file()?, Arc::clone(&self.progress));
        // Not waited for: the next piece, or the close, tells how it went.
        drop(self.disk.run(move || {
            if progress.failed().is_some() {
                return;
            }
            match (&*file).write_all(&piece) {
                Ok(()) => {
                    progress
                        .arrived
                        .fetch_add(piece.len() as u64, Ordering::Relaxed);
                }
                Err(error) => *progress.failed() = Some(failure(&error)),
            }
            drop(room);
        }));
        Ok(())
    }

    /// Begins to read the next piece. It is empty at the end of the file.
    pub(crate) fn read(&self) -> Result<Reading, FileFailure> {
        let file = self.file()?;
        Ok(Reading(self.disk.run(move || {
            let mut piece = Vec::with_capacity(PIECE);
            (&*file).take(PIECE as u64).read_to_end(&mut piece)?;
            Ok(piece)
        })))
    }

    /// Waits until everything is written and the file is closed.
    ///
    /// It is not forced to the disk: the worker's lock has no call for that in a session without a folder.
    /// The main process, which made the file, does it.
    ///
    /// # Errors
    ///
    /// What went wrong with a piece.
    pub(crate) async fn close(&mut self) -> Result<(), FileFailure> {
        if let Some(file) = self.file.take() {
            // The last one of it: what was given before has dropped its own by then.
            let _ = self.disk.run(move || drop(file)).await;
        }
        match self.progress.failed().clone() {
            Some(why) => Err(why),
            None => Ok(()),
        }
    }
}

impl Drop for Local {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            drop(self.disk.run(move || drop(file)));
        }
    }
}

/// A piece that is being read.
pub(crate) struct Reading(oneshot::Receiver<io::Result<Vec<u8>>>);

impl Reading {
    /// # Errors
    ///
    /// The system's.
    pub(crate) async fn piece(self) -> Result<Vec<u8>, FileFailure> {
        match self.0.await {
            Ok(Ok(piece)) => Ok(piece),
            Ok(Err(error)) => Err(failure(&error)),
            Err(_) => Err(FileFailure::Lost),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    fn writable(path: &Path) -> File {
        File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }

    #[tokio::test]
    async fn everything_is_done_once_and_in_order() {
        let disk = Disk::default();
        let seen = Arc::new(Mutex::new(Vec::new()));
        for number in 0..100 {
            let seen = Arc::clone(&seen);
            drop(disk.run(move || seen.lock().unwrap().push(number)));
        }
        assert_eq!(disk.run(|| 7).await, Ok(7));
        assert_eq!(*seen.lock().unwrap(), (0..100).collect::<Vec<_>>());
        // And again after it had nothing to do.
        assert_eq!(disk.run(|| 8).await, Ok(8));
    }

    #[test]
    fn without_a_runtime_it_is_done_at_once() {
        let disk = Disk::default();
        assert_eq!(disk.run(|| 7).try_recv(), Ok(7));
    }

    #[tokio::test]
    async fn a_file_is_gone_on_with_and_nothing_of_before_stays_behind() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("made-up.bin");
        std::fs::write(&path, b"abcdefgh").unwrap();
        let mut local = Local::new(Disk::default(), writable(&path), 3);
        local.go_to(3, true).await.unwrap();
        local.write(b"XY".to_vec()).await.unwrap();
        local.close().await.unwrap();
        assert_eq!(local.arrived(), 5);
        assert_eq!(std::fs::read(&path).unwrap(), b"abcXY");
        // After its end nothing is taken.
        assert_eq!(local.write(vec![1]).await, Err(FileFailure::Lost));
    }

    #[tokio::test]
    async fn no_hole_is_made() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("made-up.bin");
        std::fs::write(&path, b"abc").unwrap();
        let local = Local::new(Disk::default(), writable(&path), 4);
        assert_eq!(local.go_to(4, true).await, Err(FileFailure::Changed));
        drop(local);
        assert_eq!(std::fs::read(&path).unwrap(), b"abc");
    }

    #[tokio::test]
    async fn what_cannot_be_written_is_told_and_counts_for_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("made-up.bin");
        std::fs::write(&path, b"").unwrap();
        // Open to be read only.
        let mut local = Local::new(Disk::default(), File::open(&path).unwrap(), 0);
        local.write(vec![1; 10]).await.unwrap();
        assert!(matches!(
            local.close().await,
            Err(FileFailure::LocalDisk(_))
        ));
        assert_eq!(local.arrived(), 0);
    }

    #[tokio::test]
    async fn a_slow_disk_holds_back_who_gives_it_pieces() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("made-up.bin");
        let disk = Disk::default();
        let (go_on, stuck) = std::sync::mpsc::channel::<()>();
        drop(disk.run(move || stuck.recv()));
        let mut local = Local::new(disk, writable(&path), 0);
        // Small pieces count as 32 KiB each.
        for _ in 0..WAITING / LEAST_COUNTED {
            local.write(vec![1; 10]).await.unwrap();
        }
        let next = timeout(Duration::from_millis(50), local.write(vec![1; 10]));
        assert!(next.await.is_err());
        go_on.send(()).unwrap();
        local.write(vec![1; 10]).await.unwrap();
        local.close().await.unwrap();
        assert_eq!(local.arrived(), u64::from(WAITING / LEAST_COUNTED + 1) * 10);
    }

    #[tokio::test]
    async fn a_file_is_read_to_its_end() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("made-up.bin");
        let whole: Vec<u8> = (0..PIECE + 1000).map(|at| (at % 251) as u8).collect();
        std::fs::write(&path, &whole).unwrap();
        let local = Local::new(Disk::default(), File::open(&path).unwrap(), 10);
        local.go_to(10, false).await.unwrap();
        let mut read = Vec::new();
        loop {
            let piece = local.read().unwrap().piece().await.unwrap();
            if piece.is_empty() {
                break;
            }
            read.extend(piece);
        }
        assert_eq!(read, whole[10..]);
    }
}
