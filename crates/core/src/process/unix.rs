//! Linux and macOS: a descriptor that becomes ready to read when the process ends, on Tokio's
//! reactor; the folders a worker gets; and the limit of open files.

use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use asya_connect_broker::{SharedFolder, raise_open_files};
use asya_connect_sandbox::{EndSignal, GrantedFolder};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// The end of a process, to wait for.
#[derive(Debug)]
pub(super) struct Ended(AsyncFd<OwnedFd>);

impl Ended {
    /// Inside a Tokio runtime with I/O. For reading only, which is what the signal is for.
    ///
    /// On macOS `signal` is a `kqueue`. **Rests on M2** (docs/PORT.md section 11): that the runtime,
    /// which waits with a `kqueue` itself, is told when that one becomes ready.
    pub(super) fn watch(signal: EndSignal) -> io::Result<Self> {
        // SAFETY: an `OwnedFd` is an open descriptor that stays open and the same until it is
        // dropped, and its `as_raw_fd` always returns that one.
        unsafe { AsyncFd::register_with_interest(signal, Interest::READABLE) }
            .map(Self)
            .map_err(|error| error.into_parts().1)
    }

    /// Returns once the process has ended, and at once every time after that.
    pub(super) async fn wait(&self) -> io::Result<()> {
        self.0.readable().await?.retain_ready();
        Ok(())
    }
}

/// Opens the folders in their order; with the path of the first that cannot be used.
pub(super) fn granted(
    folders: &[SharedFolder],
) -> Result<Vec<GrantedFolder>, (PathBuf, io::Error)> {
    folders
        .iter()
        .map(|folder| {
            GrantedFolder::open(&folder.path, super::access(folder))
                .map_err(|error| (folder.path.clone(), error))
        })
        .collect()
}

/// The most macOS lets a program ask for (`OPEN_MAX`).
const OPEN_FILES: u64 = 10_240;

/// By the broker, which gives a proxy command the limit back that there was before. The workers and the
/// helpers set one of their own with their lock.
pub(super) fn raise_open_files_limit() -> io::Result<()> {
    raise_open_files(OPEN_FILES)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use asya_connect_sandbox::{ReducedIsolation, WorkerCommand, WorkerProgram};
    use rustix::process::{Resource, getrlimit};

    use super::*;
    use crate::error::ProcessError;
    use crate::exit::WorkerExit;
    use crate::process::Process;
    use crate::process::tests::{LOCKED_IN, NOT_LOCKED_IN};

    #[test]
    fn this_process_gets_it() {
        raise_open_files_limit().expect("a soft limit may always be raised to the hard one");
        let now = getrlimit(Resource::Nofile);
        let wanted = now.maximum.map_or(OPEN_FILES, |most| most.min(OPEN_FILES));
        assert!(now.current.is_none_or(|current| current >= wanted));
    }

    /// A program of the system's that waits, or ends by itself, as a worker that is no worker.
    fn sleep(seconds: &str) -> Process {
        let path = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .find(|path| std::path::Path::new(path).exists())
            .expect("there is a sleep");
        let program = WorkerProgram::open(path).expect("it opens");
        let (_ours, theirs) = asya_connect_ipc::Channel::pair().expect("a channel");
        let worker = WorkerCommand::new(&program)
            .arg(seconds)
            .channel(theirs.into_raw())
            .spawn()
            .expect("it starts");
        Process::new(worker).expect("it is watched")
    }

    #[tokio::test]
    async fn one_that_ends_by_itself_was_not_ended_by_us() {
        let mut process = sleep("0");
        let exit = process.end(Some(Duration::from_secs(20))).await;
        assert_eq!(exit, WorkerExit::Ended);
        // Asked again it says the same, and ending it again does nothing.
        assert_eq!(process.end(None).await, WorkerExit::Ended);
    }

    #[tokio::test]
    async fn one_that_goes_on_is_ended() {
        let mut process = sleep("600");
        let started = std::time::Instant::now();
        assert_eq!(
            process.end(Some(Duration::from_millis(50))).await,
            WorkerExit::Killed
        );
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(process.end(None).await, WorkerExit::Killed);
    }

    /// What it says does not matter when the system says otherwise.
    #[tokio::test]
    async fn one_that_only_says_that_it_is_locked_in_is_ended() {
        let process = sleep("600");
        let id = i32::try_from(process.id()).expect("a process number");
        let refused = process.confirm(&LOCKED_IN, ReducedIsolation::Allow).await;
        assert!(
            matches!(refused, Err(ProcessError::NotConfined(_))),
            "{refused:?}"
        );
        // It was collected, so its number is nobody's (and not yet another one's).
        let id = rustix::process::Pid::from_raw(id).expect("a process number");
        assert_eq!(
            rustix::process::test_kill_process(id),
            Err(rustix::io::Errno::SRCH)
        );
    }

    #[tokio::test]
    async fn one_that_says_that_it_is_not_locked_in_is_ended() {
        let refused = sleep("600")
            .confirm(&NOT_LOCKED_IN, ReducedIsolation::Allow)
            .await;
        assert!(matches!(refused, Err(ProcessError::NoLock)), "{refused:?}");
    }

    #[test]
    fn a_folder_that_is_missing_is_named() {
        let root = tempfile::tempdir().expect("a folder");
        let folder = |path: PathBuf| SharedFolder {
            path,
            read_only: false,
        };
        let there = folder(root.path().to_owned());
        let missing = folder(root.path().join("missing"));
        let both = granted(&[there.clone(), missing.clone()]);
        assert!(
            matches!(&both, Err((path, _)) if *path == missing.path),
            "{both:?}"
        );
        assert_eq!(granted(&[there]).expect("it opens").len(), 1);
    }
}
