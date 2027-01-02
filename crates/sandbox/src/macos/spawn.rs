//! Starting a worker, waiting for it and ending it (docs/PORT.md 5.2 and 5.4).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

use super::inspect::m1_inspect;
use super::program::WorkerProgram;
use super::{raw, watch};
use crate::{
    CHANNEL_NUMBER, EndSignal, FIRST_FOLDER_NUMBER, InspectError, OwnedRaw, SpawnError,
    SystemWorker, WorkerCommand, WorkerExit,
};

/// The exit codes that the crash handler leaves: 128 and the signal's number (`hygiene`).
const CRASHED: std::ops::RangeInclusive<i32> = 129..=159;

/// See [`WorkerCommand::spawn`], which checked the numbers.
pub(crate) fn start(command: WorkerCommand) -> Result<Worker, SpawnError> {
    let WorkerCommand {
        program,
        args,
        channel,
        folders,
        // The worker limits itself.
        role: _,
        session: _,
    } = command;
    let text = |bytes: &[u8], what| CString::new(bytes).map_err(|_| SpawnError::NulByte { what });
    let path = text(program.real().as_os_str().as_bytes(), "the program path")?;
    let mut arguments = vec![text(
        program.path().as_os_str().as_bytes(),
        "the program path",
    )?];
    for arg in &args {
        arguments.push(text(arg.as_bytes(), "an argument")?);
    }

    let channel = channel.ok_or(SpawnError::NoChannel)?;
    let has_folders = !folders.is_empty();
    let mut given: Vec<(OwnedFd, i32)> = vec![(channel, CHANNEL_NUMBER)];
    given.extend(
        folders
            .into_iter()
            .map(|folder| folder.handle)
            .zip(FIRST_FOLDER_NUMBER..),
    );
    let handed = out_of_the_way(given)?;

    same(&program)?;
    let pid = raw::spawn(&path, &arguments, &handed).map_err(SpawnError::Create)?;
    // From here on an early return ends and collects it.
    let worker = Worker {
        pid,
        has_folders,
        exit: None,
    };
    same(&program)?;
    Ok(worker)
}

/// The program's path must still lead to the file that was checked.
fn same(program: &WorkerProgram) -> Result<(), SpawnError> {
    match program.unchanged() {
        Ok(true) => Ok(()),
        Ok(false) => Err(SpawnError::ProgramChanged),
        Err(source) => Err(SpawnError::Prepare {
            what: "examining the worker program",
            source,
        }),
    }
}

/// Copies each descriptor to a number above all that the worker gets, so that placing one never
/// overwrites another that is still to be placed. The originals are closed.
fn out_of_the_way(given: Vec<(OwnedFd, i32)>) -> Result<Vec<(OwnedFd, i32)>, SpawnError> {
    let above = given
        .iter()
        .map(|(_, number)| number.saturating_add(1))
        .max()
        .unwrap_or(CHANNEL_NUMBER);
    given
        .into_iter()
        .map(|(fd, number)| {
            rustix::io::fcntl_dupfd_cloexec(fd.as_fd(), above)
                .map(|copy| (copy, number))
                .map_err(|errno| SpawnError::Prepare {
                    what: "moving a descriptor out of the way",
                    source: errno.into(),
                })
        })
        .collect()
}

/// A started worker. Its number stays its own until it is collected, and only this type collects
/// it: ending takes `&self` and collecting `&mut self`, so the two never meet.
#[derive(Debug)]
pub(crate) struct Worker {
    pid: Pid,
    has_folders: bool,
    exit: Option<WorkerExit>,
}

impl SystemWorker for Worker {
    fn id(&self) -> u32 {
        self.pid.as_raw_nonzero().get().unsigned_abs()
    }

    fn peer(&self) -> io::Result<Option<OwnedRaw>> {
        Ok(None)
    }

    fn inspect(&self) -> Result<(), InspectError> {
        if self.exit.is_some() {
            return Err(InspectError::Ended);
        }
        m1_inspect(self.pid, self.has_folders)
    }

    /// **Rests on M2**: right after the end is signalled the system may not let the worker be
    /// collected yet, and this says `None`. The caller asks again.
    fn try_wait(&mut self) -> io::Result<Option<WorkerExit>> {
        if self.exit.is_none() {
            self.exit = collect(self.pid, WaitOptions::NOHANG)?;
        }
        Ok(self.exit)
    }

    fn kill(&self) -> io::Result<()> {
        if self.exit.is_some() {
            return Ok(());
        }
        match kill_process(self.pid, Signal::KILL) {
            // ESRCH: it has ended and waits to be collected.
            Ok(()) | Err(Errno::SRCH) => Ok(()),
            Err(errno) => Err(errno.into()),
        }
    }

    fn end_signal(&self) -> io::Result<EndSignal> {
        // Once it is collected, its number may be another process's.
        if self.exit.is_none()
            && let Some(queue) = watch::m2_watch(self.pid)?
        {
            return Ok(queue);
        }
        watch::m2_ended_already()
    }
}

/// What is written down for a worker that somebody else collected: how it ended is lost.
const COLLECTED_ELSEWHERE: WorkerExit = WorkerExit::Crashed(0);

/// Collects `pid` if it has ended.
///
/// `ECHILD` means that it has ended and somebody else collected it, which nothing in Asya Connect may
/// do. Then its number may soon be another process's, so it counts as ended, and nothing is ever sent
/// to that number again.
fn collect(pid: Pid, options: WaitOptions) -> io::Result<Option<WorkerExit>> {
    loop {
        match waitpid(Some(pid), options) {
            Ok(ended) => {
                return Ok(ended.and_then(|(_, status)| {
                    to_exit(status.exit_status(), status.terminating_signal())
                }));
            }
            Err(Errno::INTR) => {}
            Err(Errno::CHILD) => return Ok(Some(COLLECTED_ELSEWHERE)),
            Err(errno) => return Err(errno.into()),
        }
    }
}

/// What the code or the signal of a worker's end means. Its crash handler leaves a code.
fn to_exit(code: Option<i32>, signal: Option<i32>) -> Option<WorkerExit> {
    match code {
        Some(code) if CRASHED.contains(&code) => Some(WorkerExit::Crashed(i64::from(code - 128))),
        Some(code) => Some(WorkerExit::Exited(code)),
        None => signal.map(|signal| WorkerExit::Crashed(i64::from(signal))),
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.exit.is_some() {
            return;
        }
        let _ = self.kill();
        if let Ok(Some(_)) = self.try_wait() {
            return;
        }
        // Not gone yet: collect it on a thread of its own rather than block the caller, which may
        // be an async runtime's. If no thread can be started, it stays a dead entry in the
        // system's list until Asya Connect ends; there is nothing better to do.
        let pid = self.pid;
        let _ = std::thread::Builder::new()
            .name("connect-reap".to_owned())
            .spawn(move || collect(pid, WaitOptions::empty()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    #[test]
    fn a_handled_crash_is_a_crash() {
        let code = |code| to_exit(Some(code), None);
        for ordinary in [0, 1, 70, 101, 128, 160, 255] {
            assert_eq!(code(ordinary), Some(WorkerExit::Exited(ordinary)));
        }
        assert_eq!(code(128 + 11), Some(WorkerExit::Crashed(11)));
        assert_eq!(code(159), Some(WorkerExit::Crashed(31)));
        assert_eq!(to_exit(None, Some(9)), Some(WorkerExit::Crashed(9)));
        assert_eq!(to_exit(None, None), None);
    }

    #[test]
    fn descriptors_are_moved_above_every_number_given() {
        let open = || OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let moved = out_of_the_way(vec![(open(), 3), (open(), 4), (open(), 5)]).unwrap();
        assert_eq!(
            moved.iter().map(|(_, number)| *number).collect::<Vec<_>>(),
            [3, 4, 5]
        );
        assert!(moved.iter().all(|(fd, _)| fd.as_raw_fd() > 5));
    }

    #[test]
    fn a_worker_that_somebody_else_collected_has_ended() {
        let program = WorkerProgram::open("/usr/bin/true").unwrap();
        let channel = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let mut worker = start(WorkerCommand::new(&program).channel(channel)).unwrap();
        waitpid(Some(worker.pid), WaitOptions::empty()).unwrap();
        assert_eq!(worker.try_wait().unwrap(), Some(COLLECTED_ELSEWHERE));
        assert!(matches!(worker.inspect(), Err(InspectError::Ended)));
        // From here on nothing asks the system about that number.
        worker.kill().unwrap();
        assert_eq!(worker.try_wait().unwrap(), Some(COLLECTED_ELSEWHERE));
    }

    #[test]
    fn a_worker_is_collected_once_and_remembered() {
        let program = WorkerProgram::open("/usr/bin/true").unwrap();
        let channel = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let mut worker = start(WorkerCommand::new(&program).channel(channel)).unwrap();
        let queue = worker.end_signal().unwrap();
        assert!(raw::take_event(&queue, Some(Duration::from_secs(5))).unwrap());
        let started = Instant::now();
        let exit = loop {
            if let Some(exit) = worker.try_wait().unwrap() {
                break exit;
            }
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(exit, WorkerExit::Exited(0));
        assert_eq!(worker.try_wait().unwrap(), Some(exit));
        worker.kill().unwrap();
        assert!(matches!(worker.inspect(), Err(InspectError::Ended)));
        let after = worker.end_signal().unwrap();
        assert!(raw::take_event(&after, Some(Duration::ZERO)).unwrap());
    }
}
