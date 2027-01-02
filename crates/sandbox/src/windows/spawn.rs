//! Starting a worker in its lock, waiting for it and ending it (docs/PORT.md 3.2 and 3.5).

use std::ffi::OsString;
use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};

use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::PROCESS_DUP_HANDLE;

use super::command_line::command_line;
use super::inspect::inspect;
use super::parts::{Parts, further_bits};
use super::raw::{self, Sid, Start, Wide};
use crate::{
    EndSignal, InspectError, LockPart, OwnedRaw, SpawnError, SystemWorker, WorkerCommand,
    WorkerExit,
};

/// The exit code of a worker that we ended. It has the shape of an error of our own (the third bit
/// says that it is not Microsoft's), so it reads as an end from outside and as no exception of
/// Windows.
const ENDED_BY_US: u32 = 0xE0A5_7A00;
/// From here on an exit code is an exception's: a warning or an error of the system.
const EXCEPTIONS: u32 = 0x8000_0000;

/// See [`WorkerCommand::spawn`]. The worker gets one more argument, its last: `--channel=` and the
/// value of its channel's handle.
pub(crate) fn start(command: WorkerCommand) -> Result<Worker, SpawnError> {
    let WorkerCommand {
        program,
        mut args,
        channel,
        folders,
        role,
        // No limit depends on it here (`open_files.rs`).
        session: _,
        without,
    } = command;
    if !folders.is_empty() {
        return Err(SpawnError::Folders {
            count: folders.len(),
        });
    }
    let channel = channel.ok_or(SpawnError::NoChannel)?;
    let prepare = |what| move |source| SpawnError::Prepare { what, source };
    let parts = Parts::without(without);
    let made = program.made(parts)?;
    let job = worker_job(parts, role.memory()).map_err(prepare("the worker's job"))?;

    let mitigations = mitigations(parts).map_err(prepare("the mitigation policies"))?;
    let process_access = made
        .process_access()
        .map_err(prepare("the worker's access list"))?;
    let thread_access = made
        .thread_access()
        .map_err(prepare("the access list of the worker's thread"))?;

    // Only an inheritable handle can be inherited, and it has the same value over there. This one
    // exists for the moment of the start alone, and whoever starts a program in that moment and
    // hands on every inheritable handle would hand on this one too: hence the lock, which goes
    // after the handle.
    let starting = crate::starting();
    let inherited =
        raw::duplicate(&channel, None, true).map_err(prepare("the worker's end of the channel"))?;
    args.push(OsString::from(format!(
        "--channel={}",
        inherited.as_raw_handle().addr()
    )));
    let line = Wide::new(command_line(program.path().as_os_str(), &args)).map_err(|_| {
        SpawnError::NulByte {
            what: "an argument or the program path",
        }
    })?;

    let started = raw::start(Start {
        token: made.tokens.as_ref().map(|tokens| &tokens.process),
        program: &made.program,
        line,
        folder: &made.folder,
        environment: &made.environment,
        container: parts.has(LockPart::Container).then_some(&made.container),
        inherits: Some(&inherited),
        job: &job,
        no_children: parts.has(LockPart::Mitigation(
            crate::WindowsFacts::MITIGATION_NO_CHILD_PROCESS,
        )),
        mitigations,
        process_access: &process_access,
        thread_access: &thread_access,
    })
    .map_err(SpawnError::Create)?;
    drop(inherited);
    drop(starting);
    // From here on an early return ends it.
    let worker = Worker {
        process: started.process,
        thread: started.thread,
        job,
        id: started.id,
        container: made.container.clone(),
        memory: role.memory(),
        exit: None,
    };
    // Before its first instruction, and before it gets the start token. Its end of the channel it has
    // inherited already; nothing was sent on it, and a process that never runs reads nothing.
    program.w1_runs_in(&worker.process)?;
    if let Some(tokens) = &made.tokens {
        w1_give_start_token(&worker.thread, &tokens.start)
            .map_err(prepare("giving the worker the token it starts with"))?;
    }
    raw::resume(&worker.thread).map_err(prepare("letting the worker run"))?;
    Ok(worker)
}

/// The mitigation policies to start a worker with on this Windows, both numbers.
fn mitigations(parts: Parts) -> io::Result<[u64; 2]> {
    let [_, supported] = raw::supported_mitigations()?;
    Ok([
        parts.creation_bits(),
        further_bits(parts, raw::build()?, supported),
    ])
}

/// A job for one worker that may take `memory` bytes.
fn worker_job(parts: Parts, memory: u64) -> io::Result<OwnedHandle> {
    let job = raw::create_job()?;
    if parts.has(LockPart::Job) {
        raw::limit_job(&job, memory)?;
        // Jobs are inside one another only if neither has these limits, and a terminal or a
        // development tool may have put us into one. Nothing rests on them: that the window part
        // of the kernel is off closes the same things, and is demanded of every worker.
        if !raw::in_a_job()? {
            raw::limit_windows(&job)?;
        }
    }
    Ok(job)
}

/// Lets the suspended worker's first thread act with the start token, and looks whether the system
/// took the power out of it on the way: then the worker could not load its libraries, and would end
/// without a word.
///
/// **Rests on W1**: that the system leaves the token as it is.
fn w1_give_start_token(thread: &OwnedHandle, token: &OwnedHandle) -> io::Result<()> {
    raw::act_with(thread, token)?;
    let given =
        raw::thread_token(thread)?.ok_or_else(|| io::Error::other("the thread has no token"))?;
    if raw::can_act(&given)? {
        Ok(())
    } else {
        Err(io::Error::other(
            "Windows does not let a thread act with it",
        ))
    }
}

/// A started worker. Its handles stand for the process itself, so nothing here can ever reach
/// another one that got its number.
#[derive(Debug)]
pub(crate) struct Worker {
    process: OwnedHandle,
    /// The first thread.
    thread: OwnedHandle,
    /// Nobody else has a handle to it: when it is closed, however that comes, the worker ends.
    job: OwnedHandle,
    id: u32,
    container: Sid,
    /// How much memory it may take.
    memory: u64,
    exit: Option<WorkerExit>,
}

impl SystemWorker for Worker {
    fn id(&self) -> u32 {
        self.id
    }

    /// The process, with the one right to copy handles into it.
    fn peer(&self) -> io::Result<Option<OwnedRaw>> {
        raw::duplicate(&self.process, Some(PROCESS_DUP_HANDLE), false).map(Some)
    }

    fn inspect(&self) -> Result<(), InspectError> {
        if self.exit.is_some() {
            return Err(InspectError::Ended);
        }
        inspect(
            &self.process,
            &self.thread,
            &self.job,
            &self.container,
            self.memory,
        )
    }

    fn try_wait(&mut self) -> io::Result<Option<WorkerExit>> {
        if self.exit.is_none() && raw::has_ended(&self.process)? {
            self.exit = Some(to_exit(raw::exit_code(&self.process)?));
        }
        Ok(self.exit)
    }

    fn kill(&self) -> io::Result<()> {
        if self.exit.is_some() {
            return Ok(());
        }
        raw::end_job(&self.job, ENDED_BY_US)
    }

    /// The process, with the one right to wait for it.
    fn end_signal(&self) -> io::Result<EndSignal> {
        raw::duplicate(&self.process, Some(SYNCHRONIZE), false)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Windows collects a process with its last handle, so there is nothing to wait for. If this
        // fails, closing the job ends the worker right after.
        let _ = self.kill();
    }
}

/// What the exit code of a worker means. It cannot be told from outside whether a program ended
/// itself with the code of an exception; a worker's own codes are small numbers.
fn to_exit(code: u32) -> WorkerExit {
    if code >= EXCEPTIONS {
        WorkerExit::Crashed(i64::from(code))
    } else {
        WorkerExit::Exited(code.cast_signed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DirAccess, GrantedFolder, WorkerProgram};

    #[test]
    fn an_exit_code_says_whether_it_crashed() {
        for code in [0, 1, 101, 0x7FFF_FFFF] {
            assert_eq!(to_exit(code), WorkerExit::Exited(code.cast_signed()));
        }
        // A breakpoint, an access violation, `abort`, and our own end.
        for code in [0x8000_0003, 0xC000_0005, 0xC000_0409, ENDED_BY_US] {
            assert_eq!(to_exit(code), WorkerExit::Crashed(code.into()));
        }
    }

    fn command() -> WorkerCommand {
        let system = raw::system_folder().unwrap();
        let program = WorkerProgram::open(system.join("whoami.exe")).unwrap();
        WorkerCommand::new(&program).channel(some_handle())
    }

    fn some_handle() -> OwnedHandle {
        let system = raw::system_folder().unwrap();
        std::fs::File::open(system.join("ntdll.dll"))
            .unwrap()
            .into()
    }

    #[test]
    fn a_folder_starts_nothing() {
        let folder = GrantedFolder {
            handle: some_handle(),
            path: r"C:\Windows".into(),
            access: DirAccess::ReadOnly,
        };
        assert!(matches!(
            command().folder(folder).spawn(),
            Err(SpawnError::Folders { count: 1 })
        ));
    }

    /// While somebody else starts a program, no handle of a worker can be inherited.
    #[test]
    fn a_worker_waits_for_the_start_of_another_program() {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        use std::time::Duration;
        let starting = crate::starting();
        let (done, wait) = channel();
        let command = command();
        let thread = std::thread::spawn(move || {
            let started = command.spawn();
            done.send(()).unwrap();
            drop(started.unwrap());
        });
        assert_eq!(
            wait.recv_timeout(Duration::from_secs(2)),
            Err(RecvTimeoutError::Timeout)
        );
        drop(starting);
        wait.recv_timeout(Duration::from_secs(20)).unwrap();
        thread.join().unwrap();
    }

    #[test]
    fn a_zero_in_an_argument_starts_nothing() {
        assert!(matches!(
            command().arg("a\0b").spawn(),
            Err(SpawnError::NulByte { .. })
        ));
    }
}
