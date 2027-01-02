//! Jobs: what holds a worker to one process and ends it with the main process.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::{check, own, size};

/// It ends with its last handle, which the main process has; it has one process, whose memory is
/// limited; and a crash ends it without asking anybody.
const WANTED: JOB_OBJECT_LIMIT = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    | JOB_OBJECT_LIMIT_PROCESS_MEMORY
    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

/// With either of these a child process could be outside.
const UNWANTED: JOB_OBJECT_LIMIT =
    JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;

/// All that a job can keep from windows, the clipboard and the desktop.
const ALL_WINDOW_LIMITS: u32 = JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;

/// What a job says about its limits.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JobLimits {
    flags: JOB_OBJECT_LIMIT,
    processes: u32,
    /// How many bytes of memory each process may have committed.
    memory: u64,
}

impl JobLimits {
    /// The limits of this job.
    pub(crate) fn of(job: &OwnedHandle) -> io::Result<Self> {
        limits(job.as_raw_handle())
    }

    /// Whether they are those of a worker that may take `memory` bytes.
    pub(crate) fn hold(self, memory: u64) -> bool {
        self.flags & WANTED == WANTED
            && self.flags & UNWANTED == 0
            && self.processes == 1
            && (1..=memory).contains(&self.memory)
    }
}

/// A job that ends its processes when its last handle is closed, without a name by which another
/// program could find it. The handle cannot be inherited.
pub(crate) fn create_job() -> io::Result<OwnedHandle> {
    // SAFETY: no attributes and no name. The handle is ours.
    let job = unsafe { own(CreateJobObjectW(null(), null())) }?;
    set_limits(&job, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0, 0)?;
    Ok(job)
}

/// Gives a job the limits of a worker that may take `memory` bytes: what it has committed is counted,
/// whether it uses it or not.
pub(crate) fn limit_job(job: &OwnedHandle, memory: u64) -> io::Result<()> {
    set_limits(job, WANTED, 1, memory)
}

fn set_limits(
    job: &OwnedHandle,
    flags: JOB_OBJECT_LIMIT,
    processes: u32,
    memory: u64,
) -> io::Result<()> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = flags;
    limits.BasicLimitInformation.ActiveProcessLimit = processes;
    limits.ProcessMemoryLimit =
        usize::try_from(memory).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: an open job, and the structure that belongs to this class with its size.
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size(&limits),
        )
    })
}

/// Keeps a job's processes from windows, the clipboard and the desktop. Jobs with these limits
/// cannot be inside one another.
pub(crate) fn limit_windows(job: &OwnedHandle) -> io::Result<()> {
    let limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: ALL_WINDOW_LIMITS,
    };
    // SAFETY: an open job, and the structure that belongs to this class with its size.
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicUIRestrictions,
            (&raw const limits).cast(),
            size(&limits),
        )
    })
}

/// The limits of the job this process is in; of the innermost, if they are inside one another.
pub(crate) fn own_job_limits() -> io::Result<JobLimits> {
    limits(null_mut())
}

fn limits(job: HANDLE) -> io::Result<JobLimits> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: a job or the one of this process, and the structure that belongs to this class with
    // its size.
    check(unsafe {
        QueryInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw mut limits).cast(),
            size(&limits),
            null_mut(),
        )
    })?;
    Ok(JobLimits {
        flags: limits.BasicLimitInformation.LimitFlags,
        processes: limits.BasicLimitInformation.ActiveProcessLimit,
        memory: limits.ProcessMemoryLimit as u64,
    })
}

/// Whether this process is in a job itself: a terminal or a build tool may have put it there.
pub(crate) fn in_a_job() -> io::Result<bool> {
    // SAFETY: a number that stands for this process. No job means "any".
    unsafe { is_in(GetCurrentProcess(), null_mut()) }
}

/// Whether `process` is in `job`.
pub(crate) fn in_job(process: &OwnedHandle, job: &OwnedHandle) -> io::Result<bool> {
    // SAFETY: two open handles.
    unsafe { is_in(process.as_raw_handle(), job.as_raw_handle()) }
}

/// # Safety
/// Both are open handles, or the numbers that the system documents in their place.
unsafe fn is_in(process: HANDLE, job: HANDLE) -> io::Result<bool> {
    let mut answer = 0;
    // SAFETY: the caller's promise, and a place for the answer.
    check(unsafe { IsProcessInJob(process, job, &mut answer) })?;
    Ok(answer != 0)
}

/// Ends every process in a job with this exit code. Not an error if there is none left.
pub(crate) fn end_job(job: &OwnedHandle, code: u32) -> io::Result<()> {
    // SAFETY: an open job.
    check(unsafe { TerminateJobObject(job.as_raw_handle(), code) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::ExitStatusExt;
    use std::process::{Command, ExitStatus};

    const MEMORY: u64 = 1 << 30;

    #[test]
    fn a_workers_job_has_its_limits_and_a_plain_one_does_not() {
        let job = create_job().unwrap();
        assert!(!JobLimits::of(&job).unwrap().hold(MEMORY));
        limit_job(&job, MEMORY).unwrap();
        assert!(JobLimits::of(&job).unwrap().hold(MEMORY));
        // A helper's limit is not a session's.
        assert!(!JobLimits::of(&job).unwrap().hold(MEMORY - 1));
        limit_windows(&job).unwrap();
        assert!(JobLimits::of(&job).unwrap().hold(MEMORY));
        end_job(&job, 1).unwrap();
    }

    #[test]
    fn each_limit_counts() {
        let whole = JobLimits {
            flags: WANTED,
            processes: 1,
            memory: MEMORY,
        };
        assert!(whole.hold(MEMORY));
        for bit in [
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        ] {
            let flags = WANTED & !bit;
            assert!(!JobLimits { flags, ..whole }.hold(MEMORY));
        }
        for bit in [
            JOB_OBJECT_LIMIT_BREAKAWAY_OK,
            JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        ] {
            let flags = WANTED | bit;
            assert!(!JobLimits { flags, ..whole }.hold(MEMORY));
        }
        assert!(
            !JobLimits {
                processes: 2,
                ..whole
            }
            .hold(MEMORY)
        );
        for memory in [0, MEMORY + 1] {
            assert!(!JobLimits { memory, ..whole }.hold(MEMORY));
        }
    }

    #[test]
    fn a_process_that_is_elsewhere_is_not_in_the_job() {
        let system = super::super::system_folder().unwrap();
        let mut child = Command::new(system.join("whoami.exe"))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let process = std::os::windows::io::AsHandle::as_handle(&child)
            .try_clone_to_owned()
            .unwrap();
        assert!(!in_job(&process, &create_job().unwrap()).unwrap());
        assert_eq!(child.wait().unwrap(), ExitStatus::from_raw(0));
    }
}
