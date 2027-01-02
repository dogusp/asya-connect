//! The calls into the system that more than one part needs.

use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_lock::spawn::job;
use windows_lock::token::{self, PROCESS_TOKEN};
use windows_lock::win::{Failure, Result, Sid, check, own, raw, wide};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, LocalFree, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, TokenElevation};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, DETACHED_PROCESS, GetExitCodeProcess, PROCESS_INFORMATION,
    ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

/// What every file and folder of ours is called.
pub const MARK: &str = "asya-measure-w6";

pub fn elevated() -> Result<bool> {
    token::number(PROCESS_TOKEN, TokenElevation).map(|is| is != 0)
}

/// Opens a pipe as the product does: to read and write, and so that its server cannot act as us.
pub fn open_pipe(path: &str) -> Result<OwnedHandle> {
    let path = wide(path);
    // SAFETY: a string with its end mark, no attributes, no template.
    own(
        unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        },
        "CreateFileW",
    )
}

/// Whose a pipe is, asked as the product asks.
pub fn owner(pipe: &OwnedHandle) -> Result<Sid> {
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: an open pipe and places for the owner and for the description it lies in.
    let code = unsafe {
        GetSecurityInfo(
            raw(pipe),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(Failure::new("GetSecurityInfo", code));
    }
    let sid = if owner.is_null() {
        Err(Failure::new("the pipe has no owner", u32::MAX))
    } else {
        // SAFETY: the call succeeded, so this is a SID inside the description, which still lives.
        unsafe { Sid::copy(owner) }
    };
    // SAFETY: made by the call above, which says to free it so; once.
    unsafe { LocalFree(descriptor) };
    sid
}

/// An owner in words, without anybody's number, and whether the product trusts it (`w6_is_trusted` in
/// crates/platform/src/agent/windows.rs).
pub fn who(owner: &Sid, user: &Sid) -> Result<(bool, String)> {
    if owner == user {
        return Ok((true, "the user".to_owned()));
    }
    Ok(match owner.text()?.as_str() {
        "S-1-5-18" => (true, "Windows (S-1-5-18)".to_owned()),
        "S-1-5-32-544" => (true, "the administrators (S-1-5-32-544)".to_owned()),
        other if other.starts_with("S-1-5-21-") => (false, "another user".to_owned()),
        other => (false, other.to_owned()),
    })
}

/// A program of ours that was started and has not run. Dropping it ends it, also when we are killed.
pub struct Started {
    pub process: OwnedHandle,
    thread: OwnedHandle,
    pub id: u32,
    job: OwnedHandle,
}

impl Started {
    /// Without a console and with no handle of ours, in a job like the product's helper.
    pub fn suspended(program: &Path, arguments: &str) -> Result<Self> {
        let job = job(
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK
                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
            0,
        )?;
        let path = program.to_string_lossy();
        let mut line = wide(&format!("\"{path}\" {arguments}"));
        let path = wide(&path);
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..STARTUPINFOW::default()
        };
        let mut made = PROCESS_INFORMATION::default();
        // SAFETY: strings with their end marks, the second of our own to be written to; a structure with its
        // size and a place for the answer; the environment and the folder are ours.
        check(
            unsafe {
                CreateProcessW(
                    path.as_ptr(),
                    line.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    CREATE_SUSPENDED | DETACHED_PROCESS,
                    null(),
                    null(),
                    &startup,
                    &mut made,
                )
            },
            "CreateProcessW",
        )?;
        // Both are taken over before either can fail.
        let (process, thread) = (
            own(made.hProcess, "the process"),
            own(made.hThread, "its thread"),
        );
        let (process, thread) = (process?, thread?);
        // SAFETY: two handles of ours.
        let inside = check(
            unsafe { AssignProcessToJobObject(raw(&job), raw(&process)) },
            "AssignProcessToJobObject",
        );
        if let Err(failure) = inside {
            // SAFETY: our own process, which never ran.
            unsafe { TerminateProcess(raw(&process), 1) };
            return Err(failure);
        }
        Ok(Self {
            process,
            thread,
            id: made.dwProcessId,
            job,
        })
    }

    pub fn run(&self) -> Result<()> {
        // SAFETY: our own thread handle.
        if unsafe { ResumeThread(raw(&self.thread)) } == u32::MAX {
            return Err(Failure::last("ResumeThread"));
        }
        Ok(())
    }

    /// The exit code, or none if it still runs then.
    pub fn wait(&self, limit: Duration) -> Option<u32> {
        ended(&self.process, limit)
    }

    /// Ends it as the product does, by letting go of its job. Whether it was gone within five seconds.
    pub fn end(self) -> bool {
        let Self { process, job, .. } = self;
        drop(job);
        ended(&process, Duration::from_secs(5)).is_some()
    }
}

fn ended(process: &OwnedHandle, limit: Duration) -> Option<u32> {
    let limit = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
    let mut code = 0;
    // SAFETY: an open process and a place for the number.
    unsafe {
        (WaitForSingleObject(raw(process), limit) == WAIT_OBJECT_0
            && GetExitCodeProcess(raw(process), &mut code) != 0)
            .then_some(code)
    }
}

pub fn own_program() -> Result<PathBuf> {
    std::env::current_exe().map_err(|error| Failure::of("where this program is", &error))
}
