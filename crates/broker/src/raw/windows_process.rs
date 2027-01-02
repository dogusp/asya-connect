//! Windows: starting a program of the user's inside a job. The standard library can do neither thing
//! that matters here: it hands on every handle that is inheritable at that moment, and it starts a
//! process before it can be put into a job.

use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::{check, failed, own};

/// UTF-16 with its end mark. An error if there is a zero in the text, which would end it early.
fn text(text: impl IntoIterator<Item = u16>) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = text.into_iter().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

/// A job whose processes end with its last handle, which this process has: also when this process is
/// ended from outside. It has no name, and nothing in it may leave it.
pub(crate) fn job() -> io::Result<OwnedHandle> {
    // SAFETY: no attributes, so the handle is not inherited, and no name.
    let job = own(unsafe { CreateJobObjectW(null(), null()) })?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: an open job, and the structure that belongs to this class with its size.
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    })?;
    Ok(job)
}

/// Ends every process in a job. No error if there is none left.
pub(crate) fn end_job(job: &OwnedHandle) -> io::Result<()> {
    // SAFETY: an open job.
    check(unsafe { TerminateJobObject(job.as_raw_handle(), 1) })
}

/// Waits until a process has ended, and says with which code.
pub(crate) fn wait(process: &OwnedHandle) -> io::Result<u32> {
    // SAFETY: an open process.
    if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        return Err(failed());
    }
    let mut code = 0;
    // SAFETY: an open process and a place for the answer.
    check(unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) })?;
    Ok(code)
}

/// Starts `program` with this command line and this environment alone, in `folder` and inside `job` from
/// its first instruction, without a console window, with `stdio` as standard input, output and error
/// and no other handle of this process.
///
/// `environment`: each entry `NAME=value`, sorted by name.
pub(crate) fn start(
    program: &Path,
    line: Vec<u16>,
    environment: &[Vec<u16>],
    folder: &Path,
    job: &OwnedHandle,
    stdio: [OwnedHandle; 3],
) -> io::Result<OwnedHandle> {
    let wide = |path: &OsStr| text(path.encode_wide());
    let (program, folder) = (wide(program.as_os_str())?, wide(folder.as_os_str())?);
    let mut line = text(line)?;
    // Each entry ends with a zero, and the whole with one more; an empty one is two.
    let mut block = Vec::new();
    for entry in environment {
        block.extend(text(entry.iter().copied())?);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);

    // The lists below only point to these, so they are declared before them.
    let jobs: [HANDLE; 1] = [job.as_raw_handle()];
    let handles: [HANDLE; 3] = [
        stdio[0].as_raw_handle(),
        stdio[1].as_raw_handle(),
        stdio[2].as_raw_handle(),
    ];
    for handle in handles {
        // Only what can be inherited may be in the list. It is closed when this returns; whatever else
        // this process starts names its handles too, so none of them goes astray.
        // SAFETY: an open handle of this process.
        check(unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
    }
    let mut list = AttributeList::new(2)?;
    // SAFETY: both values live in this frame, which the list does not outlive.
    unsafe {
        list.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        list.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = handles;
    startup.lpAttributeList = list.list;
    let environment: *const c_void = block.as_ptr().cast();
    let mut made = PROCESS_INFORMATION::default();
    // SAFETY: texts and an environment with their end marks, a structure and a list whose values all
    // live until the call returns, and a command line of our own, which may be written to.
    check(unsafe {
        CreateProcessW(
            program.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment,
            folder.as_ptr(),
            (&raw const startup).cast(),
            &mut made,
        )
    })?;
    let process = own(made.hProcess);
    drop(own(made.hThread));
    process
}

/// `PROC_THREAD_ATTRIBUTE_LIST` in memory of our own.
struct AttributeList {
    /// Windows writes through this, so it was made from a mutable borrow of the room.
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    /// Where it points to: never touched again, only kept.
    _room: Vec<u64>,
}

impl AttributeList {
    /// With room for `count` entries.
    fn new(count: u32) -> io::Result<Self> {
        let mut length = 0;
        // SAFETY: asks for the length alone; that it "fails" is how it answers.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut length) };
        if length == 0 {
            return Err(failed());
        }
        let mut room = vec![0_u64; length.div_ceil(8)];
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = room.as_mut_ptr().cast();
        // SAFETY: the room has at least `length` bytes.
        check(unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut length) })?;
        Ok(Self { list, _room: room })
    }

    /// # Safety
    /// `handles` must outlive the list, which only points to them.
    unsafe fn set(&mut self, attribute: u32, handles: &[HANDLE]) -> io::Result<()> {
        // SAFETY: an initialised list with room for the entry, and a value with its length.
        check(unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                attribute as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                null_mut(),
                null(),
            )
        })
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: only an initialised list becomes this type.
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

/// The system's own reading of a command line.
#[cfg(test)]
pub(crate) fn arguments_in(line: Vec<u16>) -> Vec<std::ffi::OsString> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    let line = text(line).unwrap();
    let mut count = 0;
    // SAFETY: a text with its end mark and a place for the number.
    let list = unsafe { CommandLineToArgvW(line.as_ptr(), &mut count) };
    assert!(!list.is_null());
    let arguments = (0..usize::try_from(count).unwrap())
        .map(|index| {
            // SAFETY: the system made `count` pointers to texts that end with a zero.
            let text = unsafe { *list.add(index) };
            let length = (0..)
                // SAFETY: nothing behind the zero is read.
                .take_while(|at| unsafe { *text.add(*at) } != 0)
                .count();
            // SAFETY: these units were just read.
            std::ffi::OsString::from_wide(unsafe { std::slice::from_raw_parts(text, length) })
        })
        .collect();
    // SAFETY: the documentation names this function for it, and it is freed once.
    unsafe { LocalFree(list.cast()) };
    arguments
}
