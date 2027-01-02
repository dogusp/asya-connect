//! Windows: the system's list of processes.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use asya_connect_core::{ProcessError, StartError};
use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

/// The code of a process that called `abort`: `STATUS_STACK_BUFFER_OVERRUN`, which is what Windows calls
/// every `__fastfail`.
pub const ABORTED: i64 = 0xC000_0409;

/// There is no reduced lock: a report that lacks anything is no lock.
pub fn refused_as_reduced(error: &StartError) -> bool {
    matches!(error, StartError::Process(ProcessError::NoLock))
}

/// Whether process `pid` has ended.
pub fn process_gone(pid: u32) -> bool {
    // SAFETY: the call takes numbers only; the result is checked and owned here alone.
    let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if process.is_null() {
        return true;
    }
    // SAFETY: just opened, and owned by nobody else.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    // SAFETY: an open handle that may be waited for; this does not wait.
    unsafe { WaitForSingleObject(process.as_raw_handle(), 0) != WAIT_TIMEOUT }
}

/// The children of this process.
pub fn children() -> Vec<u32> {
    // SAFETY: the call takes numbers only; the result is checked and owned here alone.
    let list = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    assert_ne!(list, INVALID_HANDLE_VALUE, "a list of the processes");
    // SAFETY: just made, and owned by nobody else.
    let list = unsafe { OwnedHandle::from_raw_handle(list) };
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).expect("a small structure"),
        ..PROCESSENTRY32W::default()
    };
    let mut children = Vec::new();
    // SAFETY: the list is open, and the structure writable and as large as it says.
    let mut more = unsafe { Process32FirstW(list.as_raw_handle(), &mut entry) };
    while more != 0 {
        if entry.th32ParentProcessID == std::process::id() && !process_gone(entry.th32ProcessID) {
            children.push(entry.th32ProcessID);
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(list.as_raw_handle(), &mut entry) };
    }
    children
}

/// Not counted: the system's own threads open and close handles at any time, so a list would show
/// nothing. Whoever asks says so aloud.
pub fn open_handles() -> Option<Vec<String>> {
    None
}
