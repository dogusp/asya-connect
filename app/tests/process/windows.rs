//! Windows: what the process's access list gives, asked as another program of the user would.

use asya_connect::process;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE,
};

fn opens(rights: u32) -> bool {
    // SAFETY: no pointers; the handle is closed below and used for nothing.
    let handle = unsafe { OpenProcess(rights, 0, std::process::id()) };
    if handle.is_null() {
        return false;
    }
    // SAFETY: the handle is from above, is open, and is closed once.
    unsafe { CloseHandle(handle) };
    true
}

#[test]
fn hardening_keeps_the_users_other_programs_out() {
    assert!(opens(PROCESS_VM_READ), "before, it is open to them");
    process::harden().expect("hardening");
    for rights in [
        PROCESS_VM_READ,
        PROCESS_VM_WRITE,
        PROCESS_CREATE_THREAD,
        PROCESS_DUP_HANDLE,
    ] {
        assert!(!opens(rights), "{rights:#x}");
    }
    // The Task Manager still knows it.
    assert!(opens(PROCESS_QUERY_LIMITED_INFORMATION));
}
