//! Windows: Ctrl+Break, the one console event that can be sent to one group of processes only.

use std::os::windows::process::CommandExt as _;
use std::process::{Child, Command};

use windows_sys::Win32::System::Console::{
    AllocConsole, CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent,
};
use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

pub(super) const WAYS: [u32; 1] = [CTRL_BREAK_EVENT];

/// `STATUS_CONTROL_C_EXIT`.
pub(super) const ENDED_AT_ONCE: i32 = 0xc000_013a_u32.cast_signed();

/// In a group of its own, so that the event reaches neither these tests nor Cargo.
pub(super) fn prepare(child: &mut Command) {
    // SAFETY: no pointers. It fails when there is a console already, which is as good.
    unsafe { AllocConsole() };
    child.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

pub(super) fn ask(child: &Child, way: u32) {
    // SAFETY: no pointers. The group has the number of the child that leads it, which still runs or is
    // at least not waited for yet.
    let sent = unsafe { GenerateConsoleCtrlEvent(way, child.id()) };
    assert_ne!(sent, 0, "{}", std::io::Error::last_os_error());
}
