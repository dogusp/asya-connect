//! Being told before the computer sleeps, also with modern standby.

use std::io;
use std::num::{NonZeroIsize, NonZeroU32};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Power::{
    RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::DEVICE_NOTIFY_WINDOW_HANDLE;

/// Asks for `WM_POWERBROADCAST` at a window of this process. What comes back ends it ([`end`]).
pub(super) fn ask(window: NonZeroU32) -> io::Result<NonZeroIsize> {
    // A window's number has 32 bits that count, and is extended with its sign.
    let window = window.get().cast_signed() as isize as HANDLE;
    // SAFETY: only a window's number goes in; the system refuses one that is none.
    let asked = unsafe { RegisterSuspendResumeNotification(window, DEVICE_NOTIFY_WINDOW_HANDLE) };
    NonZeroIsize::new(asked).ok_or_else(io::Error::last_os_error)
}

/// Ends what [`ask`] began. The window may be gone by now.
pub(super) fn end(asked: NonZeroIsize) {
    // SAFETY: what `RegisterSuspendResumeNotification` gave, ended once: its holder gave it away.
    unsafe { UnregisterSuspendResumeNotification(asked.get()) };
}
