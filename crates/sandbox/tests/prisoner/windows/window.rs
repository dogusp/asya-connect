//! A call into the window part of the kernel, past the library that cannot be loaded in the lock.
//!
//! `win32u.dll` holds nothing but the calls themselves, so it may be loadable where `user32.dll` is
//! not, and somebody who runs code of their own in a worker needs no library at all.

use std::ffi::c_void;
use std::io;
use std::ptr::null_mut;
use std::sync::OnceLock;

use super::attacks::{function, load};

/// The name of the action.
pub(super) const CALL: &str = "call_window_part";

/// What [`call`] answers if the kernel did it, if it refused, and before the reason why nothing was
/// called.
pub(super) const DONE: &str = "done";
pub(super) const REFUSED: &str = "refused";
pub(super) const NOT_CALLED: &str = "not called";

/// Makes a place to draw in that belongs to no window and no screen, and takes it away: nobody sees
/// anything of it.
type Make = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
type Delete = unsafe extern "system" fn(*mut c_void) -> i32;

static CALLS: OnceLock<(Make, Delete)> = OnceLock::new();

/// Finds the calls while files can still be opened. Where `user32.dll` can be loaded it is, and the
/// first call is made: that connects the process with the window system, which a later call could
/// not do any more in a process whose token is allowed nothing.
pub(super) fn warm_up() {
    let _ = load("user32.dll");
    // SAFETY: the two types are those of the calls behind `CreateCompatibleDC` and `DeleteDC`.
    let calls: io::Result<(Make, Delete)> = unsafe {
        function("win32u.dll", c"NtGdiCreateCompatibleDC")
            .and_then(|make| Ok((make, function("win32u.dll", c"NtGdiDeleteObjectApp")?)))
    };
    if let Ok(calls) = calls {
        let _ = CALLS.set(calls);
        call();
    }
}

pub(super) fn call() -> String {
    let Some((make, delete)) = CALLS.get() else {
        return format!("{NOT_CALLED}: win32u.dll could not be loaded");
    };
    // SAFETY: nothing to be compatible with is allowed, and what was made is taken away once. A
    // refused call may answer with an error number in place of a handle; taking that away says no.
    let done = unsafe {
        let made = make(null_mut());
        !made.is_null() && delete(made) == 1
    };
    let answer = if done { DONE } else { REFUSED };
    answer.to_owned()
}
