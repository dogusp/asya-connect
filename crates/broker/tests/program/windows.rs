//! Windows: handles.

use std::io::{self, PipeWriter};
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

/// Nobody asks here: a job is ended.
pub(crate) fn do_not_end_when_asked() -> io::Result<()> {
    Ok(())
}

/// A handle that the next program would get.
pub(crate) fn let_it_be_inherited(end: &PipeWriter) -> io::Result<()> {
    // SAFETY: an open handle of this process.
    let ok = unsafe {
        SetHandleInformation(
            end.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// There is no such limit here.
pub(crate) fn open_files() -> String {
    "no limit".to_owned()
}

/// Nothing to change.
pub(crate) fn lower_and_raise_open_files() -> io::Result<String> {
    Ok(open_files())
}

/// Ended processes are not collected here.
pub(crate) fn no_child_is_left() -> bool {
    true
}
