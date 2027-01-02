//! The system calls that need `unsafe`, one file per system family, offered as functions that are
//! safe to call (`unmap` is the one exception, and says why). Everything else in this crate that
//! needs `unsafe` is in `mapping`.

#[cfg_attr(unix, path = "raw/unix.rs")]
#[cfg_attr(windows, path = "raw/windows.rs")]
mod sys;

pub(crate) use sys::*;
