//! For the tests: takes a right to a file or a folder away, and gives it back when what these return
//! is dropped, so that a test that fails leaves nothing behind that cannot be removed.

#[cfg_attr(unix, path = "rights/unix.rs")]
#[cfg_attr(windows, path = "rights/windows.rs")]
mod sys;

pub(crate) use sys::{read_only, unreadable};
