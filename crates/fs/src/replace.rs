//! Renaming within a disk, in one step: what was under the old name is under the new one, and at no
//! moment is there half a file or none.
//!
//! - `replace(dir, from, to)`: takes the place of what is called `to`;
//! - `rename_new(from_dir, from, to_dir, to)`: never takes a place, `AlreadyExists` instead.

#[cfg_attr(unix, path = "replace/unix.rs")]
#[cfg_attr(windows, path = "replace/windows.rs")]
mod sys;

pub(crate) use sys::{rename_new, replace};
