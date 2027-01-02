//! The calls no safe crate offers, each wrapped in a safe function. All `unsafe` of this crate is
//! here, one file per kind of system.

#[cfg_attr(unix, path = "raw/unix.rs")]
#[cfg_attr(windows, path = "raw/windows.rs")]
mod sys;

pub(crate) use sys::*;
