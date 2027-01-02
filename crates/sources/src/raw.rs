//! The calls no safe crate offers, each wrapped in a safe function. All `unsafe` of this crate is
//! here, one file per system.

#[cfg_attr(target_os = "linux", path = "raw/linux.rs")]
#[cfg_attr(target_os = "macos", path = "raw/macos.rs")]
#[cfg_attr(windows, path = "raw/windows.rs")]
mod sys;

pub(crate) use sys::*;
