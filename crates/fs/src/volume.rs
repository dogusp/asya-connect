//! Which disk a folder is on: `volume(&Dir)`, one file per system.

#[cfg_attr(target_os = "linux", path = "volume/linux.rs")]
#[cfg_attr(target_os = "macos", path = "volume/macos.rs")]
#[cfg_attr(windows, path = "volume/windows.rs")]
mod sys;

pub(crate) use sys::*;
