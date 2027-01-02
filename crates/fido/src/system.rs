//! Getting to the keys, one file per system: [`add`], [`open`], [`sign`] and [`key_present`].

#[cfg_attr(target_os = "linux", path = "system/linux.rs")]
#[cfg_attr(target_os = "macos", path = "system/macos.rs")]
#[cfg_attr(windows, path = "system/windows.rs")]
mod sys;

pub(crate) use sys::{add, key_present, open, sign};
