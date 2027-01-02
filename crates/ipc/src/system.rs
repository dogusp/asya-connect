//! What the messages mean on the system this was built for: whose sandbox report is a worker's of
//! ours, and whether the main process opens files for a worker.

#[cfg_attr(target_os = "linux", path = "system/linux.rs")]
#[cfg_attr(target_os = "macos", path = "system/macos.rs")]
#[cfg_attr(windows, path = "system/windows.rs")]
mod sys;

pub(crate) use sys::{ANSWERS_FOLDERS, is_own_report};

#[cfg(test)]
pub(crate) use sys::{FOREIGN_REPORT, REPORT};
