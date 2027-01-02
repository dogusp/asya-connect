//! Who besides the owner and the permission bits has a say about a file, on Linux and macOS: access
//! lists beside the mode, and groups whose members administer the computer.
//!
//! Windows has access lists only; `rights/windows.rs` reads them.

#[cfg_attr(target_os = "linux", path = "trust/linux.rs")]
#[cfg_attr(target_os = "macos", path = "trust/macos.rs")]
mod sys;

pub(crate) use sys::{
    carry_list, clear_list, clear_list_of_path, group_administers, let_go, list_of, list_of_path,
    may_hold,
};

/// What an access list gives to anybody but the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Given {
    /// Any right at all.
    pub(crate) anything: bool,
    /// A right to change the file or folder, or what is in it.
    pub(crate) writing: bool,
}
