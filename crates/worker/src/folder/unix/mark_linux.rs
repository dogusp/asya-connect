//! Linux knows no mark for what came from a server: no program asks for one before it opens a file. A
//! file is never made one that can be run.

use std::os::fd::OwnedFd;

use asya_connect_ipc::FolderProblem;

pub(super) fn mark(_: &OwnedFd) -> Result<(), FolderProblem> {
    Ok(())
}
