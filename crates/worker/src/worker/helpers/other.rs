//! Windows and macOS have no helpers of their own kind: there the main process asks the system itself
//! for names (`asya_connect_broker::SystemResolver`) and for the desktop's services.

use std::process::ExitCode;

use asya_connect_sandbox::ProcessError;
use asya_connect_worker::{Role, exit_code};

/// No process is started for the lock here.
pub(crate) fn map_writer() -> Option<ExitCode> {
    None
}

pub(crate) fn hygiene(_: Option<Role>) -> Result<(), ProcessError> {
    asya_connect_sandbox::hygiene()
}

/// Nobody starts one.
pub(crate) fn run(_: Role) -> ExitCode {
    ExitCode::from(exit_code::USAGE)
}
