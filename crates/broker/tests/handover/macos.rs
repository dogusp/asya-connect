//! macOS: what its worker reports.

use asya_connect_ipc::SandboxReport;

use crate::common::TestResult;
pub(crate) use crate::unix::{
    channel_start, check_nothing_else_was_inherited, peer, prepare, spawn,
};

/// An honest report: this worker does not confine itself.
pub(crate) const REPORT: SandboxReport = SandboxReport::Macos {
    profile: false,
    tried: 0,
};

/// Names are looked up without a process.
pub(crate) fn wait_for_helpers() -> TestResult {
    Ok(())
}
