//! Linux: what its worker reports, and the resolver helpers.

use asya_connect_ipc::{LandlockStatus, NamespaceStatus, SandboxReport};

use crate::common::TestResult;
use crate::common::system::children_after_grace;
pub(crate) use crate::unix::{
    channel_start, check_nothing_else_was_inherited, peer, prepare, spawn,
};

/// An honest report: this worker does not confine itself.
pub(crate) const REPORT: SandboxReport = SandboxReport::Linux {
    landlock: LandlockStatus::NotEnforced,
    seccomp: false,
    namespaces: NamespaceStatus::NotUsed,
};

/// The resolver helpers have ended: the worker's start must not reach them.
pub(crate) fn wait_for_helpers() -> TestResult {
    let helpers = children_after_grace()?;
    if helpers.is_empty() {
        Ok(())
    } else {
        Err(format!("resolver helpers still running: {helpers:?}").into())
    }
}
