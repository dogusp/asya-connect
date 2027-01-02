//! What the test worker claims and aims at on macOS.

use std::fs::File;

use asya_connect_ipc::SandboxReport;
use asya_connect_ipc::report_bits::macos::{
    TRIED_CONNECTION, TRIED_HOME, TRIED_PROGRAM, TRIED_SYSTEM_FILE,
};

/// Every user can read it, and every Mac has it.
pub(crate) const SYSTEM_FILE: &str = "/private/etc/passwd";

/// A report of the whole lock.
pub(crate) const FULL: SandboxReport = SandboxReport::Macos {
    profile: true,
    tried: TRIED_SYSTEM_FILE | TRIED_HOME | TRIED_CONNECTION | TRIED_PROGRAM,
};

/// A report without the profile.
pub(crate) const NO_LOCK: SandboxReport = SandboxReport::Macos {
    profile: false,
    tried: 0,
};

/// A report of a profile that kept nothing out.
pub(crate) const REDUCED: SandboxReport = SandboxReport::Macos {
    profile: true,
    tried: 0,
};

/// macOS has no reparse points: `false`.
pub(crate) fn make_reparse_point(_file: &File) -> bool {
    false
}
