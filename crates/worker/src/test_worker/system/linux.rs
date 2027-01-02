//! What the test worker claims and aims at on Linux.

use std::fs::File;

use asya_connect_ipc::{LandlockStatus, NamespaceStatus, SandboxReport};

/// Every user can read it, and every Linux has it.
pub(crate) const SYSTEM_FILE: &str = "/etc/passwd";

/// A report of the whole lock.
pub(crate) const FULL: SandboxReport = SandboxReport::Linux {
    landlock: LandlockStatus::Enforced { abi: 6 },
    seccomp: true,
    namespaces: NamespaceStatus::Full,
};

/// A report without what holds the lock together.
pub(crate) const NO_LOCK: SandboxReport = SandboxReport::Linux {
    landlock: LandlockStatus::NotEnforced,
    seccomp: false,
    namespaces: NamespaceStatus::NotUsed,
};

/// A report without the two walls.
pub(crate) const REDUCED: SandboxReport = SandboxReport::Linux {
    landlock: LandlockStatus::NotEnforced,
    seccomp: true,
    namespaces: NamespaceStatus::NotUsed,
};

/// Linux has no reparse points: `false`.
pub(crate) fn make_reparse_point(_file: &File) -> bool {
    false
}
