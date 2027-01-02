//! Linux: a worker opens the files of its folders itself.

use crate::message::SandboxReport;

/// Whether the main process answers [`crate::FolderRequest`]s.
pub(crate) const ANSWERS_FOLDERS: bool = false;

/// Whether `report` is one a worker of this system sends.
pub(crate) fn is_own_report(report: &SandboxReport) -> bool {
    matches!(report, SandboxReport::Linux { .. })
}

/// A report of this system, for tests.
#[cfg(test)]
pub(crate) const REPORT: SandboxReport = SandboxReport::Linux {
    landlock: crate::LandlockStatus::Enforced { abi: 6 },
    seccomp: true,
    namespaces: crate::NamespaceStatus::NetworkOnly { step: 3, errno: 1 },
};

/// A report of another system, for tests.
#[cfg(test)]
pub(crate) const FOREIGN_REPORT: SandboxReport = SandboxReport::Macos {
    profile: true,
    tried: 0,
};
