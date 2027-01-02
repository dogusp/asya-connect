//! Windows: a locked worker can open no file, so the main process opens them for it.

use crate::message::SandboxReport;

/// Whether the main process answers [`crate::FolderRequest`]s.
pub(crate) const ANSWERS_FOLDERS: bool = true;

/// Whether `report` is one a worker of this system sends.
pub(crate) fn is_own_report(report: &SandboxReport) -> bool {
    matches!(report, SandboxReport::Windows { .. })
}

/// A report of this system, for tests.
#[cfg(test)]
pub(crate) const REPORT: SandboxReport = SandboxReport::Windows {
    container: true,
    capabilities: 0,
    restricted: true,
    job: true,
    mitigations: crate::report_bits::windows::MITIGATION_NO_WIN32K,
    tried: crate::report_bits::windows::TRIED_SYSTEM_FILE,
};

/// A report of another system, for tests.
#[cfg(test)]
pub(crate) const FOREIGN_REPORT: SandboxReport = SandboxReport::Linux {
    landlock: crate::LandlockStatus::NotEnforced,
    seccomp: true,
    namespaces: crate::NamespaceStatus::Full,
};
