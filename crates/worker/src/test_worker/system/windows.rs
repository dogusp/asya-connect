//! What the test worker claims and aims at on Windows.

use asya_connect_ipc::SandboxReport;
use asya_connect_ipc::report_bits::windows::{
    MITIGATION_NO_CHILD_PROCESS, MITIGATION_NO_DYNAMIC_CODE, MITIGATION_NO_EXTENSION_POINTS,
    MITIGATION_NO_WIN32K, MITIGATION_SIGNED_LIBRARIES, TRIED_DYNAMIC_CODE, TRIED_SYSTEM_FILE,
};

/// Everybody can read it, containers too. Windows is on drive C: on the computers the tests run on.
pub(crate) const SYSTEM_FILE: &str = r"C:\Windows\System32\ntdll.dll";

const MITIGATIONS: u32 = MITIGATION_NO_WIN32K
    | MITIGATION_NO_DYNAMIC_CODE
    | MITIGATION_NO_CHILD_PROCESS
    | MITIGATION_SIGNED_LIBRARIES
    | MITIGATION_NO_EXTENSION_POINTS;

/// A report of the whole lock.
pub(crate) const FULL: SandboxReport = SandboxReport::Windows {
    container: true,
    capabilities: 0,
    restricted: true,
    job: true,
    mitigations: MITIGATIONS,
    tried: TRIED_SYSTEM_FILE | TRIED_DYNAMIC_CODE,
};

/// A report without anything.
pub(crate) const NO_LOCK: SandboxReport = SandboxReport::Windows {
    container: false,
    capabilities: 0,
    restricted: false,
    job: false,
    mitigations: 0,
    tried: 0,
};

/// A report of a process in no container.
pub(crate) const REDUCED: SandboxReport = SandboxReport::Windows {
    container: false,
    capabilities: 0,
    restricted: true,
    job: true,
    mitigations: MITIGATIONS,
    tried: TRIED_SYSTEM_FILE | TRIED_DYNAMIC_CODE,
};
