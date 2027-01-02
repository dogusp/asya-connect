//! What the test worker claims and aims at on Windows.

use std::fs::File;
use std::os::windows::io::AsRawHandle as _;
use std::ptr;

use asya_connect_ipc::SandboxReport;
use asya_connect_ipc::report_bits::windows::{
    MITIGATION_NO_CHILD_PROCESS, MITIGATION_NO_DYNAMIC_CODE, MITIGATION_NO_EXTENSION_POINTS,
    MITIGATION_NO_WIN32K, MITIGATION_SIGNED_LIBRARIES, TRIED_DYNAMIC_CODE, TRIED_SYSTEM_FILE,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;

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

/// Makes a reparse point of an open file, as everybody can who may write it; whether it became one. The tag
/// is nobody's: `REPARSE_GUID_DATA_BUFFER` (ntifs.h) is the tag, the length of the data, two bytes of
/// nothing, and a name of whoever made it, which every tag without Microsoft's bit must have.
pub(crate) fn make_reparse_point(file: &File) -> bool {
    const TAG: u32 = 0x0000_4d55;
    const DATA: [u8; 4] = *b"made";
    let mut buffer = Vec::with_capacity(28);
    buffer.extend_from_slice(&TAG.to_le_bytes());
    buffer.extend_from_slice(&(DATA.len() as u16).to_le_bytes());
    buffer.extend_from_slice(&[0; 2]);
    buffer.extend_from_slice(b"asya-connect-tes");
    buffer.extend_from_slice(&DATA);
    let mut returned = 0;
    // SAFETY: the handle is open while `file` is borrowed and waits for what it does; `buffer` is only
    // read, as long as is said, and nothing is written back.
    let done = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr().cast(),
            buffer.len() as u32,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    done != 0
}
