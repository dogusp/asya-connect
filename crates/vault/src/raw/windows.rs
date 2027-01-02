//! How the computer's memory is used (`GlobalMemoryStatusEx`).

use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

/// Memory that is left, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Memory {
    /// Physical memory.
    pub(crate) physical: u64,
    /// What this process may still commit, the page file included.
    pub(crate) commit: u64,
    /// Addresses this process has not given out.
    pub(crate) addresses: u64,
}

/// What is left now; `None` when Windows does not say.
pub(crate) fn memory() -> Option<Memory> {
    let mut status = MEMORYSTATUSEX {
        // 64 bytes.
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: `status` is the structure the call fills, and says how large it is.
    let filled = unsafe { GlobalMemoryStatusEx(&raw mut status) };
    (filled != 0).then_some(Memory {
        physical: status.ullAvailPhys,
        commit: status.ullAvailPageFile,
        addresses: status.ullAvailVirtual,
    })
}
