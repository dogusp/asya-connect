//! Closing the port to csrss, the system's process for programs without a window of their own, as Chromium
//! can do it (`sandbox/win/src/handle_closer_agent.cc` and `heap_helper.cc`). Windows does not support
//! it, so it is measured before anything is decided.

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_PROTECT_FROM_CLOSE, LPARAM, SetHandleInformation,
};
use windows_sys::Win32::Globalization::{EnumSystemLocalesEx, LOCALE_WINDOWS};
use windows_sys::Win32::System::Memory::{GetProcessHeaps, HeapDestroy};
use windows_sys::core::{BOOL, PCWSTR};

use crate::handles;
use crate::win::{Failure, Result, check};

/// What `NtQueryObject` calls the type of such a port.
pub const PORT: &str = "ALPC Port";

/// How many ports were closed. First what Chromium warms up, then the heap that lies in memory shared with
/// csrss: without its port it would be broken, and somebody may look through all heaps.
pub fn close() -> Result<String> {
    unsafe extern "system" fn next(_: PCWSTR, _: u32, _: LPARAM) -> BOOL {
        1
    }
    // SAFETY: a function that only says "go on".
    let listed = unsafe { EnumSystemLocalesEx(Some(next), LOCALE_WINDOWS, 0, std::ptr::null()) };
    check(listed, "EnumSystemLocalesEx")?;
    let ports: Vec<_> = handles::ours()?
        .into_iter()
        .filter(|one| one.kind == PORT)
        .collect();
    let heap = shared_heap()?;
    // SAFETY: a heap of this process that nobody uses from here on, as the port goes too.
    check(
        unsafe { HeapDestroy(heap) },
        "HeapDestroy of the shared heap",
    )?;
    for port in &ports {
        let handle = port.value as HANDLE;
        // SAFETY: a handle of this process that only ntdll uses, for calls to csrss.
        unsafe {
            check(
                SetHandleInformation(handle, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0),
                "SetHandleInformation of the port",
            )?;
            check(CloseHandle(handle), "CloseHandle of the port")?;
        }
    }
    Ok(format!("{} closed", ports.len()))
}

/// The one heap of class 8, "CSR port", by a layout that Microsoft does not document (64-bit).
fn shared_heap() -> Result<HANDLE> {
    const CLASS: u32 = 0xF000;
    const CSR_PORT: u32 = 0x8000;
    let mut heaps = [std::ptr::null_mut(); 64];
    // SAFETY: room for as many handles as it is told.
    let count = unsafe { GetProcessHeaps(heaps.len() as u32, heaps.as_mut_ptr()) } as usize;
    let Some(heaps) = heaps.get(..count).filter(|heaps| !heaps.is_empty()) else {
        return Err(Failure::new(format!("{count} heaps"), u32::MAX));
    };
    let found: Vec<HANDLE> = heaps
        .iter()
        .copied()
        .filter(|heap| {
            let at = |offset: usize| {
                // SAFETY: a heap's handle is its address, and its first page is always there; every offset
                // below is a multiple of four within it.
                unsafe { heap.cast::<u8>().add(offset).cast::<u32>().read_volatile() }
            };
            // SAFETY: as above, and a multiple of eight.
            let itself = unsafe { heap.cast::<u8>().add(0x28).cast::<usize>().read_volatile() };
            at(0x10) == 0xFFEE_FFEE
                && itself == heap.addr()
                && at(0x98) == 0xEEFF_EEFF
                && at(0x70) & CLASS == CSR_PORT
        })
        .collect();
    match found[..] {
        [heap] => Ok(heap),
        _ => Err(Failure::new(
            format!("{} of {count} heaps look like the shared one", found.len()),
            u32::MAX,
        )),
    }
}
