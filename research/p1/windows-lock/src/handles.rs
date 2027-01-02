//! What a process holds: every handle with its type, its rights and its name (PORT.md, section 9).

use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::sync::mpsc;
use std::time::Duration;

use windows_sys::Wdk::Foundation::{
    NtQueryObject, OBJECT_INFORMATION_CLASS, ObjectTypeInformation,
};
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessHandleInformation};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::win::{Failure, Result, check, own, raw};

/// Of `PROCESS_HANDLE_SNAPSHOT_INFORMATION` (ntpsapi.h; not in `windows-sys`).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(
    dead_code,
    reason = "the system's layout, of which not every field is needed"
)]
struct Entry {
    handle: usize,
    handle_count: usize,
    pointer_count: usize,
    granted: u32,
    type_index: u32,
    attributes: u32,
    reserved: u32,
}

/// `ObjectNameInformation` (ntobapi.h; not in `windows-sys`).
const NAME: OBJECT_INFORMATION_CLASS = 1;

pub struct Handle {
    pub value: usize,
    pub rights: u32,
    pub kind: String,
    pub name: String,
}

/// Asking some handles for their name can block for ever, so a thread does it, and is left behind if need be.
pub fn of(process: &OwnedHandle) -> Result<Vec<Handle>> {
    let process = process
        .try_clone()
        .map_err(|error| Failure::of("DuplicateHandle", &error))?;
    let (answer, heard) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = answer.send(all(process.as_raw_handle(), true));
    });
    heard
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| Err(Failure::new("its handles' names", WAIT_TIMEOUT)))
}

/// Our own, without their names.
pub fn ours() -> Result<Vec<Handle>> {
    // SAFETY: a number that stands for this process.
    all(unsafe { GetCurrentProcess() }, false)
}

fn all(process: HANDLE, named: bool) -> Result<Vec<Handle>> {
    let mut room = vec![0_u64; 8 * 1024];
    loop {
        let mut size = 0;
        // SAFETY: the room with its size in bytes.
        let status = unsafe {
            NtQueryInformationProcess(
                process,
                ProcessHandleInformation,
                room.as_mut_ptr().cast(),
                (room.len() * 8) as u32,
                &mut size,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && room.len() < 1 << 20 {
            room.resize(room.len() * 2, 0);
        } else if status < 0 {
            return Err(Failure::new(
                "NtQueryInformationProcess(handles)",
                status.cast_unsigned(),
            ));
        } else {
            break;
        }
    }
    // Two numbers, then the entries.
    let count = room[0] as usize;
    let first = room[2..].as_ptr().cast::<Entry>();
    let most = (room.len() - 2) * 8 / size_of::<Entry>();
    // SAFETY: the system wrote `count` entries behind the two numbers, within the room.
    let entries: Vec<Entry> = (0..count.min(most))
        .map(|at| unsafe { first.add(at).read() })
        .collect();
    Ok(entries
        .into_iter()
        .map(|entry| look(process, entry, named))
        .collect())
}

fn look(process: HANDLE, entry: Entry, named: bool) -> Handle {
    let mut found = Handle {
        value: entry.handle,
        rights: entry.granted,
        kind: format!("type {}", entry.type_index),
        name: String::new(),
    };
    let mut copy = null_mut();
    // SAFETY: a process handle with all rights and a place for the handle.
    let ok = unsafe {
        DuplicateHandle(
            process,
            entry.handle as HANDLE,
            GetCurrentProcess(),
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    match check(ok, "DuplicateHandle").and_then(|()| own(copy, "DuplicateHandle")) {
        Err(failure) => found.name = format!("(cannot be copied: code {})", failure.code),
        Ok(copy) => {
            found.kind = text(&copy, ObjectTypeInformation).unwrap_or(found.kind);
            if named {
                found.name = text(&copy, NAME).unwrap_or_default();
            }
        }
    }
    found
}

/// Both answers begin with a `UNICODE_STRING` that points into the same memory.
fn text(handle: &OwnedHandle, class: OBJECT_INFORMATION_CLASS) -> Option<String> {
    let mut room = vec![0_u64; 1024];
    let mut size = 0;
    // SAFETY: the room with its size in bytes.
    let status = unsafe {
        NtQueryObject(
            raw(handle),
            class,
            room.as_mut_ptr().cast(),
            (room.len() * 8) as u32,
            &mut size,
        )
    };
    if status < 0 {
        return None;
    }
    // SAFETY: the system wrote the structure and the characters behind it into the room.
    unsafe {
        let string = &*room.as_ptr().cast::<UNICODE_STRING>();
        if string.Buffer.is_null() {
            return Some(String::new());
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(
            string.Buffer,
            usize::from(string.Length) / 2,
        )))
    }
}
