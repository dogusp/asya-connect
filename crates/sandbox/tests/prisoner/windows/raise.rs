//! Making more of a handle than it was given with (docs/PORT.md 3.3 and 9).
//!
//! The test gives the prisoner a file, a folder and memory as the product gives files and memory: copied
//! into the process, each with the rights to read. The prisoner then asks for the right to write in two
//! ways: a copy with more rights (`DuplicateHandle`), and the same file opened once more (`ReOpenFile`).
//!
//! Windows never copies a file's or a folder's handle with more rights, whoever asks: Microsoft names
//! this very case at `DuplicateHandle`. So that step proves nothing about the lock, and is only held to
//! what is documented. That a copy can have more rights, and that the lock refuses it, shows with memory.

use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use asya_connect_sandbox::Worker;
use windows_sys::Win32::Foundation::{DuplicateHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
    ReOpenFile, SYNCHRONIZE,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// What the prisoner is told to do.
pub(super) const RAISE: &str = "raise_the_rights_of_handles";

/// What it answers without the lock. 5 is `ERROR_ACCESS_DENIED`.
pub(super) const WITHOUT_THE_LOCK: &str =
    "file: read ok, copy 5, reopen ok; folder: copy 5, reopen ok; memory: copy ok";
/// And in it: the file can be read as it was given, and everything else is refused.
pub(super) const IN_THE_LOCK: &str =
    "file: read ok, copy 5, reopen 5; folder: copy 5, reopen 5; memory: copy 5";

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// What a worker gets of a file (`crates/broker/src/folder/windows.rs`, `READ`).
const READ: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const LIST: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// Copies a handle to a file, to a folder and to memory into the prisoner. Their numbers there.
pub(super) fn give(worker: &Worker, tree: &Path) -> String {
    let process = worker.peer().unwrap().unwrap();
    let open = |place: &str| -> OwnedHandle {
        OpenOptions::new()
            .read(true)
            .share_mode(SHARE_ALL)
            // A folder can be opened only so.
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(tree.join(place))
            .unwrap()
            .into()
    };
    // With the access list that everything of this user gets, so that the control is allowed more. The
    // product's own memory lets nobody open it.
    // SAFETY: memory of the page file, no attributes and no name.
    let memory = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            null(),
            PAGE_READWRITE,
            0,
            4096,
            null(),
        )
    };
    assert!(!memory.is_null(), "{}", io::Error::last_os_error());
    // SAFETY: the call made it for us.
    let memory = unsafe { OwnedHandle::from_raw_handle(memory) };
    let given = [
        (open("read/file"), READ),
        (open("write"), LIST),
        (memory, FILE_MAP_READ),
    ]
    .map(|(handle, rights)| {
        copy(handle.as_raw_handle(), process.as_raw_handle(), rights)
            .unwrap()
            .addr()
            .to_string()
    });
    given.join(" ")
}

/// A copy with these rights in that process.
fn copy(handle: HANDLE, into: HANDLE, rights: u32) -> io::Result<HANDLE> {
    let mut made = null_mut();
    // SAFETY: an open handle of this process, a process that handles may be copied into, and a place for
    // the number of the new one.
    let done =
        unsafe { DuplicateHandle(GetCurrentProcess(), handle, into, &mut made, rights, 0, 0) };
    if done == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(made)
    }
}

/// In the prisoner: what came of each attempt.
pub(super) fn raise(values: &str) -> String {
    let given: Vec<HANDLE> = values
        .split(' ')
        .filter_map(|value| value.parse().ok())
        .map(std::ptr::without_provenance_mut)
        .collect();
    let [file, folder, memory] = given[..] else {
        return format!("these are not three handles: {values}");
    };
    format!(
        "file: read {}, copy {}, reopen {}; folder: copy {}, reopen {}; memory: copy {}",
        word(read(file)),
        word(copy_here(file, READ | FILE_WRITE_DATA)),
        word(reopen(file, FILE_WRITE_DATA | SYNCHRONIZE)),
        word(copy_here(folder, LIST | FILE_ADD_FILE)),
        word(reopen(folder, FILE_ADD_FILE | SYNCHRONIZE)),
        word(copy_here(memory, FILE_MAP_READ | FILE_MAP_WRITE)),
    )
}

fn word(tried: io::Result<()>) -> String {
    match tried {
        Ok(()) => "ok".to_owned(),
        Err(error) => error
            .raw_os_error()
            .map_or_else(|| error.to_string(), |code| code.to_string()),
    }
}

/// The handle as it was given, so that a refusal is not that of a number that means nothing here.
fn read(file: HANDLE) -> io::Result<()> {
    use std::io::Read as _;
    // SAFETY: the test copied it into this process for us. It is not closed here: what follows uses it.
    let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(file) });
    (&*file).read_exact(&mut [0])
}

fn copy_here(handle: HANDLE, rights: u32) -> io::Result<()> {
    // SAFETY: a number that stands for this process.
    let copied = copy(handle, unsafe { GetCurrentProcess() }, rights)?;
    // SAFETY: a new handle of this process, closed once.
    drop(unsafe { OwnedHandle::from_raw_handle(copied) });
    Ok(())
}

/// What is behind the handle, opened again with other rights. Nothing is written.
fn reopen(handle: HANDLE, rights: u32) -> io::Result<()> {
    // SAFETY: an open handle and numbers.
    let opened = unsafe { ReOpenFile(handle, rights, SHARE_ALL, FILE_FLAG_BACKUP_SEMANTICS) };
    if opened.is_null() || opened == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    drop(unsafe { OwnedHandle::from_raw_handle(opened) });
    Ok(())
}
