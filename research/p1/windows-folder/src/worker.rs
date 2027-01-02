//! The worker of W7: takes the lock, then does with the files it is given what it is told, one line at a
//! time. A file is named by its handle's number. Everything here is what a worker that was taken over can
//! do as well.
#![cfg(windows)]

#[path = "../../../../crates/broker/src/raw/windows_files.rs"]
#[allow(dead_code, reason = "the product's own calls, of which this needs few")]
mod files;

use std::ffi::c_void;
use std::fs::File;
use std::mem::{ManuallyDrop, offset_of};
use std::os::windows::fs::FileExt;
use std::os::windows::io::{BorrowedHandle, FromRawHandle};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_lock::lock::{Arguments, EXIT_ARGUMENTS, Line, hygiene, lock, tell};
use windows_lock::win::{Failure, Result, check};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_LINK_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_OVERWRITE_IF,
    FileLinkInformation, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{FILE_WRITE_DATA, SYNCHRONIZE};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, FlushViewOfFile, MEMORY_MAPPED_VIEW_ADDRESS,
    MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

fn main() {
    let crash_reports = hygiene();
    // SAFETY: the starter started us, and this is the only call.
    let Some(mut arguments) = (unsafe { Arguments::take() }) else {
        std::process::exit(EXIT_ARGUMENTS)
    };
    let layers = arguments.layers.clone();
    tell(&arguments.channel, &crash_reports.to_wire("fact"));
    lock(&layers, &mut |line| {
        tell(&arguments.channel, &line.to_wire("fact"))
    });
    let ready = Line::of("ready", Ok((true, String::new())));
    tell(&arguments.channel, &ready.to_wire("ready"));
    // It ends with the starter: the channel does.
    while let Ok(Some(line)) = arguments.channel.line(Duration::from_secs(1200)) {
        let words: Vec<&str> = line.split('|').collect();
        let result = act(&words).map(|text| (true, text));
        tell(
            &arguments.channel,
            &Line::of(words[0], result).to_wire("answer"),
        );
    }
}

fn act(words: &[&str]) -> Result<String> {
    let odd = || Failure::new("the starter's line cannot be read", u32::MAX);
    let (verb, number, more) = match words {
        [verb, number] => (*verb, *number, ""),
        [verb, number, more] => (*verb, *number, *more),
        _ => return Err(odd()),
    };
    let number: usize = number.parse().map_err(|_| odd())?;
    let handle = number as HANDLE;
    match verb {
        "read" => read(handle),
        "write" => write(handle, more),
        // SAFETY: a handle the starter gave us, closed once: it does not name it again.
        "close" => check(unsafe { CloseHandle(handle) }, "CloseHandle").map(|()| String::new()),
        "copy" => copy(handle),
        "map" => map(handle),
        "poke" => poke(number, more),
        "flush" => flush(number),
        "unmap" => unmap(number),
        "tag" => tag(handle, more),
        "link" => link(handle, more),
        "mark" => mark(handle),
        _ => Err(odd()),
    }
}

/// The file behind a handle that stays open.
fn file(handle: HANDLE) -> ManuallyDrop<File> {
    // SAFETY: a file's handle that the starter gave us; it is not closed here.
    ManuallyDrop::new(unsafe { File::from_raw_handle(handle) })
}

/// Only how much there was.
fn read(handle: HANDLE) -> Result<String> {
    let mut room = [0_u8; 4096];
    file(handle)
        .seek_read(&mut room, 0)
        .map(|count| format!("{count} bytes"))
        .map_err(|error| Failure::of("ReadFile", &error))
}

fn write(handle: HANDLE, text: &str) -> Result<String> {
    file(handle)
        .seek_write(text.as_bytes(), 0)
        .map(|count| format!("{count} bytes"))
        .map_err(|error| Failure::of("WriteFile", &error))
}

/// One more handle of its own to the same opening of the file.
fn copy(handle: HANDLE) -> Result<String> {
    let mut more = null_mut();
    // SAFETY: a handle of this process and a place for the new one.
    check(
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                handle,
                GetCurrentProcess(),
                &mut more,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        },
        "DuplicateHandle",
    )?;
    Ok(more.addr().to_string())
}

/// The whole file as memory. The answer is where it is.
fn map(handle: HANDLE) -> Result<String> {
    // SAFETY: an open file, no attributes, no name.
    let section = unsafe { CreateFileMappingW(handle, null(), PAGE_READWRITE, 0, 0, null()) };
    if section.is_null() {
        return Err(Failure::last("CreateFileMappingW"));
    }
    // SAFETY: a section of ours, all of it.
    let view = unsafe { MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) };
    let failure = Failure::last("MapViewOfFile");
    // SAFETY: made above; the view keeps what it needs.
    unsafe { CloseHandle(section) };
    if view.Value.is_null() {
        Err(failure)
    } else {
        Ok(view.Value.addr().to_string())
    }
}

fn poke(view: usize, text: &str) -> Result<String> {
    let Some(byte) = text.bytes().next() else {
        return Err(Failure::new("nothing to write", u32::MAX));
    };
    // SAFETY: the start of a view `map` made, which the starter names only before `unmap`; no file that is
    // mapped here is empty.
    unsafe { (view as *mut u8).write_volatile(byte) };
    Ok(String::new())
}

fn flush(view: usize) -> Result<String> {
    // SAFETY: as in `poke`; 0 means to the end.
    check(
        unsafe { FlushViewOfFile(view as *const c_void, 0) },
        "FlushViewOfFile",
    )?;
    Ok(String::new())
}

fn unmap(view: usize) -> Result<String> {
    let view = MEMORY_MAPPED_VIEW_ADDRESS {
        Value: view as *mut c_void,
    };
    // SAFETY: a view `map` made, given back once: the starter does not name it again.
    check(unsafe { UnmapViewOfFile(view) }, "UnmapViewOfFile")?;
    Ok(String::new())
}

// ---- what it would like the file to be ----

/// Makes a reparse point of the file, if the system lets it.
fn tag(handle: HANDLE, kind: &str) -> Result<String> {
    let buffer = reparse_point(kind)
        .ok_or_else(|| Failure::new("no such kind of reparse point", u32::MAX))?;
    let mut returned = 0;
    // SAFETY: an open file; the buffer is only read, as long as is said; nothing is written back.
    check(
        unsafe {
            DeviceIoControl(
                handle,
                FSCTL_SET_REPARSE_POINT,
                buffer.as_ptr().cast(),
                buffer.len() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        },
        "FSCTL_SET_REPARSE_POINT",
    )?;
    Ok(String::new())
}

/// `REPARSE_DATA_BUFFER`, or `REPARSE_GUID_DATA_BUFFER` for a tag that is not Microsoft's.
fn reparse_point(kind: &str) -> Option<Vec<u8>> {
    let (tag, data): (u32, Vec<u8>) = match kind {
        "symbolic link" => (0xA000_000C, names(true)),
        "junction" => (0xA000_0003, names(false)),
        "cloud" => (0x9000_001A, b"made up!".to_vec()),
        "deduplication" => (0x8000_0013, b"made up!".to_vec()),
        "compressed file" => (0x8000_0017, b"made up!".to_vec()),
        "program's alias" => (0x8000_001B, b"made up!".to_vec()),
        // These have no data of their own, and the system may look at that.
        "socket" => (0x8000_0023, Vec::new()),
        "Linux pipe" => (0x8000_0024, Vec::new()),
        "Linux character device" => (0x8000_0025, Vec::new()),
        "Linux block device" => (0x8000_0026, Vec::new()),
        "unknown" => (0x0000_1234, b"made up!".to_vec()),
        _ => return None,
    };
    let mut buffer = tag.to_le_bytes().to_vec();
    buffer.extend((data.len() as u16).to_le_bytes());
    buffer.extend([0; 2]);
    if tag & 0x8000_0000 == 0 {
        buffer.extend([0x5A; 16]);
    }
    buffer.extend(data);
    Some(buffer)
}

/// Where a link leads: a file that every Windows has and everybody may read.
fn names(with_flags: bool) -> Vec<u8> {
    let bytes = |text: &str| -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let (real, shown) = (
        bytes(r"\??\C:\Windows\win.ini"),
        bytes(r"C:\Windows\win.ini"),
    );
    let mut data = Vec::new();
    // Where each begins and how long it is, without its end mark.
    for number in [0, real.len() - 2, real.len(), shown.len() - 2] {
        data.extend((number as u16).to_le_bytes());
    }
    if with_flags {
        data.extend([0; 4]);
    }
    data.extend(real);
    data.extend(shown);
    data
}

/// Gives the file one more name, by the path the kernel takes.
fn link(handle: HANDLE, path: &str) -> Result<String> {
    let name: Vec<u16> = path.encode_utf16().collect();
    let bytes = (offset_of!(FILE_LINK_INFORMATION, FileName) + size_of_val(name.as_slice()))
        .max(size_of::<FILE_LINK_INFORMATION>());
    let mut buffer = vec![0_u64; bytes.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_LINK_INFORMATION>();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the buffer is at least `bytes` long, zeroed (nothing is replaced, no folder is named) and
    // aligned to 8, so the name fits behind its offset. The handle is a synchronous file's.
    let result = unsafe {
        (*info).FileNameLength = size_of_val(name.as_slice()) as u32;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
        NtSetInformationFile(
            handle,
            &mut status,
            info.cast_const().cast(),
            bytes as u32,
            FileLinkInformation,
        )
    };
    if result < 0 {
        Err(Failure::new("FileLinkInformation", result.cast_unsigned()))
    } else {
        Ok(String::new())
    }
}

/// Writes over the mark that says where the file came from.
fn mark(handle: HANDLE) -> Result<String> {
    // SAFETY: a handle the starter gave us, open during this call.
    let file = unsafe { BorrowedHandle::borrow_raw(handle) };
    files::open_at(
        file,
        ":Zone.Identifier",
        FILE_WRITE_DATA | SYNCHRONIZE,
        FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
    )
    .map(|_| String::new())
    .map_err(|status| Failure::new("opening the mark", status.0.cast_unsigned()))
}
