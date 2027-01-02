//! Windows: the stream `Zone.Identifier` of an open file.

use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::io::{AsHandle, BorrowedHandle};

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_OVERWRITE_IF,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, SYNCHRONIZE,
};
use windows_sys::Win32::System::SystemServices::FILE_NAMED_STREAMS;

use super::Marked;
use super::zone::{MARK, warns};
use crate::error::FsError;
use crate::file::{from_io, from_status};
use crate::raw::{self, How};

/// Where the mark is, relative to the file.
const STREAM: &str = ":Zone.Identifier";

/// The most that is read of one that is there. Two addresses of 2,083 characters, the longest that
/// Windows itself takes, fit many times over.
const MAX_MARK: u64 = 16 * 1024;

pub(super) fn mark(file: &File) -> Result<Marked, FsError> {
    let file = file.as_handle();
    let has_streams = raw::volume_flags(file).map(|flags| flags & FILE_NAMED_STREAMS != 0);
    if matches!(has_streams, Ok(false)) {
        return Ok(Marked::NotKept);
    }
    if has_mark_that_warns(file) {
        return Ok(Marked::Yes);
    }
    match (write_mark(file), has_streams) {
        (Ok(()), _) => Ok(Marked::Yes),
        (Err(error), Ok(_)) => Err(error),
        // A share that does not say is asked by trying, and this is its answer.
        (Err(_), Err(_)) => Ok(Marked::NotKept),
    }
}

/// Opens the mark of an open file. Relative to the file itself, so it is this one's whatever has its
/// name by now, and the file's own if it stands for something else by now. To be measured
/// (`windows-folder`, W7): that NTFS and a share take a stream's name relative to a file's handle.
fn open(file: BorrowedHandle<'_>, access: u32, disposition: u32) -> Result<File, FsError> {
    let name: Vec<u16> = STREAM.encode_utf16().collect();
    raw::open_at(
        file,
        &name,
        &How {
            access: access | SYNCHRONIZE,
            disposition,
            options: FILE_NON_DIRECTORY_FILE
                | FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT,
            attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            security: None,
        },
    )
    .map(File::from)
    .map_err(from_status)
}

/// Whether the file has a mark already that is to stay. One that cannot be read is replaced.
fn has_mark_that_warns(file: BorrowedHandle<'_>) -> bool {
    let Ok(stream) = open(file, FILE_READ_DATA, FILE_OPEN) else {
        return false;
    };
    let mut mark = Vec::new();
    let read = stream.take(MAX_MARK).read_to_end(&mut mark);
    read.is_ok() && warns(&mark)
}

fn write_mark(file: BorrowedHandle<'_>) -> Result<(), FsError> {
    let access = FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES;
    let mut stream = open(file, access, FILE_OVERWRITE_IF)?;
    // So that a file which is only opened keeps its time. A disk that does not do this still gets the
    // mark.
    let _ = raw::keep_times(stream.as_handle());
    stream.write_all(MARK).map_err(from_io)
}
