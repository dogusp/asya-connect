//! Windows: files and folders by the handle of the folder they are in and one name.
//!
//! `NtCreateFile` and `NtSetInformationFile` are documented (Windows driver kit, `ntifs.h`) and the only
//! calls that take a name relative to an open folder. `asya_connect_fs` has calls of the same kind for
//! our own files, with one difference that matters here: it opens what the system resolves by itself
//! (OneDrive's files) as an ordinary file, and never says so. Here the caller is told what it opened,
//! reparse tag included, and decides.

use std::io;
use std::mem::offset_of;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Wdk::Foundation::{NtQueryObject, OBJECT_ATTRIBUTES, ObjectBasicInformation};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DISPOSITION_DELETE, FILE_DISPOSITION_INFORMATION, FILE_DISPOSITION_INFORMATION_EX,
    FILE_DISPOSITION_POSIX_SEMANTICS, FILE_INFORMATION_CLASS, FILE_RENAME_INFORMATION,
    FILE_RENAME_POSIX_SEMANTICS, FILE_SYNCHRONOUS_IO_NONALERT, FileDispositionInformation,
    FileDispositionInformationEx, FileRenameInformation, FileRenameInformationEx, NtCreateFile,
    NtSetInformationFile, RtlSetThreadPlaceholderCompatibilityMode,
};
use windows_sys::Win32::Foundation::{
    DuplicateHandle, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE,
    NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
    STATUS_NOT_SUPPORTED, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_DISK, FileAttributeTagInfo, FileFullDirectoryInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
    MAXIMUM_REPARSE_DATA_BUFFER_SIZE, ReOpenFile,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::{FSCTL_DELETE_REPARSE_POINT, FSCTL_GET_REPARSE_POINT};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::WindowsProgramming::{
    FILE_CREATED, PUBLIC_OBJECT_BASIC_INFORMATION,
};

/// All three kinds of sharing: nobody is kept from a file because a session has it open.
pub(crate) const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// `PHCM_EXPOSE_PLACEHOLDERS` of `ntifs.h`, which `windows-sys` does not have.
const PHCM_EXPOSE_PLACEHOLDERS: i8 = 2;

/// An error of `ntdll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NtStatus(pub(crate) NTSTATUS);

impl NtStatus {
    fn check(status: NTSTATUS) -> Result<(), Self> {
        if status >= 0 {
            Ok(())
        } else {
            Err(Self(status))
        }
    }

    /// Whether the file system does not know the call, or this way of it: FAT and many servers do not
    /// know the newer ones.
    fn is_not_offered(self) -> bool {
        matches!(
            self.0,
            STATUS_INVALID_INFO_CLASS
                | STATUS_INVALID_PARAMETER
                | STATUS_NOT_SUPPORTED
                | STATUS_NOT_IMPLEMENTED
                | STATUS_INVALID_DEVICE_REQUEST
        )
    }
}

fn succeeded(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The size of a structure as Windows counts it; all of them here are small.
const fn size_of_u32<T>() -> u32 {
    size_of::<T>() as u32
}

/// Makes this thread see a cloud's placeholders as what they are. Windows decides by the program
/// whether it shows them or makes them look like ordinary files.
pub(crate) fn expose_placeholders() {
    // SAFETY: sets a mode of this thread. The result is the mode before; a mode that is not known is
    // an error, and this one is.
    let _ = unsafe { RtlSetThreadPlaceholderCompatibilityMode(PHCM_EXPOSE_PLACEHOLDERS) };
}

/// Opens or makes `name` in `parent`, sharing it with everybody, and says whether it was made. An empty
/// name opens `parent` again, with a handle of its own. Nothing on the way is ever followed: the name is
/// one, and `OBJ_DONT_REPARSE` forbids it even then.
///
/// The handle has exactly the rights `access` and is not inherited. `disposition` is `FILE_OPEN`,
/// `FILE_CREATE`…, `options` `FILE_OPEN_REPARSE_POINT`, `FILE_DIRECTORY_FILE`…
pub(crate) fn open_at(
    parent: BorrowedHandle<'_>,
    name: &str,
    access: u32,
    disposition: u32,
    options: u32,
) -> Result<(OwnedHandle, bool), NtStatus> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(size_of_val(name.as_slice()))
        .map_err(|_| NtStatus(STATUS_INVALID_PARAMETER))?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: if name.is_empty() {
            ptr::null_mut()
        } else {
            name.as_ptr().cast_mut()
        },
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of_u32::<OBJECT_ATTRIBUTES>(),
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer is to a value of ours that lives through the call, and the parent is open
    // while borrowed. The name is only read. The handle is synchronous, so nothing is written to
    // `status` later.
    NtStatus::check(unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            SHARE_ALL,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    })?;
    // SAFETY: the call succeeded, so this is a new handle that nobody else owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    Ok((handle, status.Information == FILE_CREATED as usize))
}

/// Opens the file behind a handle again, wherever it is now, with other rights. Always the file itself:
/// if it has become a reparse point since, that is not followed.
pub(crate) fn reopen(file: BorrowedHandle<'_>, access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the handle is open while borrowed; the other arguments are numbers.
    let handle = unsafe {
        ReOpenFile(
            file.as_raw_handle(),
            access,
            SHARE_ALL,
            FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// What is known of an open file or folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Facts {
    /// Which file of which disk.
    pub(crate) id: (u32, u64),
    pub(crate) attributes: u32,
    /// What kind of reparse point it is; 0 when it is none.
    pub(crate) tag: u32,
    pub(crate) len: i64,
    /// In 100 nanoseconds since 1601.
    pub(crate) modified: i64,
}

/// Asks what is open; `None` for what is on no disk (a pipe, a console, a serial port).
pub(crate) fn facts(file: BorrowedHandle<'_>) -> io::Result<Option<Facts>> {
    // SAFETY: the handle is open while borrowed.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Ok(None);
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open while borrowed and `info` is the structure the call writes.
    succeeded(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) })?;
    let tag = if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        0
    } else {
        reparse_tag(file)?
    };
    let unsigned = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
    let join = |high: u32, low: u32| unsigned(high, low).cast_signed();
    Ok(Some(Facts {
        id: (
            info.dwVolumeSerialNumber,
            unsigned(info.nFileIndexHigh, info.nFileIndexLow),
        ),
        attributes: info.dwFileAttributes,
        tag,
        len: join(info.nFileSizeHigh, info.nFileSizeLow),
        modified: join(
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime,
        ),
    }))
}

/// The tag of an open reparse point.
fn reparse_tag(file: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the handle is open while borrowed; `info` is the structure the class stands for, as large
    // as is said.
    succeeded(unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            size_of_u32::<FILE_ATTRIBUTE_TAG_INFO>(),
        )
    })?;
    Ok(info.ReparseTag)
}

/// Takes away what makes an open file a reparse point; its content stays. The handle needs a right to
/// write, and to have been opened as the reparse point itself.
///
/// The system takes it away only if it still has the tag (and, for a tag that is not Microsoft's, the
/// owner) that is named to it, so one that was exchanged meanwhile stays and this fails.
pub(crate) fn remove_reparse_point(file: BorrowedHandle<'_>) -> io::Result<()> {
    /// Tag, length of the data, reserved.
    const HEADER: usize = 8;
    /// Behind it, for a tag that is not Microsoft's.
    const OWNER: usize = 16;
    const MICROSOFT: u32 = 0x8000_0000;
    let mut buffer = vec![0_u64; MAXIMUM_REPARSE_DATA_BUFFER_SIZE as usize / size_of::<u64>()];
    let mut written = 0;
    // SAFETY: the handle is open while borrowed and synchronous; `buffer` is as large as is said and
    // takes any bytes, and nothing is given in.
    succeeded(unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            buffer.as_mut_ptr().cast(),
            MAXIMUM_REPARSE_DATA_BUFFER_SIZE,
            &raw mut written,
            ptr::null_mut(),
        )
    })?;
    let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
    let tag = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let length = if tag & MICROSOFT == 0 {
        HEADER + OWNER
    } else {
        HEADER
    };
    let mut named = bytes[..length].to_vec();
    // The length of the data must be 0 here.
    named[4..HEADER].fill(0);
    // SAFETY: as above; `named` is only read, as long as is said, and nothing is written back.
    succeeded(unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_DELETE_REPARSE_POINT,
            named.as_ptr().cast(),
            if tag & MICROSOFT == 0 { 24 } else { 8 },
            ptr::null_mut(),
            0,
            &raw mut written,
            ptr::null_mut(),
        )
    })
}

/// Makes a reparse point of an open file, as a worker can that may write it.
#[cfg(test)]
pub(crate) fn set_reparse_point(file: BorrowedHandle<'_>, data: &[u8]) -> io::Result<()> {
    let length = u32::try_from(data.len()).map_err(io::Error::other)?;
    let mut returned = 0;
    // SAFETY: the handle is open while borrowed and synchronous; `data` is only read, as long as is
    // said, and nothing is written back.
    succeeded(unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT,
            data.as_ptr().cast(),
            length,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    })
}

/// What the system says of a handle and of what it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Object {
    /// The rights of this very handle.
    pub(crate) rights: u32,
    /// How many handles there are to the same opening of it, in all processes.
    pub(crate) handles: u32,
}

/// Asks for [`Object`]. Not a question to the disk, so it never waits for one.
pub(crate) fn object(handle: BorrowedHandle<'_>) -> Result<Object, NtStatus> {
    let mut info = PUBLIC_OBJECT_BASIC_INFORMATION::default();
    // SAFETY: the handle is open while borrowed, `info` is the structure `ObjectBasicInformation`
    // stands for, as large as is said, and how much was written is not asked for.
    NtStatus::check(unsafe {
        NtQueryObject(
            handle.as_raw_handle(),
            ObjectBasicInformation,
            (&raw mut info).cast(),
            size_of_u32::<PUBLIC_OBJECT_BASIC_INFORMATION>(),
            ptr::null_mut(),
        )
    })?;
    Ok(Object {
        rights: info.GrantedAccess,
        handles: info.HandleCount,
    })
}

/// Another handle of this process to the same opening of a file, with these rights alone and not
/// inherited. They must be among those it was opened with.
pub(crate) fn duplicate(handle: BorrowedHandle<'_>, rights: u32) -> io::Result<OwnedHandle> {
    let mut copy: HANDLE = ptr::null_mut();
    // SAFETY: the handle is open while borrowed, both processes are this one, and `copy` is the place
    // for the new handle.
    succeeded(unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle.as_raw_handle(),
            GetCurrentProcess(),
            &raw mut copy,
            rights,
            0,
            0,
        )
    })?;
    // SAFETY: a new handle that nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(copy) })
}

/// The next part of a folder's listing into `buffer`; `false` at the end. The handle remembers where it
/// is.
pub(crate) fn list(folder: BorrowedHandle<'_>, buffer: &mut [u64]) -> io::Result<bool> {
    let size = u32::try_from(size_of_val(buffer)).unwrap_or(u32::MAX & !7);
    // SAFETY: the handle is open while borrowed; `buffer` is at least `size` bytes, aligned to 8 as
    // the entries must be, and any bytes are valid in it.
    let result = succeeded(unsafe {
        GetFileInformationByHandleEx(
            folder.as_raw_handle(),
            FileFullDirectoryInfo,
            buffer.as_mut_ptr().cast(),
            size,
        )
    });
    match result {
        Ok(()) => Ok(true),
        Err(error)
            if matches!(
                error.raw_os_error().map(i32::cast_unsigned),
                // The second: the empty top folder of a FAT disk, which has not even "." in it.
                Some(ERROR_NO_MORE_FILES | ERROR_FILE_NOT_FOUND)
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Renames what is open to `name` in the folder `into`, in one step. The handle needs the right
/// `DELETE`. What has the name already takes its place only with `replace`, and is then replaced itself,
/// a link too.
///
/// First with POSIX semantics (NTFS since Windows 10 1607), which also replace a file others have open;
/// without them where the disk does not know them.
pub(crate) fn rename(
    file: BorrowedHandle<'_>,
    into: BorrowedHandle<'_>,
    name: &str,
    replace: bool,
) -> Result<(), NtStatus> {
    // `FILE_RENAME_REPLACE_IF_EXISTS` in the newer form, and `ReplaceIfExists` (one byte, the first)
    // in the older: 1 in both.
    let replace = u32::from(replace);
    let posix = replace | FILE_RENAME_POSIX_SEMANTICS;
    match rename_as(file, into, name, posix, FileRenameInformationEx) {
        Err(status) if status.is_not_offered() => {
            rename_as(file, into, name, replace, FileRenameInformation)
        }
        result => result,
    }
}

fn rename_as(
    file: BorrowedHandle<'_>,
    into: BorrowedHandle<'_>,
    name: &str,
    flags: u32,
    class: FILE_INFORMATION_CLASS,
) -> Result<(), NtStatus> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_bytes = size_of_val(name.as_slice());
    let bytes = (offset_of!(FILE_RENAME_INFORMATION, FileName) + name_bytes)
        .max(size_of::<FILE_RENAME_INFORMATION>());
    let too_long = |_| NtStatus(STATUS_INVALID_PARAMETER);
    let name_length = u32::try_from(name_bytes).map_err(too_long)?;
    let length = u32::try_from(bytes).map_err(too_long)?;
    let mut buffer = vec![0_u64; bytes.div_ceil(size_of::<u64>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: `buffer` is at least `bytes` long, zeroed and aligned to 8, as the structure is, so its
    // fields can be written and the name, `name_bytes` long, fits behind `FileName`'s offset. The
    // handles are open while borrowed, `file` is synchronous, and the call keeps no pointer.
    NtStatus::check(unsafe {
        (*info).Anonymous.Flags = flags;
        (*info).RootDirectory = into.as_raw_handle();
        (*info).FileNameLength = name_length;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle(),
            &raw mut status,
            info.cast_const().cast(),
            length,
            class,
        )
    })
}

/// Removes an open file or empty folder. The handle needs the right `DELETE`. One that is marked
/// read-only is not removed.
///
/// With POSIX semantics the name is gone when this returns; without them (FAT, some servers) when the
/// last handle is closed.
pub(crate) fn remove(file: BorrowedHandle<'_>) -> Result<(), NtStatus> {
    let newer = FILE_DISPOSITION_INFORMATION_EX {
        Flags: FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
    };
    // SAFETY: `FileDispositionInformationEx` stands for this structure.
    match unsafe { set_information(file, &newer, FileDispositionInformationEx) } {
        Err(status) if status.is_not_offered() => {}
        result => return result,
    }
    let older = FILE_DISPOSITION_INFORMATION { DeleteFile: true };
    // SAFETY: `FileDispositionInformation` stands for this structure.
    unsafe { set_information(file, &older, FileDispositionInformation) }
}

/// # Safety
/// `T` must be the structure `class` stands for.
unsafe fn set_information<T>(
    file: BorrowedHandle<'_>,
    value: &T,
    class: FILE_INFORMATION_CLASS,
) -> Result<(), NtStatus> {
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open while borrowed and synchronous; `value` is as large as is said and
    // what the class stands for, by this function's contract.
    NtStatus::check(unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &raw mut status,
            ptr::from_ref(value).cast(),
            size_of_u32::<T>(),
            class,
        )
    })
}
