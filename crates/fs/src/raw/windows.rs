//! Win32 and the few calls of `ntdll` that take a name relative to an open folder.
//!
//! `NtCreateFile` and `NtSetInformationFile` are documented (Windows driver kit, `ntifs.h`), and are
//! how Microsoft's own libraries and Go's `os.Root` do it; Win32 itself only takes paths.
//!
//! Nothing here imports `shell32` or `ole32`: this crate is also in the worker, which has to start
//! without the window part of the kernel (docs/PORT.md, 3.2).

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::mem::{offset_of, transmute};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{self, NonNull};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DISPOSITION_DELETE, FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_INFORMATION, FILE_DISPOSITION_INFORMATION_EX,
    FILE_DISPOSITION_POSIX_SEMANTICS, FILE_INFORMATION_CLASS, FILE_RENAME_INFORMATION,
    FILE_RENAME_POSIX_SEMANTICS, FileDispositionInformation, FileDispositionInformationEx,
    FileFsDeviceInformation, FileRenameInformation, FileRenameInformationEx, NtCreateFile,
    NtQueryVolumeInformationFile, NtSetInformationFile,
};
use windows_sys::Wdk::System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, FILETIME, HANDLE, LocalFree, NTSTATUS,
    RtlNtStatusToDosError, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetLengthSid, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    TOKEN_QUERY, TOKEN_USER, TokenUser, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO,
    FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS, FILE_REMOTE_PROTOCOL_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FileAttributeTagInfo, FileBasicInfo,
    FileFullDirectoryInfo, FileIdInfo, FileRemoteProtocolInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    ReOpenFile, SetFileInformationByHandle, SetFileTime, UnlockFileEx,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::{GUID, HRESULT, PWSTR};

/// All three kinds of sharing. Without them nobody else could replace or remove a file while we have
/// it open, and we could not open one that others have open.
pub(crate) const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// The locked byte is at 2^62: behind the end of every file, and below the largest offset (2^63-1)
/// that servers which keep it in a signed number can take.
const LOCK_OFFSET_HIGH: u32 = 1 << 30;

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

    /// The same error as Win32 numbers it.
    pub(crate) fn to_io(self) -> io::Error {
        // SAFETY: turns a number into another one.
        let code = unsafe { RtlNtStatusToDosError(self.0) };
        io::Error::from_raw_os_error(code.cast_signed())
    }

    /// Whether the call, or this way of it, is unknown to the file system: FAT and many servers do
    /// not know the newer ones.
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

/// The Win32 number of an error.
pub(crate) fn code_of(error: &io::Error) -> Option<u32> {
    error.raw_os_error().map(i32::cast_unsigned)
}

/// The size of a structure as Windows counts it.
const fn size_of_u32<T>() -> u32 {
    // Every structure passed here is at most a few hundred bytes.
    size_of::<T>() as u32
}

fn succeeded(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// For the Win32 calls that return their error.
fn no_error(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

/// A name or path as UTF-16, without an end mark.
pub(crate) fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().collect()
}

fn wide_z(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

// Opening.

/// How [`open_at`] opens or makes something.
pub(crate) struct How<'a> {
    /// What the handle may do.
    pub(crate) access: u32,
    /// `FILE_OPEN`, `FILE_CREATE` or `FILE_OPEN_IF`.
    pub(crate) disposition: u32,
    /// `FILE_DIRECTORY_FILE`, `FILE_OPEN_REPARSE_POINT`…
    pub(crate) options: u32,
    /// `OBJ_DONT_REPARSE`, `OBJ_CASE_INSENSITIVE`.
    pub(crate) attributes: u32,
    /// The access list of what is made; `None`: what the folder gives.
    pub(crate) security: Option<&'a Descriptor>,
}

/// Opens or makes `name` in the folder `parent`. An empty name opens the folder itself again, with a
/// handle of its own.
pub(crate) fn open_at(
    parent: BorrowedHandle<'_>,
    name: &[u16],
    how: &How<'_>,
) -> Result<OwnedHandle, NtStatus> {
    let bytes = u16::try_from(size_of_val(name)).map_err(|_| NtStatus(STATUS_INVALID_PARAMETER))?;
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
        Attributes: how.attributes,
        SecurityDescriptor: how.security.map_or(ptr::null(), |descriptor| {
            descriptor.0.as_ptr().cast_const().cast()
        }),
        SecurityQualityOfService: ptr::null(),
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer is to a value of ours that lives through the call, and the parent is open
    // while borrowed. The name is only read, `PWSTR` notwithstanding. The handle is synchronous
    // (every caller passes `FILE_SYNCHRONOUS_IO_NONALERT`), so nothing is written to `status` later.
    NtStatus::check(unsafe {
        NtCreateFile(
            &raw mut handle,
            how.access,
            &raw const attributes,
            &raw mut status,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            SHARE_ALL,
            how.disposition,
            how.options,
            ptr::null(),
            0,
        )
    })?;
    // SAFETY: the call succeeded, so this is a new handle that nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Opens the file behind a handle again, with other rights.
pub(crate) fn reopen(file: BorrowedHandle<'_>, access: u32, flags: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the handle is open while borrowed; the other arguments are numbers.
    let handle = unsafe { ReOpenFile(file.as_raw_handle(), access, SHARE_ALL, flags) };
    if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// What is written through this handle from now on does not change the file's time of change. The
/// handle needs the right `FILE_WRITE_ATTRIBUTES`.
pub(crate) fn keep_times(file: BorrowedHandle<'_>) -> io::Result<()> {
    // All bits set: documented for this, and not a time.
    let keep = FILETIME {
        dwLowDateTime: u32::MAX,
        dwHighDateTime: u32::MAX,
    };
    // SAFETY: the handle is open while borrowed; a null pointer says that a time is left alone, and
    // `keep` is only read.
    succeeded(unsafe {
        SetFileTime(
            file.as_raw_handle(),
            ptr::null(),
            ptr::null(),
            &raw const keep,
        )
    })
}

// Looking.

/// Where an open file or folder is, without links, in the form `Path::canonicalize` gives
/// (`\\?\C:\…`), which asks in the same way.
pub(crate) fn path_of(file: BorrowedHandle<'_>) -> io::Result<PathBuf> {
    let mut path = vec![0_u16; 512];
    // A second time if it is longer, and a third if it was renamed in between.
    for _ in 0..3 {
        let room = u32::try_from(path.len()).unwrap_or(u32::MAX);
        // SAFETY: the handle is open while borrowed, and `path` has room for `room` units; the call
        // writes no more than that.
        let length =
            unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), path.as_mut_ptr(), room, 0) };
        let length = length as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length < path.len() {
            path.truncate(length);
            return Ok(OsString::from_wide(&path).into());
        }
        // Too little room: this is how much it takes, with the zero at the end.
        path.resize(length + 1, 0);
    }
    Err(io::ErrorKind::InvalidFilename.into())
}

/// Asks for one of the fixed structures of `GetFileInformationByHandleEx`.
///
/// # Safety
/// `T` must be the structure `class` stands for, and any bytes must be a valid `T`.
unsafe fn information<T: Default>(
    file: BorrowedHandle<'_>,
    class: FILE_INFO_BY_HANDLE_CLASS,
) -> io::Result<T> {
    let mut value = T::default();
    // SAFETY: the handle is open while borrowed; `value` is as large as is said, and by this
    // function's contract is what the call writes.
    succeeded(unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            class,
            (&raw mut value).cast(),
            size_of_u32::<T>(),
        )
    })?;
    Ok(value)
}

/// Attributes, size, number of names, and an identity: what every file system can say.
pub(crate) fn by_handle(file: BorrowedHandle<'_>) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut value = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open while borrowed and `value` is the structure the call writes.
    succeeded(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut value) })?;
    Ok(value)
}

/// The times, the change time among them.
pub(crate) fn basic(file: BorrowedHandle<'_>) -> io::Result<FILE_BASIC_INFO> {
    // SAFETY: `FileBasicInfo` stands for `FILE_BASIC_INFO`, which is numbers only.
    unsafe { information(file, FileBasicInfo) }
}

/// The 128-bit identity of ReFS and NTFS.
pub(crate) fn id_info(file: BorrowedHandle<'_>) -> io::Result<FILE_ID_INFO> {
    // SAFETY: `FileIdInfo` stands for `FILE_ID_INFO`, which is numbers only.
    unsafe { information(file, FileIdInfo) }
}

/// What kind of reparse point it is; asked only when the attributes say it is one, as FAT does not
/// know the question.
pub(crate) fn reparse_tag(file: BorrowedHandle<'_>) -> io::Result<u32> {
    // SAFETY: `FileAttributeTagInfo` stands for `FILE_ATTRIBUTE_TAG_INFO`, which is numbers only.
    unsafe { information::<FILE_ATTRIBUTE_TAG_INFO>(file, FileAttributeTagInfo) }
        .map(|info| info.ReparseTag)
}

/// Whether the handle is of something on a disk, and not a pipe, a console or a serial port.
pub(crate) fn is_on_disk(file: BorrowedHandle<'_>) -> bool {
    // SAFETY: the handle is open while borrowed.
    unsafe { GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK }
}

/// The next part of a folder's listing into `buffer`; `false` at the end. The handle remembers where
/// it is.
pub(crate) fn list(folder: BorrowedHandle<'_>, buffer: &mut [u64]) -> io::Result<bool> {
    let size = u32::try_from(size_of_val(buffer)).unwrap_or(u32::MAX & !7);
    // SAFETY: the handle is open while borrowed; `buffer` is at least `size` bytes, aligned to 8
    // as the entries must be, and any bytes are valid in it.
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
                code_of(&error),
                // The second: the empty top folder of a FAT disk, which has not even "." in it.
                Some(ERROR_NO_MORE_FILES | ERROR_FILE_NOT_FOUND)
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

// Changing.

/// What [`rename`] does when the new name is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Taken {
    /// Takes the place.
    Replace,
    /// Fails with `STATUS_OBJECT_NAME_COLLISION`.
    Refuse,
}

/// Renames an open file or folder to `name` in the folder `into`, in one step. The handle needs the
/// right `DELETE`.
///
/// First with POSIX semantics (Windows 10 1607, NTFS): the old file goes away at once, also while
/// others have it open, and they keep reading it. Without them, where the disk does not know them.
pub(crate) fn rename(
    file: BorrowedHandle<'_>,
    into: BorrowedHandle<'_>,
    name: &[u16],
    taken: Taken,
) -> Result<(), NtStatus> {
    // `FILE_RENAME_REPLACE_IF_EXISTS` in the newer form, and `ReplaceIfExists` (one byte, the
    // first) in the older: 1 in both.
    let replace = u32::from(taken == Taken::Replace);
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
    name: &[u16],
    flags: u32,
    class: FILE_INFORMATION_CLASS,
) -> Result<(), NtStatus> {
    let name_bytes = size_of_val(name);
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

/// Removes an open file or empty folder. The handle needs the right `DELETE`.
///
/// With POSIX semantics the name is gone when this returns. Without them (FAT, some servers) it goes
/// when the last handle is closed, also those of other programs.
pub(crate) fn delete(file: BorrowedHandle<'_>) -> Result<(), NtStatus> {
    let newer = FILE_DISPOSITION_INFORMATION_EX {
        Flags: FILE_DISPOSITION_DELETE
            | FILE_DISPOSITION_POSIX_SEMANTICS
            // A file's mode does not keep it from being removed on the other systems either.
            | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: `FileDispositionInformationEx` stands for this structure.
    match unsafe { set_information(file, &newer, FileDispositionInformationEx) } {
        Err(status) if status.is_not_offered() => {}
        result => return result,
    }
    // Ignoring the attribute is the newest of the three; here it has to go first.
    clear_read_only(file);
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

/// Takes the read-only attribute off, as far as that can be done; the removal that follows says
/// what is wrong if it cannot.
fn clear_read_only(file: BorrowedHandle<'_>) {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_READONLY, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
    };
    let Ok(now) = basic(file) else { return };
    if now.FileAttributes & FILE_ATTRIBUTE_READONLY == 0 {
        return;
    }
    let Ok(file) = reopen(
        file,
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    ) else {
        return;
    };
    let kept = now.FileAttributes & !FILE_ATTRIBUTE_READONLY;
    let wanted = FILE_BASIC_INFO {
        // 0 leaves a time as it is, and would leave the attributes as they are too.
        FileAttributes: if kept == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            kept
        },
        ..FILE_BASIC_INFO::default()
    };
    // SAFETY: the handle is open and `wanted` is the structure `FileBasicInfo` stands for. That it may
    // fail is said above.
    unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            (&raw const wanted).cast(),
            size_of_u32::<FILE_BASIC_INFO>(),
        );
    }
}

// Locks.

fn lock_place() -> OVERLAPPED {
    OVERLAPPED {
        Anonymous: OVERLAPPED_0 {
            Anonymous: OVERLAPPED_0_0 {
                Offset: 0,
                OffsetHigh: LOCK_OFFSET_HIGH,
            },
        },
        ..OVERLAPPED::default()
    }
}

/// Locks the byte every lock file is locked at. The handle has to be synchronous.
pub(crate) fn lock(file: BorrowedHandle<'_>, exclusive: bool, wait: bool) -> io::Result<()> {
    let mut flags = 0;
    if exclusive {
        flags |= LOCKFILE_EXCLUSIVE_LOCK;
    }
    if !wait {
        flags |= LOCKFILE_FAIL_IMMEDIATELY;
    }
    let mut place = lock_place();
    // SAFETY: the handle is open while borrowed. It was opened for synchronous use, so the call is
    // over when it returns and does not touch `place` afterwards.
    succeeded(unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &raw mut place) })
}

/// Lets go of one lock on that byte.
pub(crate) fn unlock(file: BorrowedHandle<'_>) -> io::Result<()> {
    let mut place = lock_place();
    // SAFETY: as in `lock`.
    succeeded(unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &raw mut place) })
}

// Disks.

/// The flags of the disk (`FILE_PERSISTENT_ACLS`, `FILE_READ_ONLY_VOLUME`…).
pub(crate) fn volume_flags(file: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut flags = 0;
    // SAFETY: the handle is open while borrowed; every result not wanted is a null pointer of
    // length 0, as the call allows.
    succeeded(unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            ptr::null_mut(),
            0,
        )
    })?;
    Ok(flags)
}

/// Whether the disk is in another computer.
pub(crate) fn is_remote(file: BorrowedHandle<'_>) -> Result<bool, NtStatus> {
    let mut device = FILE_FS_DEVICE_INFORMATION::default();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open while borrowed and synchronous; `device` is the structure
    // `FileFsDeviceInformation` stands for, as large as is said.
    NtStatus::check(unsafe {
        NtQueryVolumeInformationFile(
            file.as_raw_handle(),
            &raw mut status,
            (&raw mut device).cast(),
            size_of_u32::<FILE_FS_DEVICE_INFORMATION>(),
            FileFsDeviceInformation,
        )
    })?;
    Ok(device.Characteristics & FILE_REMOTE_DEVICE != 0)
}

/// Which network protocol brings the file here (`WNNC_NET_SMB`…).
pub(crate) fn remote_protocol(file: BorrowedHandle<'_>) -> io::Result<u32> {
    // SAFETY: `FileRemoteProtocolInfo` stands for this structure, which is numbers only.
    unsafe { information::<FILE_REMOTE_PROTOCOL_INFO>(file, FileRemoteProtocolInfo) }
        .map(|info| info.Protocol)
}

// Access lists.

/// A security descriptor that Windows allocated.
#[derive(Debug)]
pub(crate) struct Descriptor(NonNull<c_void>);

impl Descriptor {
    /// Makes one from its text form (Microsoft, "Security Descriptor String Format").
    pub(crate) fn from_text(text: &str) -> io::Result<Self> {
        let text = wide_z(text);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `text` ends in a zero and lives through the call; `descriptor` is a place for a
        // pointer; the length is not asked for.
        succeeded(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                ptr::null_mut(),
            )
        })?;
        Self::new(descriptor)
    }

    fn new(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<Self> {
        NonNull::new(descriptor)
            .map(Self)
            .ok_or_else(|| io::Error::other("Windows gave no security descriptor"))
    }

    /// The bytes of its access list; `None` when it has none.
    fn list(&self) -> io::Result<Option<Vec<u8>>> {
        let (mut present, mut defaulted) = (0, 0);
        let mut list: *mut ACL = ptr::null_mut();
        // SAFETY: the descriptor is valid while `self` lives; the others are places of ours.
        succeeded(unsafe {
            GetSecurityDescriptorDacl(
                self.0.as_ptr(),
                &raw mut present,
                &raw mut list,
                &raw mut defaulted,
            )
        })?;
        if present == 0 || list.is_null() {
            return Ok(None);
        }
        // SAFETY: `list` is a valid access list inside the descriptor, which says its own size.
        Ok(Some(unsafe {
            let size = usize::from((*list).AclSize);
            std::slice::from_raw_parts(list.cast::<u8>(), size).to_vec()
        }))
    }

    /// Whether the folder above may change the list.
    fn is_protected(&self) -> io::Result<bool> {
        let (mut control, mut revision) = (0, 0);
        // SAFETY: the descriptor is valid while `self` lives; the others are places of ours.
        succeeded(unsafe {
            GetSecurityDescriptorControl(self.0.as_ptr(), &raw mut control, &raw mut revision)
        })?;
        Ok(control & SE_DACL_PROTECTED != 0)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: both calls that make descriptors say to free them with `LocalFree`; once, here.
        unsafe { LocalFree(self.0.as_ptr()) };
    }
}

/// Whose a file is and who may do what with it, as bytes.
pub(crate) struct Security {
    /// The owner's SID.
    pub(crate) owner: Vec<u8>,
    /// The access list; `None` when there is none, which allows everybody everything.
    pub(crate) list: Option<Vec<u8>>,
    /// Whether the list takes nothing from the folder above.
    pub(crate) protected: bool,
}

/// Reads whose an open file or folder is, and its access list. The handle needs `READ_CONTROL`.
pub(crate) fn security_of(file: BorrowedHandle<'_>) -> io::Result<Security> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is open while borrowed; the places are ours, and what is not wanted is null.
    no_error(unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    })?;
    let descriptor = Descriptor::new(descriptor)?;
    Ok(Security {
        // SAFETY: `owner` points into `descriptor`, which is still there.
        owner: unsafe { sid_bytes(owner) }?,
        list: descriptor.list()?,
        protected: descriptor.is_protected()?,
    })
}

/// Copies a SID.
///
/// # Safety
/// `sid` must be null or point to a SID that lives through the call.
unsafe fn sid_bytes(sid: PSID) -> io::Result<Vec<u8>> {
    // SAFETY: by this function's contract, once it is known not to be null.
    unsafe {
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows gave no valid user identity",
            ));
        }
        let length = GetLengthSid(sid) as usize;
        Ok(std::slice::from_raw_parts(sid.cast::<u8>(), length).to_vec())
    }
}

/// Gives an open file or folder another access list. `protected`: nothing is taken from the folder
/// above. What lies in a folder and takes its rights from it is changed along. The handle needs
/// `READ_CONTROL` and `WRITE_DAC`.
pub(crate) fn set_list(file: BorrowedHandle<'_>, list: &[u8], protected: bool) -> io::Result<()> {
    // An access list is aligned to 4 bytes.
    let aligned: Vec<u32> = list
        .chunks(4)
        .map(|part| {
            let mut word = [0_u8; 4];
            for (to, from) in word.iter_mut().zip(part) {
                *to = *from;
            }
            u32::from_ne_bytes(word)
        })
        .collect();
    if aligned.len() * 4 < size_of::<ACL>() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let what = DACL_SECURITY_INFORMATION
        | if protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    // SAFETY: the handle is open while borrowed. `aligned` holds an access list that Windows itself
    // gave (`Descriptor::list`), whole and aligned, and lives through the call.
    no_error(unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            what,
            ptr::null_mut(),
            ptr::null_mut(),
            aligned.as_ptr().cast(),
            ptr::null(),
        )
    })
}

/// Gives an open file or folder the access list of `descriptor`, protected from the folder above.
pub(crate) fn set_private(file: BorrowedHandle<'_>, descriptor: &Descriptor) -> io::Result<()> {
    let list = descriptor
        .list()?
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    set_list(file, &list, true)
}

/// The SID of the user this process runs as.
pub(crate) fn my_sid() -> io::Result<Vec<u8>> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the process's own pseudo handle is always valid; `token` is a place for a handle.
    succeeded(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    // SAFETY: a new handle that nobody else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // A SID is at most 68 bytes; `u64` for the pointer's alignment.
    let mut buffer = [0_u64; 32];
    let mut length = 0;
    // SAFETY: the token is open and `buffer` as large as is said. On success it starts with a
    // `TOKEN_USER`, whose SID lies in `buffer` too and is copied while that is there.
    unsafe {
        succeeded(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_u32::<[u64; 32]>(),
            &raw mut length,
        ))?;
        sid_bytes((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

// The user's folders.

type GetKnownFolderPath =
    unsafe extern "system" fn(*const GUID, u32, HANDLE, *mut PWSTR) -> HRESULT;
type FreeTaskMemory = unsafe extern "system" fn(*const c_void);

/// Where one of the user's folders is (`SHGetKnownFolderPath`, which knows where the user moved it).
///
/// The function is looked up when it is asked for and not imported, for the reason at the top. Both
/// libraries stay loaded: the program that asks this has a window and needs them anyway.
pub(crate) fn known_folder(folder: &GUID) -> Option<PathBuf> {
    let load = |name: &str| {
        let name = wide_z(name);
        // SAFETY: `name` ends in a zero; only Windows' own folder is searched.
        let library =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        (!library.is_null()).then_some(library)
    };
    // SAFETY: the libraries are loaded and stay so, the names end in a zero, and the types are those
    // Microsoft documents for the two functions (`shlobj_core.h`, `combaseapi.h`).
    let (get, free) = unsafe {
        let get = GetProcAddress(
            load("shell32.dll")?,
            c"SHGetKnownFolderPath".as_ptr().cast(),
        )?;
        let free = GetProcAddress(load("ole32.dll")?, c"CoTaskMemFree".as_ptr().cast())?;
        (
            transmute::<unsafe extern "system" fn() -> isize, GetKnownFolderPath>(get),
            transmute::<unsafe extern "system" fn() -> isize, FreeTaskMemory>(free),
        )
    };
    let mut path: PWSTR = ptr::null_mut();
    // SAFETY: `folder` and `path` are ours; no token means the user of this process. On success `path`
    // is text that ends in a zero. It is freed whether the call succeeded or not, as documented, and
    // not used afterwards.
    unsafe {
        let result = get(folder, 0, ptr::null_mut(), &raw mut path);
        let found = (result >= 0 && !path.is_null()).then(|| {
            let length = (0..).take_while(|&at| *path.add(at) != 0).count();
            OsString::from_wide(std::slice::from_raw_parts(path, length))
        });
        free(path.cast_const().cast());
        found.map(PathBuf::from)
    }
}
