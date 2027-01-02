//! Windows: handles, pipes used with an event and a deadline, sections and their views.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{
    AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, IntoRawHandle, OwnedHandle, RawHandle,
};
use std::ptr::{NonNull, null, null_mut};
use std::time::{Duration, Instant};

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};
use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_HANDLE_OPTIONS, DUPLICATE_SAME_ACCESS, DuplicateHandle,
    ERROR_BROKEN_PIPE, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, GetHandleInformation, HANDLE, INVALID_HANDLE_VALUE, LocalFree, STATUS_PENDING,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_TYPE_DISK,
    FILE_TYPE_PIPE, GetFileType, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
    PAGE_READWRITE, SEC_COMMIT, UnmapViewOfFile, VirtualLock,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken,
};
use windows_sys::core::{BOOL, PWSTR};

use crate::channel::ChannelStart;
use crate::error::{Error, HandleRejection};
use crate::mapping::Access;

/// The buffers of a pipe, each way. Accounting only: a write larger than this still goes, in as
/// many pieces as the reader takes it in.
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// `SECURITY_DESCRIPTOR_REVISION` of `winnt.h`, the only revision there is.
const DESCRIPTOR_REVISION: u32 = 1;

/// The handle, borrowed: one name for both system families.
pub(crate) fn borrow(handle: &OwnedHandle) -> BorrowedHandle<'_> {
    handle.as_handle()
}

/// The error of the call just made.
fn failed() -> io::Error {
    io::Error::last_os_error()
}

fn check(ok: BOOL) -> io::Result<()> {
    if ok == 0 { Err(failed()) } else { Ok(()) }
}

/// Takes a handle a call just made; both ways of saying "none" are errors.
fn own(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(failed());
    }
    // SAFETY: the call that returned it gave it to this process alone, and to nobody else in it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn is_code(error: &io::Error, codes: &[u32]) -> bool {
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code.cast_unsigned()))
}

/// Whether `error` says that the other end of a pipe is gone.
pub(crate) fn is_gone(error: &io::Error) -> bool {
    is_code(
        error,
        &[ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED],
    )
}

/// UTF-16 with its end mark.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

// --- Access lists --------------------------------------------------------------------------------

/// The user this process runs as, as text.
fn user() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the pseudo-handle of this process, and a place for the result.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    let token = own(token)?;
    // A TOKEN_USER and the SID behind it, which has 68 bytes at most; in `u64`s, so that the
    // structure is aligned.
    let mut room = [0_u64; 16];
    let size = u32::try_from(size_of_val(&room)).unwrap_or(0);
    let mut used = 0;
    // SAFETY: `size` writable bytes, and a place for the size.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            room.as_mut_ptr().cast(),
            size,
            &mut used,
        )
    })?;
    // SAFETY: the call filled in a `TOKEN_USER`, and `room` is aligned for it.
    let sid = unsafe { (*room.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: PWSTR = null_mut();
    // SAFETY: a valid SID inside `room`, which still lives, and a place for the result.
    check(unsafe { ConvertSidToStringSidW(sid, &mut text) })?;
    let mut units = Vec::new();
    // SAFETY: the call made a string that ends with a zero, read up to there and freed once.
    unsafe {
        let mut at = text;
        while *at != 0 {
            units.push(*at);
            at = at.add(1);
        }
        LocalFree(text.cast());
    }
    String::from_utf16(&units).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// A security descriptor made from its text form (SDDL).
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn parse(text: &str) -> io::Result<Self> {
        let mut made: PSECURITY_DESCRIPTOR = null_mut();
        let text = wide(text);
        // SAFETY: a string with its end mark, and a place for the result.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut made,
                null_mut(),
            )
        })?;
        Ok(Self(made))
    }

    /// Attributes of a handle that is not inherited. Valid only while `self` lives.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: made by the call in `parse`, which says to free it with `LocalFree`; once.
        unsafe { LocalFree(self.0) };
    }
}

// --- Handles and processes -----------------------------------------------------------------------

/// A handle of this process that names the process itself and may give handles to it: the peer of
/// a channel whose both ends are here (tests).
pub(crate) fn this_process() -> io::Result<OwnedHandle> {
    duplicate(
        // SAFETY: a pseudo-handle, valid for as long as the process.
        unsafe { GetCurrentProcess() },
        0,
        DUPLICATE_SAME_ACCESS,
    )
}

/// Another handle of this process for the same object, with the same rights.
pub(crate) fn clone(handle: &OwnedHandle) -> io::Result<OwnedHandle> {
    duplicate(handle.as_raw_handle(), 0, DUPLICATE_SAME_ACCESS)
}

/// Duplicates a handle of this process into this process, never inherited.
fn duplicate(
    handle: HANDLE,
    access: u32,
    options: DUPLICATE_HANDLE_OPTIONS,
) -> io::Result<OwnedHandle> {
    let mut copy = null_mut();
    // SAFETY: handles of this process and a place for the result.
    check(unsafe {
        let this = GetCurrentProcess();
        DuplicateHandle(this, handle, this, &mut copy, access, 0, options)
    })?;
    own(copy)
}

/// Gives `handle` to `peer`, with the rights it has: closes it here and returns its value there.
pub(crate) fn give(peer: &OwnedHandle, handle: OwnedHandle) -> io::Result<u64> {
    let mut there = null_mut();
    // With DUPLICATE_CLOSE_SOURCE the system closes the source even when the call fails, so
    // ownership ends here, before it.
    let here = handle.into_raw_handle();
    // SAFETY: a handle of this process that nothing owns any more, a process handle with
    // PROCESS_DUP_HANDLE, and a place for the result.
    check(unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            here,
            peer.as_raw_handle(),
            &mut there,
            0,
            0,
            DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
        )
    })?;
    Ok(there.addr() as u64)
}

/// Closes in `peer` a handle that [`give`] put there and that `peer` was never told of.
pub(crate) fn take_back(peer: &OwnedHandle, there: u64) {
    let Ok(there) = usize::try_from(there) else {
        return;
    };
    // SAFETY: closes a handle of the other process, no memory and no handle of this one. An error
    // means that the process ended, and its handles with it.
    let _ = unsafe {
        DuplicateHandle(
            peer.as_raw_handle(),
            std::ptr::without_provenance_mut(there),
            null_mut(),
            null_mut(),
            0,
            0,
            DUPLICATE_CLOSE_SOURCE,
        )
    };
}

/// Takes a handle the main process put into this process and named in a frame.
///
/// Real handles are positive and multiples of 4. Negative numbers name this process, this thread and
/// their tokens without being handles of anything (`GetCurrentProcess` is -1), and the system passes
/// over the two lowest bits, so that one handle would have four numbers, and four owners.
pub(crate) fn adopt(number: u64) -> Result<OwnedHandle, Error> {
    let raw: RawHandle = usize::try_from(number)
        .ok()
        .filter(|value| value.cast_signed() > 0 && value.is_multiple_of(4))
        .map(std::ptr::without_provenance_mut)
        .ok_or(HandleRejection::NotAHandle)?;
    let mut flags = 0;
    // SAFETY: only asks; a number that is no handle gives an error.
    if unsafe { GetHandleInformation(raw, &mut flags) } == 0 {
        return Err(HandleRejection::NotAHandle.into());
    }
    // SAFETY: the main process, which this one trusts, duplicated it for this message alone; a
    // frame names no handle twice (`framed`), so this is its one owner.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// Takes the handle a worker was started with (`--channel=`). Only [`crate::Channel::take`] calls
/// this, once per process.
pub(crate) fn inherited(start: ChannelStart) -> Result<OwnedHandle, Error> {
    match start {
        // There are no fixed places for handles.
        ChannelStart::Fixed => Err(HandleRejection::NotAChannel.into()),
        ChannelStart::Named(number) => adopt(number),
    }
}

/// Whether `handle` is a file with its data on a disk. It holds no folder: the main process opens
/// none for a worker in this way, and a read or a write of one fails.
pub(crate) fn is_file(handle: BorrowedHandle<'_>) -> io::Result<bool> {
    // SAFETY: an open handle.
    Ok(unsafe { GetFileType(handle.as_raw_handle()) == FILE_TYPE_DISK })
}

// --- Pipes ---------------------------------------------------------------------------------------

/// Whether `handle` is a pipe (or a socket, which the system calls one too).
pub(crate) fn is_pipe(handle: BorrowedHandle<'_>) -> bool {
    // SAFETY: an open handle.
    unsafe { GetFileType(handle.as_raw_handle()) == FILE_TYPE_PIPE }
}

/// A pipe with both its ends, the main process's first. Its name is random, only this user may
/// open it, only one instance of it can be, and its one other end is opened here, before anybody
/// else could. Neither end is inherited, and nobody can take on this process's identity through it.
pub(crate) fn pipe_pair() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(io::Error::from)?;
    let name = wide(&format!(
        r"\\.\pipe\asya-connect-{:032x}",
        u128::from_le_bytes(random)
    ));
    let access = Descriptor::parse(&format!("D:P(A;;GA;;;{})", user()?))?;
    let attributes = access.attributes();
    // SAFETY: a string with its end mark, and attributes whose descriptor lives to the end of
    // this function.
    let main = own(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &attributes,
        )
    })?;
    // SAFETY: as above.
    let worker = own(unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &attributes,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            null_mut(),
        )
    })?;
    // The other end is there already, so this answers at once and only says so.
    let done = event()?;
    let mut overlapped = OVERLAPPED {
        hEvent: done.as_raw_handle(),
        ..OVERLAPPED::default()
    };
    // SAFETY: an overlapped handle of ours, and a structure that outlives the operation: it is
    // finished or cancelled and waited for below.
    if unsafe { ConnectNamedPipe(main.as_raw_handle(), &mut overlapped) } == 0 {
        let error = failed();
        if is_code(&error, &[ERROR_IO_PENDING]) {
            finish(main.as_handle(), &overlapped, Some(Instant::now()))?;
            return Err(io::ErrorKind::NotConnected.into());
        }
        if !is_code(&error, &[ERROR_PIPE_CONNECTED]) {
            return Err(error);
        }
    }
    Ok((main, worker))
}

/// An event without a name that is reset by hand.
pub(crate) fn event() -> io::Result<OwnedHandle> {
    // SAFETY: no attributes and no name.
    own(unsafe { CreateEventW(null(), 1, 0, null()) })
}

/// The structure of one operation that says it is done through `event` and through nothing else:
/// the lowest bit of the event tells the system not to tell a completion port, which the runtime
/// may have tied the pipe to (documented with `GetQueuedCompletionStatus`).
fn operation(event: &OwnedHandle) -> OVERLAPPED {
    OVERLAPPED {
        hEvent: event.as_raw_handle().map_addr(|handle| handle | 1),
        ..OVERLAPPED::default()
    }
}

/// Whether the system still works on an operation, and so may write into its buffer and into
/// `overlapped` itself: it puts the result there as the last thing it does.
fn is_pending(overlapped: &OVERLAPPED) -> bool {
    // SAFETY: a field of a structure that is there. Volatile, as the system changes it.
    let state = unsafe { (&raw const overlapped.Internal).read_volatile() };
    state == STATUS_PENDING.cast_unsigned() as usize
}

/// Waits for an operation that was called off until the system is done with it, however it ends,
/// and gives how many bytes it moved. This has no deadline, as returning earlier would leave the
/// system a buffer that is used for something else by then. Where waiting for the event fails, it
/// asks again and again.
fn settle(handle: BorrowedHandle<'_>, overlapped: &OVERLAPPED) -> io::Result<usize> {
    let mut count = 0;
    while is_pending(overlapped) {
        // SAFETY: the operation was started on this handle with this structure.
        unsafe { GetOverlappedResult(handle.as_raw_handle(), overlapped, &mut count, 1) };
        if is_pending(overlapped) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    // It has ended: this waits for nothing and says how.
    // SAFETY: as above.
    check(unsafe { GetOverlappedResult(handle.as_raw_handle(), overlapped, &mut count, 0) })?;
    Ok(count as usize)
}

/// Waits for an operation started on `handle` with `overlapped`: how many bytes it moved, or
/// `None` when `by` passed first. In every case the system holds nothing of ours any more when
/// this returns: an operation that is late, or that could not be waited for, is called off and
/// waited for.
fn finish(
    handle: BorrowedHandle<'_>,
    overlapped: &OVERLAPPED,
    by: Option<Instant>,
) -> io::Result<Option<usize>> {
    let limit = by.map_or(INFINITE, |by| {
        let left = by.saturating_duration_since(Instant::now()).as_millis();
        u32::try_from(left).unwrap_or(INFINITE).min(INFINITE - 1)
    });
    let mut count = 0;
    // SAFETY: the operation was started on this handle with this structure.
    let done =
        unsafe { GetOverlappedResultEx(handle.as_raw_handle(), overlapped, &mut count, limit, 0) };
    if done != 0 {
        return Ok(Some(count as usize));
    }
    let error = failed();
    let late = is_code(&error, &[WAIT_TIMEOUT, ERROR_IO_INCOMPLETE]);
    // The error is the operation's own only if that has ended; otherwise the waiting failed.
    if !late && !is_pending(overlapped) {
        return Err(error);
    }
    // SAFETY: as above. That it finds nothing to call off is fine: then it has just ended.
    unsafe { CancelIoEx(handle.as_raw_handle(), overlapped) };
    match settle(handle, overlapped) {
        // It was quicker than the cancel: what it moved is not lost.
        Ok(count) => Ok(Some(count)),
        Err(ended) if !is_code(&ended, &[ERROR_OPERATION_ABORTED]) => Err(ended),
        Err(_) if late => Ok(None),
        Err(_) => Err(error),
    }
}

/// Reads up to `room.len()` bytes, waiting for the first until `by`: 0 when the other end is
/// gone, `None` when the time passed.
pub(crate) fn read_by(
    pipe: BorrowedHandle<'_>,
    room: &mut [u8],
    event: &OwnedHandle,
    by: Option<Instant>,
) -> io::Result<Option<usize>> {
    let mut overlapped = operation(event);
    let len = u32::try_from(room.len()).unwrap_or(u32::MAX);
    // SAFETY: `len` writable bytes and a structure that both outlive the operation: `finish`
    // waits for its end, and nothing between here and there returns while it runs.
    let started = unsafe {
        ReadFile(
            pipe.as_raw_handle(),
            room.as_mut_ptr(),
            len,
            null_mut(),
            &mut overlapped,
        )
    };
    let result = if started == 0 {
        match failed() {
            error if is_code(&error, &[ERROR_IO_PENDING]) => finish(pipe, &overlapped, by),
            error => Err(error),
        }
    } else {
        finish(pipe, &overlapped, None)
    };
    match result {
        Err(error) if is_gone(&error) => Ok(Some(0)),
        other => other,
    }
}

/// Writes up to `bytes.len()` bytes, waiting until `by`: how many went, or `None` when the time
/// passed.
pub(crate) fn write_by(
    pipe: BorrowedHandle<'_>,
    bytes: &[u8],
    event: &OwnedHandle,
    by: Instant,
) -> io::Result<Option<usize>> {
    let mut overlapped = operation(event);
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    // SAFETY: as in `read_by`; the system only reads the bytes.
    let started = unsafe {
        WriteFile(
            pipe.as_raw_handle(),
            bytes.as_ptr(),
            len,
            null_mut(),
            &mut overlapped,
        )
    };
    if started == 0 {
        let error = failed();
        if !is_code(&error, &[ERROR_IO_PENDING]) {
            return Err(error);
        }
        finish(pipe, &overlapped, Some(by))
    } else {
        finish(pipe, &overlapped, None)
    }
}

/// Gives the main process's end of a pipe to the runtime of this thread.
///
/// # Errors
///
/// [`Error::NoRuntime`] outside a runtime.
pub(crate) fn register_server(pipe: OwnedHandle) -> Result<NamedPipeServer, Error> {
    need_runtime()?;
    // SAFETY: an overlapped pipe whose ownership goes with the call; on an error `mio` has taken
    // it and closes it.
    Ok(unsafe { NamedPipeServer::from_raw_handle(pipe.into_raw_handle()) }?)
}

/// Gives the worker's end of a pipe to the runtime of this thread.
///
/// # Errors
///
/// [`Error::NoRuntime`] outside a runtime.
pub(crate) fn register_client(pipe: OwnedHandle) -> Result<NamedPipeClient, Error> {
    need_runtime()?;
    // SAFETY: as in `register_server`.
    Ok(unsafe { NamedPipeClient::from_raw_handle(pipe.into_raw_handle()) }?)
}

fn need_runtime() -> Result<(), Error> {
    tokio::runtime::Handle::try_current()
        .map(drop)
        .map_err(|_| Error::NoRuntime)
}

// --- Sections ------------------------------------------------------------------------------------

/// Makes `len` bytes of memory without a name, filled with zeros and taken from the system at
/// once. Its access list is present and empty, so nobody can raise the rights of a handle by
/// duplicating it or opening it again.
pub(crate) fn section(len: usize) -> io::Result<OwnedHandle> {
    let mut list = ACL::default();
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    // SAFETY: two structures of ours with their sizes; `list` outlives `descriptor`'s use below.
    unsafe {
        check(InitializeAcl(
            &mut list,
            size_of::<ACL>() as u32,
            ACL_REVISION,
        ))?;
        check(InitializeSecurityDescriptor(
            (&raw mut descriptor).cast(),
            DESCRIPTOR_REVISION,
        ))?;
        check(SetSecurityDescriptorDacl(
            (&raw mut descriptor).cast(),
            1,
            &list,
            0,
        ))?;
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (&raw mut descriptor).cast(),
        bInheritHandle: 0,
    };
    let size = len as u64;
    // SAFETY: no file (the page file backs it), no name, and attributes whose descriptor and list
    // live until the call returns.
    own(unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            &attributes,
            PAGE_READWRITE | SEC_COMMIT,
            (size >> 32) as u32,
            size as u32,
            null(),
        )
    })
}

/// A handle for the worker's side of `section`: to map it for reading and writing, and nothing
/// else. The rights are a part of those `section` has, so its access list is not asked.
pub(crate) fn for_worker(section: &OwnedHandle) -> io::Result<OwnedHandle> {
    duplicate(section.as_raw_handle(), FILE_MAP_READ | FILE_MAP_WRITE, 0)
}

/// Maps the first `len` bytes of a section. The system refuses a length above the section's.
pub(crate) fn map(
    section: BorrowedHandle<'_>,
    len: usize,
    access: Access,
) -> io::Result<NonNull<u8>> {
    let rights = match access {
        Access::Read => FILE_MAP_READ,
        Access::Write => FILE_MAP_READ | FILE_MAP_WRITE,
    };
    // SAFETY: the system chooses a fresh range, so no memory in use is replaced; a section's size
    // never changes.
    let view = unsafe { MapViewOfFile(section.as_raw_handle(), rights, 0, 0, len) };
    NonNull::new(view.Value.cast()).ok_or_else(failed)
}

/// Undoes [`map`].
///
/// # Safety
///
/// `start` is what one [`map`] returned, not unmapped before, and nothing refers to the bytes
/// any more.
pub(crate) unsafe fn unmap(start: NonNull<u8>, _len: usize) {
    let view = MEMORY_MAPPED_VIEW_ADDRESS {
        Value: start.as_ptr().cast::<c_void>(),
    };
    // An error would mean that the range was not mapped; a destructor can do nothing about it.
    // SAFETY: the caller's promise.
    let _ = unsafe { UnmapViewOfFile(view) };
}

/// Keeps mapped pages out of the page file (`VirtualLock`) until they are unmapped.
pub(crate) fn keep_in_memory(start: NonNull<u8>, len: usize) -> io::Result<()> {
    // SAFETY: locking changes no byte; a range that is not mapped gives an error.
    check(unsafe { VirtualLock(start.as_ptr().cast::<c_void>(), len) })
}

/// The rights [`for_worker`] leaves.
#[cfg(test)]
pub(crate) const WORKER_RIGHTS: u32 = FILE_MAP_READ | FILE_MAP_WRITE;

/// `SECTION_ALL_ACCESS` of `winnt.h`.
#[cfg(test)]
pub(crate) const ALL_SECTION_RIGHTS: u32 = 0x000F_001F;

/// `WRITE_DAC` of `winnt.h`.
#[cfg(test)]
pub(crate) const WRITE_DAC_RIGHT: u32 = 0x0004_0000;

/// What a worker may try with a handle it got.
#[cfg(test)]
pub(crate) fn duplicate_for_test(handle: &OwnedHandle, rights: u32) -> io::Result<OwnedHandle> {
    duplicate(handle.as_raw_handle(), rights, 0)
}

/// Whether a number names an open handle of this process.
#[cfg(test)]
pub(crate) fn is_open_for_test(number: u64) -> bool {
    let Ok(number) = usize::try_from(number) else {
        return false;
    };
    let mut flags = 0;
    // SAFETY: only asks; a number that is no handle gives an error.
    unsafe { GetHandleInformation(std::ptr::without_provenance_mut(number), &mut flags) != 0 }
}

/// An event the system can set and nobody can wait for.
#[cfg(test)]
fn deaf_event() -> io::Result<OwnedHandle> {
    use windows_sys::Win32::System::Threading::EVENT_MODIFY_STATE;

    duplicate(event()?.as_raw_handle(), EVENT_MODIFY_STATE, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::soon;

    #[test]
    fn an_operation_that_cannot_be_waited_for_leaves_nothing_behind() -> io::Result<()> {
        let (ours, theirs) = pipe_pair()?;
        let mut room = [0xaa; 4];
        let read = read_by(ours.as_handle(), &mut room, &deaf_event()?, Some(soon()));
        assert!(read.is_err(), "waited through a deaf event: {read:?}");
        // If the read still ran, it would take these bytes, into memory that is not its any more.
        let event = event()?;
        let wrote = write_by(theirs.as_handle(), b"data", &event, soon())?;
        assert_eq!(wrote, Some(4));
        assert_eq!(room, [0xaa; 4]);
        let read = read_by(ours.as_handle(), &mut room, &event, Some(soon()))?;
        assert_eq!((read, &room), (Some(4), b"data"));
        Ok(())
    }

    #[test]
    fn a_late_read_leaves_nothing_behind() -> io::Result<()> {
        let (ours, theirs) = pipe_pair()?;
        let event = event()?;
        let mut room = [0xaa; 4];
        let by = Instant::now() + Duration::from_millis(20);
        assert_eq!(
            read_by(ours.as_handle(), &mut room, &event, Some(by))?,
            None
        );
        write_by(theirs.as_handle(), b"data", &event, soon())?;
        assert_eq!(room, [0xaa; 4]);
        let read = read_by(ours.as_handle(), &mut room, &event, Some(soon()))?;
        assert_eq!((read, &room), (Some(4), b"data"));
        Ok(())
    }

    #[test]
    fn what_no_handle_can_be_is_not_taken_for_one() -> io::Result<()> {
        let refused = |number| {
            matches!(
                adopt(number),
                Err(Error::HandleRejected(HandleRejection::NotAHandle))
            )
        };
        // This process, this thread and their tokens: -1 to -6.
        for pseudo in 1..=6_u64 {
            assert!(refused(pseudo.wrapping_neg()), "-{pseudo}");
        }
        // Other numbers of one real handle.
        let handle = event()?;
        let number = handle.as_raw_handle().addr() as u64;
        for bits in 1..4 {
            assert!(refused(number | bits), "{number} with {bits}");
        }
        assert!(is_open_for_test(number), "a refused number was closed");
        Ok(())
    }
}
