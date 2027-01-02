//! Windows: waiting for changes in a folder.

use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, WAIT_FAILED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY,
    FILE_NOTIFY_CHANGE_SIZE, ReadDirectoryChangesW,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};

/// Everything a refresh would see.
const CHANGES: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_ATTRIBUTES
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_CREATION
    | FILE_NOTIFY_CHANGE_SECURITY;

/// An event that stays set.
#[derive(Debug)]
pub(crate) struct Event(OwnedHandle);

impl Event {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: no security attributes and no name; the other arguments are numbers.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so this is a new handle that nobody else owns.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(event) }))
    }

    pub(crate) fn set(&self) {
        // SAFETY: the event is open while `self` is. It can only fail for a handle that is none.
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }
}

/// How [`changes`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waited {
    /// So many bytes of the buffer hold changes; 0: there were more than fit.
    Changes(usize),
    /// Nothing changed in that time.
    Nothing,
    /// The stop event is set.
    Stopped,
}

/// Waits for changes in `folder` (opened with `FILE_LIST_DIRECTORY` and `FILE_FLAG_OVERLAPPED`) and
/// everything below it, for `patience` at most or until `stop` is set. `asked` is called once Windows
/// has taken the question: changes from then on are not missed, also between two calls.
pub(crate) fn changes(
    folder: BorrowedHandle<'_>,
    stop: &Event,
    buffer: &mut [u32],
    patience: Duration,
    asked: &mut dyn FnMut(),
) -> io::Result<Waited> {
    let done = Event::new()?;
    let mut overlapped = OVERLAPPED {
        hEvent: done.0.as_raw_handle(),
        ..OVERLAPPED::default()
    };
    // One pointer for every call: Windows writes through it meanwhile.
    let operation = &raw mut overlapped;
    // Windows takes at most this much from a server, and `BUFFER` is no more.
    let room = u32::try_from(size_of_val(buffer)).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: the folder is open while borrowed. `buffer` is aligned to 4 bytes, as the call wants,
    // and `room` is its size. It and `overlapped` are written to until the operation is over, and
    // no way out of this function but the error right here comes before `GetOverlappedResult` has
    // waited for that.
    let taken = unsafe {
        ReadDirectoryChangesW(
            folder.as_raw_handle(),
            buffer.as_mut_ptr().cast(),
            room,
            1,
            CHANGES,
            ptr::null_mut(),
            operation,
            None,
        )
    };
    if taken == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_PENDING.cast_signed()) {
            return Err(error);
        }
    }
    // A panic in there would leave this function with the operation still going on.
    let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(asked));
    let events = [done.0.as_raw_handle(), stop.0.as_raw_handle()];
    let milliseconds = u32::try_from(patience.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: two handles that stay open through the call.
    let woken = unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, milliseconds) };
    let failed = (woken == WAIT_FAILED).then(io::Error::last_os_error);
    if woken != WAIT_OBJECT_0 {
        // SAFETY: the operation of this folder and this `overlapped`. That there is none any more is
        // no failure: it was done in the meantime.
        unsafe { CancelIoEx(folder.as_raw_handle(), operation) };
    }
    let mut bytes = 0;
    // SAFETY: waits until the operation is over, done or cancelled; after that Windows uses neither
    // the buffer nor `overlapped`.
    let completed =
        unsafe { GetOverlappedResult(folder.as_raw_handle(), operation, &raw mut bytes, 1) };
    let result = if completed == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(bytes)
    };
    if let Err(panic) = asked {
        std::panic::resume_unwind(panic);
    }
    if let Some(error) = failed {
        return Err(error);
    }
    if woken == WAIT_OBJECT_0 + 1 {
        return Ok(Waited::Stopped);
    }
    match result {
        // Also when it was done just as it was to be cancelled.
        Ok(bytes) => Ok(Waited::Changes(bytes as usize)),
        Err(error)
            if woken != WAIT_OBJECT_0
                && error.raw_os_error() == Some(ERROR_OPERATION_ABORTED.cast_signed()) =>
        {
            Ok(Waited::Nothing)
        }
        Err(error) => Err(error),
    }
}
