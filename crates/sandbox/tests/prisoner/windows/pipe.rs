//! The channel: two ends of a pipe as the product makes them (docs/PORT.md 3.1), read and written
//! like a stream.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use asya_connect_sandbox::OwnedRaw;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile,
    SECURITY_ANONYMOUS, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE};
use windows_sys::core::BOOL;

use super::watch::wide;

/// How long the test waits for a prisoner's word.
const PATIENCE: Duration = Duration::from_secs(20);

/// One end. It owns an event, which a locked prisoner could still make, but need not.
pub(crate) struct Stream {
    handle: OwnedHandle,
    event: OwnedHandle,
    limit: u32,
}

/// A channel: the test's end and the prisoner's.
pub(crate) fn channel() -> (Stream, OwnedRaw) {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        r"\\.\pipe\asya-connect-test-{}-{}",
        std::process::id(),
        NUMBER.fetch_add(1, Ordering::Relaxed)
    );
    // SAFETY: a name with its end mark; the access list is the default one.
    let ours = unsafe {
        CreateNamedPipeW(
            wide(&name).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            null(),
        )
    };
    assert_ne!(ours, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
    // SAFETY: the call made it for us.
    let ours = Stream::new(
        unsafe { OwnedHandle::from_raw_handle(ours) },
        Some(PATIENCE),
    );
    let theirs = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_ANONYMOUS)
        .open(&name)
        .unwrap();
    // The other end is there, so this does not wait, and says so with an error.
    let mut overlapped = ours.overlapped();
    // SAFETY: an open pipe, and a structure that the system is done with when the call says that
    // the other end is connected; anything else ends the test.
    let connected = unsafe { ConnectNamedPipe(ours.handle.as_raw_handle(), &mut overlapped) };
    let code = io::Error::last_os_error().raw_os_error();
    if connected != 0 || code != Some(ERROR_PIPE_CONNECTED.cast_signed()) {
        // The structure must outlive a call that is still waiting.
        std::process::abort();
    }
    (ours, theirs.into())
}

impl Stream {
    pub(super) fn new(handle: OwnedHandle, limit: Option<Duration>) -> Self {
        // SAFETY: no attributes and no name; reset by hand, as `OVERLAPPED` wants it.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        assert!(!event.is_null(), "{}", io::Error::last_os_error());
        Self {
            handle,
            // SAFETY: the call made it for us.
            event: unsafe { OwnedHandle::from_raw_handle(event) },
            limit: limit.map_or(INFINITE, |limit| limit.as_millis().try_into().unwrap()),
        }
    }

    pub(super) fn handle(&self) -> &OwnedHandle {
        &self.handle
    }

    fn overlapped(&self) -> OVERLAPPED {
        OVERLAPPED {
            hEvent: self.event.as_raw_handle(),
            ..OVERLAPPED::default()
        }
    }

    /// Starts an operation and waits for its end, or takes it back when it is late. When this
    /// returns, the system holds nothing of ours any more.
    fn run(&self, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL) -> io::Result<usize> {
        let pipe = self.handle.as_raw_handle();
        let mut overlapped = self.overlapped();
        let is = |error: &io::Error, code: u32| error.raw_os_error() == Some(code.cast_signed());
        if start(pipe, &mut overlapped) == 0 {
            let error = io::Error::last_os_error();
            if !is(&error, ERROR_IO_PENDING) {
                return Err(error);
            }
        }
        let mut count = 0;
        // SAFETY: the operation was started on this pipe with this structure.
        if unsafe { GetOverlappedResultEx(pipe, &overlapped, &mut count, self.limit, 0) } != 0 {
            return Ok(count as usize);
        }
        let error = io::Error::last_os_error();
        if !is(&error, WAIT_TIMEOUT) && !is(&error, ERROR_IO_INCOMPLETE) {
            return Err(error);
        }
        // SAFETY: as above. Waiting for the end after the cancel makes the memory ours again.
        let done = unsafe {
            CancelIoEx(pipe, &overlapped);
            GetOverlappedResult(pipe, &overlapped, &mut count, 1)
        };
        if done != 0 {
            Ok(count as usize)
        } else {
            Err(io::ErrorKind::TimedOut.into())
        }
    }
}

impl Read for Stream {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        let length = u32::try_from(room.len()).unwrap_or(u32::MAX);
        let read = self.run(|pipe, overlapped| {
            // SAFETY: the room and the structure outlive the operation, as `run` waits for its end.
            unsafe { ReadFile(pipe, room.as_mut_ptr(), length, null_mut(), overlapped) }
        });
        match read {
            // The other end is closed.
            Err(error)
                if [ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED]
                    .map(|code| Some(code.cast_signed()))
                    .contains(&error.raw_os_error()) =>
            {
                Ok(0)
            }
            read => read,
        }
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.run(|pipe, overlapped| {
            // SAFETY: as in `read`.
            unsafe { WriteFile(pipe, bytes.as_ptr(), length, null_mut(), overlapped) }
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
