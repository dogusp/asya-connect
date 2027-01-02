//! Pipes as PORT.md 3.1 makes them, and lines of text over them with a limit on every wait.

use std::os::windows::io::OwnedHandle;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
    GENERIC_READ, GENERIC_WRITE, GetLastError, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::Threading::CreateEventW;

use crate::win::{Descriptor, Failure, Result, Sid, own, raw, wide};

pub const BUFFER: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Both ways: the channel.
    Both,
    /// The main process writes, the worker reads.
    Down,
    /// The worker writes, the main process reads.
    Up,
}

/// The main process's end and the worker's. The worker's can be inherited only if `inherit` says so.
pub fn pair(direction: Direction, user: &Sid, inherit: bool) -> Result<(OwnedHandle, OwnedHandle)> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| Failure::new("getrandom", u32::MAX))?;
    let digits: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let name = wide(&format!(r"\\.\pipe\asya-connect-{digits}"));
    let (main_access, worker_access) = match direction {
        Direction::Both => (PIPE_ACCESS_DUPLEX, GENERIC_READ | GENERIC_WRITE),
        Direction::Down => (PIPE_ACCESS_OUTBOUND, GENERIC_READ),
        Direction::Up => (PIPE_ACCESS_INBOUND, GENERIC_WRITE),
    };
    let list = Descriptor::parse(&format!("D:P(A;;GA;;;{})", user.text()?))?;
    let attributes = list.attributes(false);
    // SAFETY: a string with its end mark and attributes that live until the call returns.
    let main = own(
        unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                main_access | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER as u32,
                BUFFER as u32,
                0,
                &attributes,
            )
        },
        "CreateNamedPipeW",
    )?;
    let attributes = list.attributes(inherit);
    // SAFETY: as above.
    let worker = own(
        unsafe {
            CreateFileW(
                name.as_ptr(),
                worker_access,
                0,
                &attributes,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                null_mut(),
            )
        },
        "CreateFileW of the pipe's other end",
    )?;
    // The other end is there already, so this answers at once and only says so.
    let event = event()?;
    // SAFETY: all zero is a valid `OVERLAPPED`.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.hEvent = raw(&event);
    // SAFETY: an overlapped handle of ours; with the other end there the call never stays pending.
    let connected = unsafe { ConnectNamedPipe(raw(&main), &mut overlapped) };
    if connected == 0 {
        let failure = Failure::last("ConnectNamedPipe");
        if failure.code != ERROR_PIPE_CONNECTED {
            // SAFETY: nothing of ours stays with the kernel when this frame ends.
            unsafe {
                let mut count = 0;
                CancelIoEx(raw(&main), &overlapped);
                if failure.code == ERROR_IO_PENDING {
                    GetOverlappedResult(raw(&main), &overlapped, &mut count, 1);
                }
            }
            return Err(failure);
        }
    }
    Ok((main, worker))
}

/// An event without a name that is reset by hand.
pub fn event() -> Result<OwnedHandle> {
    // SAFETY: no attributes, no name.
    own(
        unsafe { CreateEventW(null(), 1, 0, null()) },
        "CreateEventW",
    )
}

/// One end, used with an event and a deadline, as the worker does before it has a runtime (4.1).
pub struct Pipe {
    handle: OwnedHandle,
    reading: OwnedHandle,
    writing: OwnedHandle,
    waiting: Vec<u8>,
}

impl Pipe {
    /// Makes its events now: a locked worker should need nothing more.
    pub fn new(handle: OwnedHandle) -> Result<Self> {
        Ok(Self {
            handle,
            reading: event()?,
            writing: event()?,
            waiting: Vec::new(),
        })
    }

    pub fn handle(&self) -> &OwnedHandle {
        &self.handle
    }

    /// Waits for an operation that was started with `overlapped`, and takes it back when it is late.
    /// When this returns, the kernel holds nothing of ours.
    fn finish(&self, overlapped: &OVERLAPPED, limit: Duration, step: &str) -> Result<usize> {
        let mut count = 0;
        let limit = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: the operation was started on this handle with this structure.
        if unsafe { GetOverlappedResultEx(raw(&self.handle), overlapped, &mut count, limit, 0) }
            != 0
        {
            return Ok(count as usize);
        }
        let failure = Failure::last(step);
        if failure.code != WAIT_TIMEOUT
            && failure.code != windows_sys::Win32::Foundation::ERROR_IO_INCOMPLETE
        {
            return Err(failure);
        }
        // SAFETY: as above; waiting for the end after the cancel is what makes the memory ours again.
        unsafe {
            CancelIoEx(raw(&self.handle), overlapped);
            if GetOverlappedResult(raw(&self.handle), overlapped, &mut count, 1) != 0 {
                return Ok(count as usize);
            }
        }
        Err(Failure::new(step, WAIT_TIMEOUT))
    }

    /// Up to `room` bytes; none means that the other side closed its end.
    pub fn read(&self, room: &mut [u8], limit: Duration) -> Result<usize> {
        // SAFETY: all zero is a valid `OVERLAPPED`.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = raw(&self.reading);
        let length = u32::try_from(room.len()).unwrap_or(u32::MAX);
        // SAFETY: the buffer and the structure outlive the operation: `finish` waits for its end.
        let started = unsafe {
            ReadFile(
                raw(&self.handle),
                room.as_mut_ptr(),
                length,
                null_mut(),
                &mut overlapped,
            )
        };
        // SAFETY: reads a value of this thread.
        let code = if started == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        let result = match code {
            0 | ERROR_IO_PENDING => self.finish(&overlapped, limit, "ReadFile"),
            code => Err(Failure::new("ReadFile", code)),
        };
        match result {
            Err(failure)
                if matches!(failure.code, ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) =>
            {
                Ok(0)
            }
            result => result,
        }
    }

    pub fn write(&self, mut bytes: &[u8], limit: Duration) -> Result<()> {
        let end = Instant::now() + limit;
        while !bytes.is_empty() {
            // SAFETY: all zero is a valid `OVERLAPPED`.
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = raw(&self.writing);
            let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            // SAFETY: as in `read`.
            let started = unsafe {
                WriteFile(
                    raw(&self.handle),
                    bytes.as_ptr(),
                    length,
                    null_mut(),
                    &mut overlapped,
                )
            };
            // SAFETY: reads a value of this thread.
            let code = if started == 0 {
                unsafe { GetLastError() }
            } else {
                0
            };
            let written = match code {
                0 | ERROR_IO_PENDING => self.finish(
                    &overlapped,
                    end.saturating_duration_since(Instant::now()),
                    "WriteFile",
                )?,
                code => return Err(Failure::new("WriteFile", code)),
            };
            bytes = &bytes[written..];
        }
        Ok(())
    }

    /// One line. Line breaks inside it become spaces.
    pub fn send(&self, line: &str) -> Result<()> {
        let mut bytes = line.replace(['\r', '\n'], " ").into_bytes();
        bytes.push(b'\n');
        self.write(&bytes, Duration::from_secs(10))
    }

    /// The next line; none means that the other side is gone. What came of a line stays when it is late.
    pub fn line(&mut self, limit: Duration) -> Result<Option<String>> {
        let end = Instant::now() + limit;
        loop {
            if let Some(at) = self.waiting.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.waiting.drain(..=at).collect();
                return Ok(Some(String::from_utf8_lossy(&line[..at]).into_owned()));
            }
            let mut room = [0_u8; 4096];
            let count = self.read(&mut room, end.saturating_duration_since(Instant::now()))?;
            if count == 0 {
                return Ok(None);
            }
            self.waiting.extend_from_slice(&room[..count]);
        }
    }
}
