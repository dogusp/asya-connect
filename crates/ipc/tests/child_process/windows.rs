//! Windows: the worker inherits its end of the channel and finds its number on the command line; a
//! connection is two pipes, whose other ends the relay has. Bytes the crate would never write go
//! straight into the pipe.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::process::{Child, Command};
use std::ptr::{null, null_mut};

use asya_connect_ipc::framed::{FramingError, header};
use asya_connect_ipc::{
    BorrowedRaw, ChannelStart, ChildEnd, Error, MAX_PACKET_BYTES, PeerProcess, SandboxReport,
    StreamHandles,
};
use tokio::io::AsyncReadExt;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE, HANDLE_FLAG_INHERIT, SetHandleInformation,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, WriteFile,
};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::CreateEventW;

use crate::{Hostile, How, TestResult, ensure};

pub(crate) const REPORT: SandboxReport = SandboxReport::Windows {
    container: true,
    capabilities: 0,
    restricted: true,
    job: true,
    mitigations: 0b1_1111,
    tried: 0b11,
};

pub(crate) const HOSTILE: &[Hostile] = &[
    Hostile {
        name: "no header",
        send: How::Raw(|channel| write(channel, b"GET / HTTP/1.1")),
        refused: |e| matches!(e, Error::Framing(FramingError::NotAHeader)),
    },
    Hostile {
        name: "a frame that is too large",
        send: How::Raw(|channel| write(channel, &header(0, MAX_PACKET_BYTES as u32 + 1))),
        refused: |e| matches!(e, Error::Framing(FramingError::PayloadSize(_))),
    },
    Hostile {
        name: "an end inside a frame",
        send: How::Raw(|channel| {
            write(channel, &header(0, 10))?;
            write(channel, b"half")
        }),
        refused: |e| matches!(e, Error::Framing(FramingError::EndInside)),
    },
    Hostile {
        name: "a handle's number",
        send: How::Raw(|channel| {
            let mut frame = header(1, 1).to_vec();
            frame.extend_from_slice(&4_u64.to_le_bytes());
            frame.push(b'x');
            write(channel, &frame)
        }),
        refused: |e| matches!(e, Error::Framing(FramingError::HandlesRefused(1))),
    },
];

/// Nothing to hold: handles have no fixed places.
pub(crate) fn hold_the_channel_s_place() -> io::Result<()> {
    Ok(())
}

pub(crate) fn spawn(mut command: Command, channel: ChildEnd) -> io::Result<Child> {
    let handle = channel.raw_handle().as_raw_handle();
    // SAFETY: an open handle of this process.
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // An inherited handle has the same number in the child. Nothing else is started meanwhile.
    command.arg(format!("--channel={}", handle.addr()));
    command.spawn()
}

pub(crate) fn peer(child: &Child) -> Result<PeerProcess, Error> {
    let process = child.as_handle().try_clone_to_owned()?;
    Ok(PeerProcess::from_raw(Some(process)))
}

pub(crate) fn channel_start(args: &[String]) -> Result<ChannelStart, &'static str> {
    args.iter()
        .find_map(|arg| arg.strip_prefix("--channel="))
        .and_then(|number| number.parse().ok())
        .map(ChannelStart::Named)
        .ok_or("no --channel")
}

/// Not counted: the system's own threads open and close handles at any time. No handle can come to
/// the main process here, and `channel/windows.rs` tests that those it gives are taken back.
pub(crate) fn open_handles() -> io::Result<Option<usize>> {
    Ok(None)
}

/// The relay's ends of a connection.
pub(crate) struct Server {
    _down: NamedPipeServer,
    up: NamedPipeServer,
}

/// A connection as the broker makes it, and the ends its relay keeps.
pub(crate) async fn connection() -> Result<(StreamHandles, Server), Box<dyn std::error::Error>> {
    let name = |way: &str| format!(r"\\.\pipe\asya-connect-test-{}-{way}", std::process::id());
    let open = |name: &str, access: u32| -> io::Result<File> {
        OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(name)
    };
    let down = ServerOptions::new()
        .access_inbound(false)
        .first_pipe_instance(true)
        .create(name("down"))?;
    let reading = open(&name("down"), GENERIC_READ)?;
    down.connect().await?;
    let up = ServerOptions::new()
        .access_outbound(false)
        .first_pipe_instance(true)
        .create(name("up"))?;
    let writing = open(&name("up"), GENERIC_WRITE | FILE_READ_ATTRIBUTES)?;
    up.connect().await?;
    Ok((
        StreamHandles::from_pipes(reading.into(), writing.into()),
        Server { _down: down, up },
    ))
}

impl Server {
    /// Everything up to the end of what the worker writes.
    pub(crate) async fn read_all(mut self) -> io::Result<Vec<u8>> {
        let mut all = Vec::new();
        match self.up.read_to_end(&mut all).await {
            // A pipe says its end as an error.
            Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error),
            _ => Ok(all),
        }
    }
}

/// Writes `bytes` as they are, and waits until the pipe took them.
fn write(channel: BorrowedRaw<'_>, bytes: &[u8]) -> TestResult {
    // SAFETY: no attributes and no name; the result is checked and owned here alone.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    ensure(!event.is_null(), "no event")?;
    // SAFETY: just made, and owned by nobody else.
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    let mut overlapped = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..OVERLAPPED::default()
    };
    let mut written = 0;
    // SAFETY: `bytes` and the structure outlive the operation, which is waited for before this
    // returns.
    let done = unsafe {
        let pipe = channel.as_raw_handle();
        let len = u32::try_from(bytes.len())?;
        let started = WriteFile(pipe, bytes.as_ptr(), len, null_mut(), &mut overlapped);
        let error = io::Error::last_os_error();
        if started == 0 && error.raw_os_error() != Some(ERROR_IO_PENDING.cast_signed()) {
            return Err(error.into());
        }
        GetOverlappedResult(pipe, &overlapped, &mut written, 1)
    };
    if done == 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure(
        written as usize == bytes.len(),
        "not everything was written",
    )
}
