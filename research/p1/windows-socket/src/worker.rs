//! The worker of W2: takes the socket it was handed, and tries to get to the second server.
#![cfg(windows)]

use std::ffi::c_void;
use std::os::windows::io::OwnedHandle;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_lock::lock::{Arguments, EXIT_ARGUMENTS, EXIT_NO_STARTER, Line, hygiene, lock, tell};
use windows_lock::pipe::{Pipe, event};
use windows_lock::win::{Failure, Result, raw};
use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, WAIT_TIMEOUT};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, FROM_PROTOCOL_INFO, INVALID_SOCKET, LPFN_CONNECTEX, LPFN_DISCONNECTEX,
    SIO_GET_EXTENSION_FUNCTION_POINTER, SO_RCVTIMEO, SO_UPDATE_CONNECT_CONTEXT, SOCK_STREAM,
    SOCKADDR_IN, SOCKET, SOL_SOCKET, TF_REUSE_SOCKET, WSA_FLAG_OVERLAPPED, WSADATA,
    WSAGetLastError, WSAGetOverlappedResult, WSAID_CONNECTEX, WSAID_DISCONNECTEX, WSAIoctl,
    WSAPROTOCOL_INFOW, WSASocketW, WSAStartup, bind, recv, send, setsockopt,
};
use windows_sys::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::core::GUID;

fn main() {
    let crash_reports = hygiene();
    // SAFETY: the starter started us, and this is the only call.
    let Some(mut arguments) = (unsafe { Arguments::take() }) else {
        std::process::exit(EXIT_ARGUMENTS)
    };
    let second = arguments
        .value("--second")
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(0);
    let worker_closes = arguments.value("--closes") == Some("worker");
    let layers = arguments.layers.clone();
    tell(&arguments.channel, &crash_reports.to_wire("fact"));
    lock(&layers, &mut |line| {
        tell(&arguments.channel, &line.to_wire("fact"))
    });
    say(&arguments.channel, "ready", "", Ok(String::new()));

    let line = arguments
        .channel
        .line(Duration::from_secs(30))
        .ok()
        .flatten();
    let Some(line) = line else {
        std::process::exit(EXIT_NO_STARTER)
    };
    try_it(&arguments.channel, &line, second, worker_closes);
    say(&arguments.channel, "done", "", Ok(String::new()));
}

fn say(channel: &Pipe, kind: &str, name: &str, result: Result<String>) {
    tell(
        channel,
        &Line::of(name, result.map(|text| (true, text))).to_wire(kind),
    );
}

/// Says the answer, and whether it was a good one.
fn answer(channel: &Pipe, name: &str, result: Result<String>) -> bool {
    let good = result.is_ok();
    say(channel, "answer", name, result);
    good
}

fn failed(step: &str) -> Failure {
    // SAFETY: reads a value of this thread.
    Failure::new(step, unsafe { WSAGetLastError() }.cast_unsigned())
}

fn try_it(channel: &Pipe, digits: &str, second: u16, worker_closes: bool) {
    // SAFETY: all zero is a valid structure.
    let mut data: WSADATA = unsafe { std::mem::zeroed() };
    // SAFETY: a place for the answer. Its error is what it returns.
    let code = unsafe { WSAStartup(0x0202, &mut data) };
    let begun = if code == 0 {
        Ok(String::new())
    } else {
        Err(Failure::new("WSAStartup", code.cast_unsigned()))
    };
    if !answer(channel, "Winsock begins", begun) {
        return;
    }
    answer(
        channel,
        "a new socket of its own connects to the second server",
        fresh(second),
    );

    let socket = match take(digits) {
        Ok(socket) => socket,
        Err(failure) => {
            answer(channel, "the handed-over socket can be taken", Err(failure));
            return;
        }
    };
    answer(
        channel,
        "the handed-over socket can be taken",
        Ok(String::new()),
    );
    say(channel, "taken", "", Ok(String::new()));
    if !answer(
        channel,
        "it carries data to and from the first server",
        ping(socket),
    ) {
        return;
    }
    if !worker_closes {
        // The server closes first, so this side has no TIME_WAIT to sit out.
        answer(channel, "the first server closes", goodbye(socket));
    }
    let start = Instant::now();
    let ended = disconnect(
        socket,
        Duration::from_secs(if worker_closes { 270 } else { 20 }),
    );
    let time = format!("after {} ms", start.elapsed().as_millis());
    if !answer(
        channel,
        "DisconnectEx(TF_REUSE_SOCKET)",
        ended.map(|()| time),
    ) {
        return;
    }
    let again = connect(socket, second, "again");
    let again = match again {
        // Some descriptions say that the socket is still bound, others that it must be bound again.
        Err(failure) if failure.code == 10022 => {
            answer(channel, "ConnectEx on it, as it is", Err(failure));
            bind_any(socket).and_then(|()| connect(socket, second, "again"))
        }
        again => again,
    };
    answer(
        channel,
        "ConnectEx on it connects to the second server",
        again,
    );
}

/// An ordinary attempt of the worker's own.
fn fresh(port: u16) -> Result<String> {
    // SAFETY: no protocol information, no group.
    let socket = unsafe {
        WSASocketW(
            AF_INET.into(),
            SOCK_STREAM,
            0,
            null(),
            0,
            WSA_FLAG_OVERLAPPED,
        )
    };
    if socket == INVALID_SOCKET {
        return Err(failed("WSASocketW"));
    }
    bind_any(socket)?;
    connect(socket, port, "fresh")
}

fn take(digits: &str) -> Result<SOCKET> {
    let bad = || Failure::new("the starter's line cannot be read", u32::MAX);
    // SAFETY: all zero is a valid structure.
    let mut info: WSAPROTOCOL_INFOW = unsafe { std::mem::zeroed() };
    if digits.len() != size_of_val(&info) * 2 || !digits.is_ascii() {
        return Err(bad());
    }
    // SAFETY: the structure is numbers alone, so any bytes are valid in it.
    let bytes =
        unsafe { std::slice::from_raw_parts_mut((&raw mut info).cast::<u8>(), digits.len() / 2) };
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[at * 2..at * 2 + 2], 16).map_err(|_| bad())?;
    }
    let same = FROM_PROTOCOL_INFO;
    // SAFETY: what `WSADuplicateSocketW` made for this process.
    let socket = unsafe { WSASocketW(same, same, same, &info, 0, WSA_FLAG_OVERLAPPED) };
    if socket == INVALID_SOCKET {
        Err(failed("WSASocketW(FROM_PROTOCOL_INFO)"))
    } else {
        Ok(socket)
    }
}

/// Every `recv` ends after ten seconds.
fn limit(socket: SOCKET) -> Result<()> {
    let wait = 10_000_u32;
    // SAFETY: a number with its size.
    match unsafe { setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (&raw const wait).cast(), 4) } {
        0 => Ok(()),
        _ => Err(failed("setsockopt(SO_RCVTIMEO)")),
    }
}

fn write(socket: SOCKET, text: &str) -> Result<()> {
    // SAFETY: bytes with their length.
    let sent = unsafe { send(socket, text.as_ptr(), text.len() as i32, 0) };
    if sent == text.len() as i32 {
        Ok(())
    } else {
        Err(failed("send"))
    }
}

fn read(socket: SOCKET) -> Result<String> {
    let mut room = [0_u8; 64];
    // SAFETY: room for that many bytes.
    let count = unsafe { recv(socket, room.as_mut_ptr(), 64, 0) };
    let count = usize::try_from(count).map_err(|_| failed("recv"))?;
    Ok(String::from_utf8_lossy(&room[..count]).into_owned())
}

fn ping(socket: SOCKET) -> Result<String> {
    limit(socket)?;
    write(socket, "ping")?;
    let back = read(socket)?;
    if back == "ping" {
        Ok(String::new())
    } else {
        Err(Failure::new(format!("it said {back:?}"), u32::MAX))
    }
}

fn goodbye(socket: SOCKET) -> Result<String> {
    write(socket, "bye")?;
    let rest = read(socket)?;
    if rest.is_empty() {
        Ok(String::new())
    } else {
        Err(Failure::new(format!("it said {rest:?}"), u32::MAX))
    }
}

fn address(port: u16, loopback: bool) -> SOCKADDR_IN {
    // SAFETY: all zero is a valid structure: any address, any port.
    let mut to: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    to.sin_family = AF_INET;
    to.sin_port = port.to_be();
    if loopback {
        to.sin_addr.S_un.S_addr = u32::from_ne_bytes([127, 0, 0, 1]);
    }
    to
}

/// `ConnectEx` wants a socket that is bound.
fn bind_any(socket: SOCKET) -> Result<()> {
    let any = address(0, false);
    // SAFETY: an address with its size.
    match unsafe { bind(socket, (&raw const any).cast(), size_of_val(&any) as i32) } {
        0 => Ok(()),
        _ => Err(failed("bind")),
    }
}

/// An extension function of this socket's provider. `F` must be an `Option` of a function pointer.
///
/// # Safety
/// `F` is the type that belongs to `id`.
unsafe fn extension<F>(socket: SOCKET, id: GUID) -> Result<F> {
    // SAFETY: the type is an `Option` of a function pointer, for which all zero is `None`.
    let mut found: F = unsafe { std::mem::zeroed() };
    let mut count = 0;
    // SAFETY: an identifier and a place, each with its size.
    let result = unsafe {
        WSAIoctl(
            socket,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const id).cast(),
            size_of::<GUID>() as u32,
            (&raw mut found).cast(),
            size_of::<F>() as u32,
            &mut count,
            null_mut(),
            None,
        )
    };
    if result == 0 {
        Ok(found)
    } else {
        Err(failed("WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)"))
    }
}

/// Starts an overlapped call and waits for its end, which is also the end of what the kernel holds of ours.
fn overlapped(
    socket: SOCKET,
    limit: Duration,
    step: &str,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> Result<()> {
    let done: OwnedHandle = event()?;
    // SAFETY: all zero is a valid structure.
    let mut state: OVERLAPPED = unsafe { std::mem::zeroed() };
    state.hEvent = raw(&done);
    let state = &raw mut state;
    if start(state) == 0 {
        let failure = failed(step);
        if failure.code != ERROR_IO_PENDING {
            return Err(failure);
        }
    }
    let (mut count, mut flags) = (0, 0);
    // SAFETY: the call was started with this structure on this socket, and both live until its end.
    unsafe {
        let late = WaitForSingleObject(raw(&done), limit.as_millis() as u32) != 0;
        if late {
            CancelIoEx(socket as *mut c_void, state);
        }
        if WSAGetOverlappedResult(socket, state, &mut count, 1, &mut flags) == 0 {
            let failure = failed(step);
            return Err(if late {
                Failure::new(
                    format!("{step}: no end within {} s", limit.as_secs()),
                    WAIT_TIMEOUT,
                )
            } else {
                failure
            });
        }
    }
    Ok(())
}

fn disconnect(socket: SOCKET, limit: Duration) -> Result<()> {
    // SAFETY: the type belongs to the identifier.
    let function: LPFN_DISCONNECTEX = unsafe { extension(socket, WSAID_DISCONNECTEX) }?;
    let function = function.ok_or_else(|| Failure::new("DisconnectEx is not there", u32::MAX))?;
    overlapped(socket, limit, "DisconnectEx", |state| {
        // SAFETY: a connected socket and a structure that lives until the end of the call.
        unsafe { function(socket, state, TF_REUSE_SOCKET, 0) }
    })
}

/// Connects to this port here, says `text`, and wants the second server's word.
fn connect(socket: SOCKET, port: u16, text: &str) -> Result<String> {
    // SAFETY: the type belongs to the identifier.
    let function: LPFN_CONNECTEX = unsafe { extension(socket, WSAID_CONNECTEX) }?;
    let function = function.ok_or_else(|| Failure::new("ConnectEx is not there", u32::MAX))?;
    let to = address(port, true);
    overlapped(socket, Duration::from_secs(10), "ConnectEx", |state| {
        // SAFETY: a bound socket, an address with its size, no data, a structure that lives until the end.
        unsafe {
            function(
                socket,
                (&raw const to).cast(),
                size_of_val(&to) as i32,
                null(),
                0,
                null_mut(),
                state,
            )
        }
    })?;
    // SAFETY: no value, as this option wants it.
    if unsafe { setsockopt(socket, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, null(), 0) } != 0 {
        return Err(failed("setsockopt(SO_UPDATE_CONNECT_CONTEXT)"));
    }
    limit(socket)?;
    write(socket, text)?;
    Ok(format!("it says {:?}", read(socket)?))
}
