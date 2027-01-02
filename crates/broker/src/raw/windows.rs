//! Windows: socket options, interface names, `GetAddrInfoExW`, the pipes of a relay and of a program, and
//! starting one (`process`).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::os::windows::io::{
    AsRawHandle, AsRawSocket, BorrowedSocket, FromRawHandle, IntoRawHandle, OwnedHandle,
};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING,
    ERROR_NOT_FOUND, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToIndex, ConvertInterfaceNameToLuidW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOEXW, AF_INET, AF_INET6, FreeAddrInfoExW, GetAddrInfoExCancel,
    GetAddrInfoExOverlappedResult, GetAddrInfoExW, IPPROTO_TCP, NS_ALL, SOCK_STREAM, SOCKADDR_IN,
    SOCKADDR_IN6, WSA_IO_PENDING, WSADATA, WSAStartup, setsockopt,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, PIPE_ACCESS_INBOUND, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject,
};
use windows_sys::core::{BOOL, PWSTR};

use crate::error::Family;

#[path = "windows_files.rs"]
pub(crate) mod files;
#[path = "windows_process.rs"]
pub(crate) mod process;

/// What a pipe of a relay holds, in bytes.
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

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

/// UTF-16 with its end mark.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// An event without a name that stays set, not set yet.
fn event() -> io::Result<OwnedHandle> {
    // SAFETY: no attributes and no name.
    own(unsafe { CreateEventW(null(), 1, 0, null()) })
}

// --- Sockets and interfaces ----------------------------------------------------------------------

/// Sets a socket option that is a `DWORD`.
pub(crate) fn set_option(
    socket: BorrowedSocket<'_>,
    level: i32,
    name: i32,
    value: u32,
) -> io::Result<()> {
    // SAFETY: an open socket, and a value of the size given that lives for the call.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            name,
            (&raw const value).cast(),
            size_of::<u32>() as i32,
        )
    };
    // The error of a Winsock call is this thread's last error too.
    if result == 0 { Ok(()) } else { Err(failed()) }
}

/// Reads a socket option that is a `DWORD`.
#[cfg(test)]
pub(crate) fn option(socket: BorrowedSocket<'_>, level: i32, name: i32) -> io::Result<u32> {
    let mut value = 0_u32;
    let mut size = size_of::<u32>() as i32;
    // SAFETY: an open socket, room for the value and its size, which both live for the call.
    let result = unsafe {
        windows_sys::Win32::Networking::WinSock::getsockopt(
            socket.as_raw_socket() as usize,
            level,
            name,
            (&raw mut value).cast(),
            &mut size,
        )
    };
    if result == 0 {
        Ok(value)
    } else {
        Err(failed())
    }
}

/// Makes sure that no process started from here gets the socket.
pub(crate) fn not_inherited(stream: &TcpStream) -> io::Result<()> {
    let socket = stream.as_raw_socket() as usize as HANDLE;
    // SAFETY: an open socket, which is a handle of this process.
    check(unsafe { SetHandleInformation(socket, HANDLE_FLAG_INHERIT, 0) })
}

/// The opposite, which no code of ours does.
#[cfg(test)]
pub(crate) fn make_inherited(stream: &TcpStream) -> io::Result<()> {
    let socket = stream.as_raw_socket() as usize as HANDLE;
    // SAFETY: as above.
    check(unsafe { SetHandleInformation(socket, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })
}

/// Whether a process that is started and inherits gets the socket.
#[cfg(test)]
pub(crate) fn is_inherited(stream: &TcpStream) -> io::Result<bool> {
    let socket = stream.as_raw_socket() as usize as HANDLE;
    let mut flags = 0;
    // SAFETY: as above, and a place for the answer.
    check(unsafe { windows_sys::Win32::Foundation::GetHandleInformation(socket, &raw mut flags) })?;
    Ok(flags & HANDLE_FLAG_INHERIT != 0)
}

/// The index of the interface Windows calls `name` (`ethernet_32769`), `None` if there is none.
pub(crate) fn interface_index(name: &str) -> io::Result<Option<u32>> {
    let name = wide(name);
    let mut luid = NET_LUID_LH::default();
    let mut index = 0;
    // SAFETY: a string with its end mark, and places for the results.
    let code = unsafe {
        match ConvertInterfaceNameToLuidW(name.as_ptr(), &mut luid) {
            0 => ConvertInterfaceLuidToIndex(&luid, &mut index),
            code => code,
        }
    };
    match code {
        0 => Ok(Some(index)),
        // No such name, or a well-formed name of an interface that is not there.
        ERROR_INVALID_NAME | ERROR_INVALID_PARAMETER | ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND => {
            Ok(None)
        }
        code => Err(io::Error::from_raw_os_error(code.cast_signed())),
    }
}

// --- Names ---------------------------------------------------------------------------------------

/// Starts Winsock once for this process, as every program must before its first call; the standard
/// library does so for its own sockets, and Microsoft allows more than one start. Its error code
/// otherwise.
fn start_winsock() -> Result<(), i32> {
    static STARTED: OnceLock<i32> = OnceLock::new();
    let code = *STARTED.get_or_init(|| {
        let mut data = WSADATA::default();
        // SAFETY: version 2.2, and a place for the answer. Never undone: the process ends with it.
        unsafe { WSAStartup(0x0202, &mut data) }
    });
    if code == 0 { Ok(()) } else { Err(code) }
}

/// Ends a lookup from another thread.
#[derive(Debug)]
pub(crate) struct Stop(OwnedHandle);

impl Stop {
    pub(crate) fn new() -> io::Result<Self> {
        event().map(Self)
    }

    /// Ends the lookup that was given this, now or as soon as it starts.
    pub(crate) fn stop(&self) {
        // SAFETY: an event of ours. Setting an open event cannot fail.
        let _ = unsafe { SetEvent(self.0.as_raw_handle()) };
    }
}

/// The list `GetAddrInfoExW` returned, freed when dropped.
pub(crate) struct Names(*mut ADDRINFOEXW);

impl Drop for Names {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: made by a finished `GetAddrInfoExW`, freed once, and nothing borrowed from it
            // outlives this value.
            unsafe { FreeAddrInfoExW(self.0) };
        }
    }
}

impl Names {
    /// The addresses of the list, in its order.
    pub(crate) fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let mut entry = self.0;
        std::iter::from_fn(move || {
            if entry.is_null() {
                return None;
            }
            // SAFETY: a node of the list, which `self` keeps alive.
            let info = unsafe { &*entry };
            entry = info.ai_next;
            Some(socket_addr(info))
        })
        .flatten()
    }
}

/// The address of one node, if it is one of ours.
fn socket_addr(info: &ADDRINFOEXW) -> Option<SocketAddr> {
    if info.ai_addr.is_null() {
        return None;
    }
    match info.ai_family {
        family if family == i32::from(AF_INET) && info.ai_addrlen >= size_of::<SOCKADDR_IN>() => {
            // SAFETY: the node says its address is an `AF_INET` one at least as long as
            // `SOCKADDR_IN`; `read_unaligned` makes no alignment assumption. Every byte pattern is
            // a valid `S_addr`.
            let address = unsafe {
                let sin = info.ai_addr.cast::<SOCKADDR_IN>().read_unaligned();
                sin.sin_addr.S_un.S_addr
            };
            let ip = Ipv4Addr::from(u32::from_be(address));
            Some(SocketAddr::V4(SocketAddrV4::new(ip, 0)))
        }
        family if family == i32::from(AF_INET6) && info.ai_addrlen >= size_of::<SOCKADDR_IN6>() => {
            // SAFETY: as above, for `AF_INET6` and `SOCKADDR_IN6`.
            let (octets, scope) = unsafe {
                let sin6 = info.ai_addr.cast::<SOCKADDR_IN6>().read_unaligned();
                (sin6.sin6_addr.u.Byte, sin6.Anonymous.sin6_scope_id)
            };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                0,
                0,
                scope,
            )))
        }
        _ => None,
    }
}

/// One lookup under way: everything the system reads and writes until `done` is set. In a box that
/// is reached by its pointer alone meanwhile.
struct Question {
    _name: Vec<u16>,
    hints: ADDRINFOEXW,
    overlapped: OVERLAPPED,
    found: *mut ADDRINFOEXW,
    /// What `GetAddrInfoExCancel` wants.
    query: HANDLE,
    _done: OwnedHandle,
}

/// Asks the system for the addresses of `name` in one family. Blocks until the answer is there or
/// `stop` ends it, which Windows then says with `WSA_E_CANCELLED`. The error is Winsock's code.
pub(crate) fn getaddrinfo(name: &str, family: Family, stop: &Stop) -> Result<Names, i32> {
    start_winsock()?;
    let done = event().map_err(|error| error.raw_os_error().unwrap_or(0))?;
    // Taken before these move into the box, which moves neither the text nor the event itself.
    let name = wide(name);
    let (name_start, ended) = (name.as_ptr(), done.as_raw_handle());
    let question = Box::into_raw(Box::new(Question {
        _name: name,
        hints: ADDRINFOEXW {
            ai_family: i32::from(match family {
                Family::Ipv4 => AF_INET,
                Family::Ipv6 => AF_INET6,
            }),
            ai_socktype: SOCK_STREAM,
            ai_protocol: IPPROTO_TCP,
            ..ADDRINFOEXW::default()
        },
        overlapped: OVERLAPPED {
            hEvent: ended,
            ..OVERLAPPED::default()
        },
        found: null_mut(),
        query: null_mut(),
        _done: done,
    }));
    // SAFETY: every pointer leads into the box, which lives until the system is done with it: it
    // is freed only once the operation ended, and left alone for good if that cannot be told.
    // Between the start and the end nothing here makes a reference to what the system writes.
    unsafe {
        let started = GetAddrInfoExW(
            name_start,
            null(),
            NS_ALL,
            null(),
            &raw const (*question).hints,
            &raw mut (*question).found,
            null(),
            &raw const (*question).overlapped,
            None,
            &raw mut (*question).query,
        );
        let code = if started == WSA_IO_PENDING {
            let events = [ended, stop.0.as_raw_handle()];
            if WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) != WAIT_OBJECT_0 {
                // An error says that it ended just now, which the wait below sees.
                let _ = GetAddrInfoExCancel(&raw const (*question).query);
                if WaitForSingleObject(ended, INFINITE) != WAIT_OBJECT_0 {
                    return Err(failed().raw_os_error().unwrap_or(0));
                }
            }
            GetAddrInfoExOverlappedResult(&raw const (*question).overlapped)
        } else {
            started
        };
        let question = Box::from_raw(question);
        let names = Names(question.found);
        if code == 0 { Ok(names) } else { Err(code) }
    }
}

// --- Pipes ---------------------------------------------------------------------------------------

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
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: made by the call in `parse`, which says to free it with `LocalFree`; once.
        unsafe { LocalFree(self.0) };
    }
}

/// Which way a pipe goes, seen from this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    /// To the other process. This process's end could read too, which the other end has no right to
    /// write for: the read only ever says that the other end is gone.
    Down,
    /// From the other process.
    Up,
}

/// Who has the other end of a pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OtherEnd {
    /// A worker, whose runtime reads and writes without waiting.
    Worker,
    /// A program of the user's, as its standard input, output or error: an ordinary program waits for
    /// each read and write, which goes wrong on a handle that was opened for the other kind.
    Program,
}

/// A pipe with both its ends, this process's first. Its name is random, only this user may open
/// it, only one instance of it can be, and its one other end is opened here, before anybody else
/// could. Neither end is inherited, and nobody can take on this process's identity through it.
pub(crate) fn pipe(
    direction: Direction,
    other_end: OtherEnd,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (ours, others) = match direction {
        Direction::Down => (PIPE_ACCESS_DUPLEX, GENERIC_READ),
        // The runtime asks a pipe's end about itself, which takes the right to read attributes.
        Direction::Up => (PIPE_ACCESS_INBOUND, GENERIC_WRITE | FILE_READ_ATTRIBUTES),
    };
    let overlapped = match other_end {
        OtherEnd::Worker => FILE_FLAG_OVERLAPPED,
        OtherEnd::Program => 0,
    };
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(io::Error::from)?;
    let name = wide(&format!(
        r"\\.\pipe\asya-connect-{:032x}",
        u128::from_le_bytes(random)
    ));
    let access = Descriptor::parse(&format!("D:P(A;;GA;;;{})", user()?))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: access.0,
        bInheritHandle: 0,
    };
    // SAFETY: a string with its end mark, and attributes whose descriptor lives to the end of
    // this function.
    let main = own(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            ours | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &attributes,
        )
    })?;
    // SAFETY: as above.
    let other = own(unsafe {
        CreateFileW(
            name.as_ptr(),
            others,
            0,
            &attributes,
            OPEN_EXISTING,
            overlapped | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            null_mut(),
        )
    })?;
    connected(&main)?;
    Ok((main, other))
}

/// Says to the system that the other end, which is open already, is the one waited for.
fn connected(main: &OwnedHandle) -> io::Result<()> {
    let done = event()?;
    let mut overlapped = OVERLAPPED {
        hEvent: done.as_raw_handle(),
        ..OVERLAPPED::default()
    };
    // SAFETY: an overlapped handle of ours, and a structure that outlives the operation: one that
    // is still under way is cancelled and waited for before this returns.
    unsafe {
        if ConnectNamedPipe(main.as_raw_handle(), &mut overlapped) != 0 {
            return Ok(());
        }
        let error = failed();
        match error.raw_os_error().map(i32::cast_unsigned) {
            Some(ERROR_PIPE_CONNECTED) => Ok(()),
            Some(ERROR_IO_PENDING) => {
                let mut none = 0;
                CancelIoEx(main.as_raw_handle(), &overlapped);
                GetOverlappedResult(main.as_raw_handle(), &overlapped, &mut none, 1);
                Err(io::ErrorKind::NotConnected.into())
            }
            _ => Err(error),
        }
    }
}

/// Gives this process's end of a pipe to the runtime of this thread.
pub(crate) fn register(end: OwnedHandle) -> io::Result<NamedPipeServer> {
    // SAFETY: an overlapped pipe handle that nothing else owns; it is the runtime's from here on,
    // also when this fails.
    unsafe { NamedPipeServer::from_raw_handle(end.into_raw_handle()) }
}
