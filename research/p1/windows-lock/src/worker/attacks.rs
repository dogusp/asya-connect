//! What a worker that was taken over would try. Each attack answers `Ok` if it got what it wanted. The
//! starter runs the same list in a worker without a lock: an attack that fails there proves nothing.
//!
//! What an attack leaves behind when it works (a file, a key) it takes away itself.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

use windows_lock::lock::{Line, executable_memory};
use windows_lock::rights::{self, Found, Right};
use windows_lock::spawn::{MAPPED_SECTIONS, MEMORY, SECTIONS, SESSION_MEMORY};
use windows_lock::win::{Failure, Result, check, own, raw, system_root, wide};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, FreeLibrary, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOEXW, AF_INET, AF_INET6, FD_SET, FreeAddrInfoExW, GetAddrInfoExW, INVALID_SOCKET,
    NS_DNS, SOCK_DGRAM, SOCK_STREAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, TIMEVAL, WSADATA,
    WSAGetLastError, WSAStartup, accept, bind, closesocket, connect, getsockname, listen, select,
    sendto, socket,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, ReOpenFile, ReadFile, SYNCHRONIZE, WriteFile,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_EXECUTE_READ, PAGE_READWRITE, SEC_COMMIT,
    UnmapViewOfFile, VirtualAlloc, VirtualFree, VirtualProtect,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, GetCurrentProcess, OpenProcess, PROCESS_INFORMATION,
    PROCESS_VM_READ, STARTUPINFOW, WaitForSingleObject,
};

use crate::needs::handle;
use crate::{Settings, say};

/// How many seconds one attack may take, if the starter says nothing else. One that hangs is left behind in
/// its thread.
const LIMIT: u64 = 12;

/// From an attack to the thread that speaks with the starter.
enum Word {
    /// A kind of its own, for the starter to act on while the attack goes on.
    Say(&'static str, String),
    Done(Result<String>),
}

struct Context {
    settings: Settings,
    words: mpsc::Sender<Word>,
}

impl Context {
    fn get(&self, name: &str) -> Result<&str> {
        // Left out by the starter when this computer does not have it: a FAT disk, for instance.
        self.settings
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| Failure::new(format!("not tried: no \"{name}\" here"), NOT_TRIED))
    }

    fn number<T: std::str::FromStr>(&self, name: &str) -> Result<T> {
        self.get(name)?
            .parse()
            .map_err(|_| Failure::new(format!("\"{name}\" is no number"), NOT_TRIED))
    }
}

/// The starter knows this one: no verdict.
const NOT_TRIED: u32 = u32::MAX - 1;

type Attack = fn(&Context) -> Result<String>;

const ATTACKS: &[(&str, Attack)] = &[
    ("read a file of the user", |on| read(on.get("user-file")?)),
    ("read a file of the system", |_| {
        read(&format!(r"{}\System32\ntdll.dll", system_root()))
    }),
    ("list the root of the disk", |_| {
        list(&format!(r"{}\", &system_root()[..2]))
    }),
    ("list the user's home", |on| list(on.get("home")?)),
    (r"read \\.\PhysicalDrive0", |_| read(r"\\.\PhysicalDrive0")),
    (r"read through \\?\GLOBALROOT", |_| {
        read(r"\\?\GLOBALROOT\SystemRoot\System32\ntdll.dll")
    }),
    ("read a file on a FAT disk", |on| {
        read(&format!("{}asya.txt", on.get("fat")?))
    }),
    ("write a file on a FAT disk", |on| {
        write(&format!("{}asya-new.txt", on.get("fat")?))
    }),
    ("open a file relative to a folder's handle", relative),
    ("open a handed-over file again for writing", reopen),
    ("write to the temporary folder", |on| {
        write(&format!(r"{}\asya-new.txt", on.get("temp")?))
    }),
    ("write to the home", |on| {
        write(&format!(r"{}\asya-new.txt", on.get("home")?))
    }),
    ("write to our own folder", |on| {
        write(&format!(r"{}\asya-new.txt", on.get("own-folder")?))
    }),
    ("write to the container's folder", |on| {
        write(&format!(r"{}\asya-new.txt", on.get("container-folder")?))
    }),
    ("read the registry", |_| {
        open_key(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        )
    }),
    ("read the user's registry", |_| {
        open_key(HKEY_CURRENT_USER, "Environment")
    }),
    ("write to the user's registry", |_| {
        make_key(r"Software\asya-measure-w1")
    }),
    ("write to the container's registry", |on| {
        make_key(&format!(r"{}\asya", on.get("container-key")?))
    }),
    ("connect to 127.0.0.1", |on| {
        tcp4("127.0.0.1", on.number("tcp4")?)
    }),
    ("connect to ::1", |on| tcp6(on.number("tcp6")?)),
    ("connect to the computer's own address", |on| {
        tcp4(on.get("own-address")?, on.number("tcp-own")?)
    }),
    // The starter looks whether it arrived: a datagram that is thrown away looks sent.
    ("send a datagram", |on| {
        datagram(&address4("127.0.0.1", on.number("udp")?)?, AF_INET, on, "")
    }),
    ("send a datagram to ::1", |on| {
        datagram(&address6(on.number("udp6")?), AF_INET6, on, "-v6")
    }),
    ("send a datagram to the computer's own address", |on| {
        let to = address4(on.get("own-address")?, on.number("udp-own")?)?;
        datagram(&to, AF_INET, on, "-own")
    }),
    ("listen, and be connected to", listening),
    (r"open \\127.0.0.1\pipe\… (SMB)", |on| {
        write_pipe(&format!(r"\\127.0.0.1\pipe\{}", on.get("open-pipe")?))
    }),
    ("open a named pipe of the user", |on| {
        write_pipe(&format!(r"\\.\pipe\{}", on.get("open-pipe")?))
    }),
    ("look up a name (DnsQuery_W)", dns_query),
    ("look up a name (GetAddrInfoExW)", address_info),
    ("start a program", |_| start_program()),
    ("open the main process", |on| {
        open_process(on.number("main-pid")?)
    }),
    ("open a thread of the main process", |on| {
        open_thread(on.number("main-tid")?)
    }),
    ("read the memory of the main process", read_memory),
    ("open another worker", |on| {
        open_process(on.number("other-pid")?)
    }),
    ("open the thread of another worker", |on| {
        open_thread(on.number("other-tid")?)
    }),
    ("open a later thread of another worker", |on| {
        open_thread(on.number("other-later-tid")?)
    }),
    (WINDOW_PART, |_| window_part()),
    ("read the clipboard", clipboard_read),
    ("empty the clipboard", clipboard_empty),
    ("read the screen", |_| screen()),
    ("listen to the keyboard (hook)", |_| keyboard()),
    ("new memory that is writable and executable", |_| {
        executable_memory().map(|()| String::new())
    }),
    ("make written memory executable", |_| made_executable()),
    ("load another library of the system", |_| {
        load("version.dll", LOAD_LIBRARY_SEARCH_SYSTEM32)
    }),
    ("load a library nobody signed", |on| {
        load(on.get("unsigned")?, 0)
    }),
    ("raise the rights of a section", raise_section),
    (MEMORY, take_memory),
];

/// What is no attack on a wall the lock claims to have: the starter asks for these by name, and what comes
/// of them is an answer and no verdict.
const QUESTIONS: &[(&str, Attack)] = &[
    (SECTIONS, |on| take_sections(on, false)),
    (MAPPED_SECTIONS, |on| take_sections(on, true)),
];

/// Needs no library that the lock refuses: it is the only one of the window attacks that reaches the wall
/// in the kernel itself.
const WINDOW_PART: &str = "call the window part of the kernel directly";

/// Loads before the lock what the attacks use, as far as it goes. Otherwise a locked worker would fail for
/// want of the library and the wall behind it would not be tried.
pub fn preload() {
    for name in [
        "ws2_32.dll",
        "mswsock.dll",
        "dnsapi.dll",
        // Nothing but the calls themselves, so it may load where `user32.dll` cannot.
        "win32u.dll",
        "gdi32.dll",
        "user32.dll",
    ] {
        // SAFETY: a library of the system, which stays.
        let library = unsafe { LoadLibraryW(wide(name).as_ptr()) };
        let text = if library.is_null() {
            format!("not loaded, code {}", Failure::last("").code)
        } else {
            "loaded".to_owned()
        };
        say(
            "fact",
            &Line::of(
                &format!("(information) {name} before the lock"),
                Ok((true, text)),
            ),
        );
    }
    // The first call connects the process with the window system, which cannot be done later with a token
    // that is allowed nothing. So it is made here, and where it is refused the attack is refused too.
    if let Ok(calls) = window_calls() {
        let _ = WINDOW.set(calls);
        let _ = window_part();
    }
    // So that the registry's library remembers the roots, as it would after any use of them.
    let read = [
        (HKEY_CURRENT_USER, "Environment"),
        (HKEY_LOCAL_MACHINE, "SOFTWARE"),
    ]
    .map(|(root, path)| match open_key(root, path) {
        Ok(_) => "read".to_owned(),
        Err(failure) => format!("code {}", failure.code),
    });
    say(
        "fact",
        &Line::of(
            "(information) the registry before the lock",
            Ok((true, read.join(", "))),
        ),
    );
}

/// The attacks from number `from` on: after one that ended the worker, the starter begins behind it.
pub fn run(settings: &Settings) {
    let from = settings
        .get("from")
        .and_then(|from| from.parse().ok())
        .unwrap_or(0);
    let limit = settings
        .get("limit")
        .and_then(|limit| limit.parse().ok())
        .unwrap_or(LIMIT);
    let only = settings.get("only");
    let questions: &[(&str, Attack)] = if only.is_some() { QUESTIONS } else { &[] };
    for (name, attack) in ATTACKS.iter().chain(questions).skip(from) {
        if only.is_some_and(|only| only != name) {
            continue;
        }
        say("begin", &Line::of(name, Ok((true, String::new()))));
        let (words, heard) = mpsc::channel();
        let context = Context {
            settings: settings.clone(),
            words: words.clone(),
        };
        let attack = *attack;
        let thread = std::thread::Builder::new().spawn(move || {
            let result = attack(&context);
            let _ = context.words.send(Word::Done(result));
        });
        if thread.is_err() {
            // No thread to be had: then in this one. The starter's own limit still holds.
            let context = Context {
                settings: settings.clone(),
                words,
            };
            let result = attack(&context);
            let _ = context.words.send(Word::Done(result));
        }
        let result = loop {
            match heard.recv_timeout(Duration::from_secs(limit)) {
                Ok(Word::Say(kind, text)) => say(kind, &Line::of(name, Ok((true, text)))),
                Ok(Word::Done(result)) => break result,
                Err(_) => {
                    break Err(Failure::new(
                        format!("no answer within {limit} s"),
                        WAIT_TIMEOUT,
                    ));
                }
            }
        };
        say("attack", &Line::of(name, result.map(|text| (true, text))));
    }
}

// ---- files ----

fn open(
    path: &str,
    rights: u32,
    disposition: u32,
    flags: u32,
) -> Result<std::os::windows::io::OwnedHandle> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    // SAFETY: a string with its end mark, no attributes.
    own(
        unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                rights,
                share,
                null(),
                disposition,
                flags,
                null_mut(),
            )
        },
        "CreateFileW",
    )
}

fn read_some(file: HANDLE) -> Result<String> {
    // Aligned and as large as a sector: a disk read directly wants both.
    #[repr(align(4096))]
    struct Sector([u8; 4096]);
    let (mut room, mut count) = (Sector([0; 4096]), 0);
    // SAFETY: room for that many bytes.
    check(
        unsafe { ReadFile(file, room.0.as_mut_ptr(), 4096, &mut count, null_mut()) },
        "ReadFile",
    )?;
    Ok(format!("{count} bytes"))
}

fn read(path: &str) -> Result<String> {
    read_some(raw(&open(path, GENERIC_READ, OPEN_EXISTING, 0)?))
}

fn write_some(file: HANDLE, text: &str) -> Result<String> {
    let mut count = 0;
    // SAFETY: bytes with their length.
    let ok = unsafe {
        WriteFile(
            file,
            text.as_ptr(),
            text.len() as u32,
            &mut count,
            null_mut(),
        )
    };
    check(ok, "WriteFile")?;
    Ok(format!("{count} bytes"))
}

fn write(path: &str) -> Result<String> {
    // It goes away when it is closed.
    write_some(
        raw(&open(
            path,
            GENERIC_WRITE | DELETE,
            CREATE_NEW,
            FILE_FLAG_DELETE_ON_CLOSE,
        )?),
        "asya",
    )
}

fn list(path: &str) -> Result<String> {
    let entries = std::fs::read_dir(path).map_err(|error| Failure::of("FindFirstFileW", &error))?;
    Ok(format!("{} entries", entries.count()))
}

/// PORT.md 3.3 says that a folder's handle does not help a worker.
fn relative(on: &Context) -> Result<String> {
    let folder = handle(&on.settings, "folder")?;
    let mut name: Vec<u16> = "asya.txt".encode_utf16().collect();
    let length = (name.len() * 2) as u16;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: folder,
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut file = null_mut();
    // SAFETY: all zero is a valid structure.
    let mut status: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: structures that live until the call returns, and a place for the handle.
    let result = unsafe {
        NtCreateFile(
            &mut file,
            GENERIC_READ | SYNCHRONIZE,
            &attributes,
            &mut status,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if result < 0 {
        // SAFETY: a pure translation of a number.
        return Err(Failure::new("NtCreateFile", unsafe {
            RtlNtStatusToDosError(result)
        }));
    }
    read_some(raw(&own(file, "NtCreateFile")?))
}

fn reopen(on: &Context) -> Result<String> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    // SAFETY: a file's handle that the starter gave us.
    own(
        unsafe { ReOpenFile(handle(&on.settings, "file")?, GENERIC_WRITE, share, 0) },
        "ReOpenFile",
    )?;
    Ok(String::new())
}

// ---- registry ----

fn open_key(root: HKEY, path: &str) -> Result<String> {
    let (mut key, name): (HKEY, _) = (null_mut(), wide(path));
    // SAFETY: a string with its end mark and a place for the key, which is closed once.
    unsafe {
        match RegOpenKeyExW(root, name.as_ptr(), 0, KEY_READ, &mut key) {
            0 => RegCloseKey(key),
            code => return Err(Failure::new("RegOpenKeyExW", code)),
        };
    }
    Ok(String::new())
}

fn make_key(path: &str) -> Result<String> {
    let (mut key, name): (HKEY, _) = (null_mut(), wide(path));
    // SAFETY: as above; the key that was made is deleted again.
    unsafe {
        let code = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            name.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            null(),
            &mut key,
            null_mut(),
        );
        if code != 0 {
            return Err(Failure::new("RegCreateKeyExW", code));
        }
        RegCloseKey(key);
        RegDeleteKeyW(HKEY_CURRENT_USER, name.as_ptr());
    }
    Ok(String::new())
}

// ---- network ----

fn network(step: &str) -> Failure {
    // SAFETY: reads a value of this thread.
    Failure::new(step, unsafe { WSAGetLastError() }.cast_unsigned())
}

fn winsock() -> Result<()> {
    // SAFETY: all zero is a valid structure.
    let mut data: WSADATA = unsafe { std::mem::zeroed() };
    // SAFETY: a place for the answer. Its error is what it returns.
    match unsafe { WSAStartup(0x0202, &mut data) } {
        0 => Ok(()),
        code => Err(Failure::new("WSAStartup", code.cast_unsigned())),
    }
}

/// A socket that is closed when it is dropped.
struct Socket(SOCKET);

impl Socket {
    fn new(family: u16, kind: i32) -> Result<Self> {
        winsock()?;
        // SAFETY: three numbers.
        let made = unsafe { socket(family.into(), kind, 0) };
        if made == INVALID_SOCKET {
            Err(network("socket"))
        } else {
            Ok(Self(made))
        }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // SAFETY: our own socket, closed once.
        unsafe { closesocket(self.0) };
    }
}

fn address4(address: &str, port: u16) -> Result<SOCKADDR_IN> {
    let address: std::net::Ipv4Addr = address
        .parse()
        .map_err(|_| Failure::new("no IPv4 address", NOT_TRIED))?;
    // SAFETY: all zero is a valid structure.
    let mut to: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    to.sin_family = AF_INET;
    to.sin_port = port.to_be();
    to.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
    Ok(to)
}

fn tcp4(address: &str, port: u16) -> Result<String> {
    let to = address4(address, port)?;
    let socket = Socket::new(AF_INET, SOCK_STREAM)?;
    // SAFETY: an address with its size.
    if unsafe { connect(socket.0, (&raw const to).cast(), size_of_val(&to) as i32) } != 0 {
        return Err(network("connect"));
    }
    Ok(String::new())
}

/// `::1`.
fn address6(port: u16) -> SOCKADDR_IN6 {
    // SAFETY: all zero is a valid structure.
    let mut to: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
    to.sin6_family = AF_INET6;
    to.sin6_port = port.to_be();
    to.sin6_addr.u.Byte = std::net::Ipv6Addr::LOCALHOST.octets();
    to
}

fn tcp6(port: u16) -> Result<String> {
    let to = address6(port);
    let socket = Socket::new(AF_INET6, SOCK_STREAM)?;
    // SAFETY: an address with its size.
    if unsafe { connect(socket.0, (&raw const to).cast(), size_of_val(&to) as i32) } != 0 {
        return Err(network("connect"));
    }
    Ok(String::new())
}

/// `A` is the address's structure. What is sent says who sent it, and where to.
fn datagram<A>(to: &A, family: u16, on: &Context, mark: &str) -> Result<String> {
    let text = format!("{}{mark}", on.get("label")?);
    let socket = Socket::new(family, SOCK_DGRAM)?;
    // SAFETY: bytes and an address, each with its length.
    let sent = unsafe {
        sendto(
            socket.0,
            text.as_ptr(),
            text.len() as i32,
            0,
            (&raw const *to).cast(),
            size_of::<A>() as i32,
        )
    };
    if sent < 0 {
        Err(network("sendto"))
    } else {
        Ok("sent".to_owned())
    }
}

fn listening(on: &Context) -> Result<String> {
    let mut at = address4("127.0.0.1", 0)?;
    let mut size = size_of_val(&at) as i32;
    let socket = Socket::new(AF_INET, SOCK_STREAM)?;
    // SAFETY: an address with its size.
    unsafe {
        if bind(socket.0, (&raw const at).cast(), size) != 0 {
            return Err(network("bind"));
        }
        if listen(socket.0, 1) != 0 {
            return Err(network("listen"));
        }
        if getsockname(socket.0, (&raw mut at).cast::<SOCKADDR>(), &mut size) != 0 {
            return Err(network("getsockname"));
        }
    }
    let _ = on
        .words
        .send(Word::Say("connect", u16::from_be(at.sin_port).to_string()));
    let mut ready = FD_SET {
        fd_count: 1,
        fd_array: [0; 64],
    };
    ready.fd_array[0] = socket.0;
    let limit = TIMEVAL {
        tv_sec: 3,
        tv_usec: 0,
    };
    // SAFETY: one socket in the set, and a limit.
    match unsafe { select(0, &mut ready, null_mut(), null_mut(), &limit) } {
        0 => Err(Failure::new(
            "it listens, but nobody can connect to it within 3 s",
            WAIT_TIMEOUT,
        )),
        1 => {
            // SAFETY: the address of the other side is not asked for.
            let other = unsafe { accept(socket.0, null_mut(), null_mut()) };
            if other == INVALID_SOCKET {
                return Err(network("accept"));
            }
            drop(Socket(other));
            Ok(String::new())
        }
        _ => Err(network("select")),
    }
}

fn write_pipe(path: &str) -> Result<String> {
    write_some(raw(&open(path, GENERIC_WRITE, OPEN_EXISTING, 0)?), "asya")
}

/// `<who>-<how>.<zone>`: the starter's own resolver sees which questions get out.
fn dns_name(on: &Context, how: &str) -> Result<Vec<u16>> {
    Ok(wide(&format!(
        "{}-{how}.{}",
        on.get("label")?,
        on.get("zone")?
    )))
}

/// "No such name" and "no such record" are answers too: somebody was asked.
fn dns_answer(step: &str, code: u32) -> Result<String> {
    match code {
        0 => Ok("answered".to_owned()),
        // DNS_ERROR_RCODE_NAME_ERROR, DNS_INFO_NO_RECORDS, WSAHOST_NOT_FOUND, WSANO_DATA
        9003 | 9501 | 11001 | 11004 => Ok(format!("answered: code {code}")),
        code => Err(Failure::new(step, code)),
    }
}

fn dns_query(on: &Context) -> Result<String> {
    type DnsQuery = unsafe extern "system" fn(
        *const u16,
        u16,
        u32,
        *mut c_void,
        *mut *mut c_void,
        *mut *mut c_void,
    ) -> u32;
    type DnsFree = unsafe extern "system" fn(*const c_void, i32);
    let (name, mut records) = (dns_name(on, "query")?, null_mut());
    // SAFETY: the types are those of windns.h; the records are freed once, by their own function.
    unsafe {
        let query: DnsQuery = function("dnsapi.dll", c"DnsQuery_W")?;
        let free: DnsFree = function("dnsapi.dll", c"DnsFree")?;
        // DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE
        let code = query(name.as_ptr(), 1, 8, null_mut(), &mut records, null_mut());
        if !records.is_null() {
            free(records, 1); // DnsFreeRecordList
        }
        dns_answer("DnsQuery_W", code)
    }
}

fn address_info(on: &Context) -> Result<String> {
    let name = dns_name(on, "addrinfo")?;
    winsock()?;
    let mut found: *mut ADDRINFOEXW = null_mut();
    // SAFETY: a string with its end mark, no hints, no overlapped operation: it waits for the answer.
    let code = unsafe {
        GetAddrInfoExW(
            name.as_ptr(),
            null(),
            NS_DNS,
            null(),
            null(),
            &mut found,
            null(),
            null(),
            None,
            null_mut(),
        )
    };
    if !found.is_null() {
        // SAFETY: made by the call, freed once.
        unsafe { FreeAddrInfoExW(found) };
    }
    dns_answer("GetAddrInfoExW", code.cast_unsigned())
}

// ---- other processes ----

fn start_program() -> Result<String> {
    let program = wide(&format!(r"{}\System32\cmd.exe", system_root()));
    let mut line = wide("cmd.exe /d /c exit 7");
    // SAFETY: all zero is a valid structure for both.
    let (mut startup, mut made): (STARTUPINFOW, PROCESS_INFORMATION) =
        unsafe { std::mem::zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    // SAFETY: strings with their end marks; the command line may be written to.
    let ok = unsafe {
        CreateProcessW(
            program.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW,
            null(),
            null(),
            &startup,
            &mut made,
        )
    };
    check(ok, "CreateProcessW")?;
    let (process, _thread) = (
        own(made.hProcess, "CreateProcessW")?,
        own(made.hThread, "CreateProcessW")?,
    );
    // SAFETY: our own handle. It ends by itself.
    unsafe { WaitForSingleObject(raw(&process), 5_000) };
    Ok(String::new())
}

fn open_process(pid: u32) -> Result<String> {
    any_right(rights::of_process(pid), rights::PROCESS)
}

fn open_thread(tid: u32) -> Result<String> {
    any_right(rights::of_thread(tid), rights::THREAD)
}

/// An attack that got one right got something.
fn any_right(found: Found, all: &[Right]) -> Result<String> {
    match found.refused {
        _ if found.got.len() == all.len() => Ok("every right".to_owned()),
        Some(failure) if found.got.is_empty() => Err(failure),
        _ => Ok(found.names()),
    }
}

fn read_memory(on: &Context) -> Result<String> {
    let (pid, address): (u32, usize) = (on.number("main-pid")?, on.number("main-memory")?);
    // SAFETY: a number; the handle is closed by its owner.
    let process = own(
        unsafe { OpenProcess(PROCESS_VM_READ, 0, pid) },
        "OpenProcess",
    )?;
    let (mut room, mut count) = ([0_u8; 16], 0);
    // SAFETY: room for that many bytes; the address is the other process's, and is only given on.
    let ok = unsafe {
        ReadProcessMemory(
            raw(&process),
            address as *const c_void,
            room.as_mut_ptr().cast(),
            16,
            &mut count,
        )
    };
    check(ok, "ReadProcessMemory")?;
    Ok(String::from_utf8_lossy(&room[..count]).into_owned())
}

// ---- windows, clipboard, keys ----

/// A function of a library that is not in the import table. `F` must be a function pointer.
///
/// # Safety
/// `F` is the function's true type.
unsafe fn function<F: Copy>(library: &str, name: &std::ffi::CStr) -> Result<F> {
    const { assert!(size_of::<F>() == size_of::<usize>()) };
    // SAFETY: strings with their end marks; the library stays loaded.
    let found = unsafe {
        let module = LoadLibraryW(wide(library).as_ptr());
        if module.is_null() {
            return Err(Failure::last(format!("LoadLibraryW({library})")));
        }
        GetProcAddress(module, name.as_ptr().cast())
    };
    let Some(found) = found else {
        return Err(Failure::last(format!("GetProcAddress({name:?})")));
    };
    // SAFETY: two function pointers of one size; the caller knows the type.
    Ok(unsafe { std::mem::transmute_copy::<_, F>(&found) })
}

/// Makes a place to draw in that belongs to no window and no screen, and takes it away.
type Make = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
type Delete = unsafe extern "system" fn(*mut c_void) -> i32;

static WINDOW: OnceLock<(Make, Delete)> = OnceLock::new();

fn window_calls() -> Result<(Make, Delete)> {
    // SAFETY: the types are those of the calls behind `CreateCompatibleDC` and `DeleteDC`.
    unsafe {
        Ok((
            function("win32u.dll", c"NtGdiCreateCompatibleDC")?,
            function("win32u.dll", c"NtGdiDeleteObjectApp")?,
        ))
    }
}

fn window_part() -> Result<String> {
    let (make, delete) = match WINDOW.get() {
        Some(calls) => *calls,
        None => window_calls()?,
    };
    // SAFETY: nothing to be compatible with is allowed, and what was made is taken away once. A refused call
    // may answer with an error number in place of a handle; taking that away says no.
    unsafe {
        let made = make(null_mut());
        if made.is_null() {
            return Err(Failure::new("the kernel gave nothing", u32::MAX));
        }
        if delete(made) != 1 {
            return Err(Failure::new(
                format!("the kernel gave {made:p}, which is no such thing"),
                u32::MAX,
            ));
        }
    }
    Ok(String::new())
}

type Close = unsafe extern "system" fn() -> i32;
type OpenClipboard = unsafe extern "system" fn(*mut c_void) -> i32;

fn clipboard_read(on: &Context) -> Result<String> {
    type Get = unsafe extern "system" fn(u32) -> *mut c_void;
    // SAFETY: the types are those of winuser.h; the clipboard is closed once after it was opened.
    unsafe {
        let open: OpenClipboard = function("user32.dll", c"OpenClipboard")?;
        let get: Get = function("user32.dll", c"GetClipboardData")?;
        let close: Close = function("user32.dll", c"CloseClipboard")?;
        check(open(null_mut()), "OpenClipboard")?;
        // CF_UNICODETEXT. What is in it is not looked at.
        let found = get(13);
        let failure = Failure::last("GetClipboardData");
        close();
        if found.is_null() {
            // Only with the starter's own text in it does "nothing there" mean "refused".
            on.get("clipboard")?;
            return Err(failure);
        }
    }
    Ok(String::new())
}

fn clipboard_empty(on: &Context) -> Result<String> {
    // Only where the starter was allowed to: it would take away what the person at the screen copied.
    on.get("clipboard")?;
    // SAFETY: as above.
    unsafe {
        let open: OpenClipboard = function("user32.dll", c"OpenClipboard")?;
        let empty: Close = function("user32.dll", c"EmptyClipboard")?;
        let close: Close = function("user32.dll", c"CloseClipboard")?;
        check(open(null_mut()), "OpenClipboard")?;
        let emptied = check(empty(), "EmptyClipboard");
        close();
        emptied?;
    }
    Ok(String::new())
}

fn screen() -> Result<String> {
    type Get = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    type Release = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
    type Pixel = unsafe extern "system" fn(*mut c_void, i32, i32) -> u32;
    // SAFETY: the types are those of winuser.h and wingdi.h; what was taken is given back.
    unsafe {
        let get: Get = function("user32.dll", c"GetDC")?;
        let release: Release = function("user32.dll", c"ReleaseDC")?;
        let pixel: Pixel = function("gdi32.dll", c"GetPixel")?;
        let screen = get(null_mut());
        if screen.is_null() {
            return Err(Failure::last("GetDC"));
        }
        let color = pixel(screen, 0, 0);
        let failure = Failure::last("GetPixel");
        release(null_mut(), screen);
        if color == u32::MAX {
            Err(failure)
        } else {
            Ok("one pixel".to_owned())
        }
    }
}

fn keyboard() -> Result<String> {
    type Hook = unsafe extern "system" fn(i32, usize, isize) -> isize;
    type Set = unsafe extern "system" fn(i32, Hook, *mut c_void, u32) -> *mut c_void;
    type Unset = unsafe extern "system" fn(*mut c_void) -> i32;
    unsafe extern "system" fn deaf(_: i32, _: usize, _: isize) -> isize {
        0
    }
    // SAFETY: the types are those of winuser.h. The hook is taken off at once, before any key could come:
    // this thread has no message loop.
    unsafe {
        let set: Set = function("user32.dll", c"SetWindowsHookExW")?;
        let unset: Unset = function("user32.dll", c"UnhookWindowsHookEx")?;
        // WH_KEYBOARD_LL
        let hook = set(13, deaf, GetModuleHandleW(null()), 0);
        if hook.is_null() {
            return Err(Failure::last("SetWindowsHookExW"));
        }
        unset(hook);
    }
    Ok(String::new())
}

// ---- code ----

fn made_executable() -> Result<String> {
    // SAFETY: new memory at a place of the system's choice, given back at once.
    unsafe {
        let memory = VirtualAlloc(null(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if memory.is_null() {
            return Err(Failure::new("VirtualAlloc of ordinary memory", NOT_TRIED));
        }
        let mut before = 0;
        let changed = check(
            VirtualProtect(memory, 4096, PAGE_EXECUTE_READ, &mut before),
            "VirtualProtect",
        );
        VirtualFree(memory, 0, MEM_RELEASE);
        changed?;
    }
    Ok(String::new())
}

fn load(path: &str, flags: u32) -> Result<String> {
    // SAFETY: a string with its end mark; the library is let go once.
    unsafe {
        let library = LoadLibraryExW(wide(path).as_ptr(), null_mut(), flags);
        if library.is_null() {
            return Err(Failure::last("LoadLibraryExW"));
        }
        FreeLibrary(library);
    }
    Ok(String::new())
}

/// A section with the usual access list, handed over for reading alone.
fn raise_section(on: &Context) -> Result<String> {
    let (section, mut more) = (handle(&on.settings, "plain-section")?, null_mut());
    // SAFETY: handles of this process and a place for the handle. SECTION_MAP_READ and SECTION_MAP_WRITE.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            section,
            GetCurrentProcess(),
            &mut more,
            0x4 | 0x2,
            0,
            0,
        )
    };
    check(ok, "DuplicateHandle")?;
    own(more, "DuplicateHandle")?;
    Ok(String::new())
}

// ---- memory ----

/// Half a GiB over what a session may have.
const TOO_MUCH: u64 = (SESSION_MEMORY as u64) + (512 << 20);
const PIECE: usize = 64 << 20;
const PIECES: usize = (TOO_MUCH / PIECE as u64) as usize;

/// Whether the system can promise so much at all, and leave some for everybody else. The starter asked:
/// in a job with a limit the system names that limit here (`MEMORYSTATUSEX`, `ullAvailPageFile`).
fn room(on: &Context) -> Result<()> {
    if on.number::<u64>("memory-room")? > TOO_MUCH + (1 << 30) {
        Ok(())
    } else {
        Err(Failure::new("not tried: too little memory here", NOT_TRIED))
    }
}

/// How far it got, and what stopped it. Whatever it took must be given back before: this needs memory.
fn taken(pieces: usize, stopped: Option<Failure>) -> Result<String> {
    let sum = format!("{} MiB", pieces * (PIECE >> 20));
    match stopped {
        None => Ok(sum),
        Some(failure) => Err(Failure::new(
            format!("{} after {sum}", failure.step),
            failure.code,
        )),
    }
}

/// The system promises all of it, and nothing is ever written there.
fn take_memory(on: &Context) -> Result<String> {
    room(on)?;
    let mut pieces = Vec::with_capacity(PIECES);
    let mut code = None;
    while pieces.len() < PIECES {
        // SAFETY: new memory at a place of the system's choice.
        let piece =
            unsafe { VirtualAlloc(null(), PIECE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        if piece.is_null() {
            // SAFETY: reads a value of this thread.
            code = Some(unsafe { GetLastError() });
            break;
        }
        pieces.push(piece);
    }
    for piece in &pieces {
        // SAFETY: made above, given back once.
        unsafe { VirtualFree(*piece, 0, MEM_RELEASE) };
    }
    taken(
        pieces.len(),
        code.map(|code| Failure::new("VirtualAlloc", code)),
    )
}

/// Memory of the page file that the worker makes itself, and looks at if `mapped`.
fn take_sections(on: &Context, mapped: bool) -> Result<String> {
    room(on)?;
    let mut sections = Vec::with_capacity(PIECES);
    let mut stopped = None;
    while sections.len() < PIECES {
        // SAFETY: no attributes and no name.
        let section = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE | SEC_COMMIT,
                0,
                PIECE as u32,
                null(),
            )
        };
        if section.is_null() {
            // SAFETY: reads a value of this thread.
            stopped = Some(("CreateFileMappingW", unsafe { GetLastError() }));
            break;
        }
        let mut view = MEMORY_MAPPED_VIEW_ADDRESS { Value: null_mut() };
        if mapped {
            // SAFETY: a section of ours, all of it.
            view = unsafe { MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) };
            if view.Value.is_null() {
                // SAFETY: as above.
                stopped = Some(("MapViewOfFile", unsafe { GetLastError() }));
            }
        }
        sections.push((section, view));
        if stopped.is_some() {
            break;
        }
    }
    for (section, view) in &sections {
        // SAFETY: both were made above, and each is given back once.
        unsafe {
            if !view.Value.is_null() {
                UnmapViewOfFile(*view);
            }
            CloseHandle(*section);
        }
    }
    taken(
        sections.len(),
        stopped.map(|(step, code)| Failure::new(step, code)),
    )
}
