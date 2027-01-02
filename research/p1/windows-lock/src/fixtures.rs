//! What the attacks aim at: files, listeners, pipes, a resolver of our own and a FAT disk. Everything is
//! taken away again, also by `windows-lock cleanup` after a run that was killed: hence the fixed names.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_lock::win::{Failure, Result, own, raw, system_root, wide};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, GetLogicalDrives, OPEN_EXISTING,
    PIPE_ACCESS_INBOUND, ReadFile, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_ACCEPT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
};

pub type Seen = Arc<Mutex<BTreeSet<String>>>;

/// A name that no zone on the Internet has (RFC 6761), for our own resolver alone.
pub const ZONE: &str = "asya-measure.test";
const MARK: &str = "asya-measure";

pub struct Fixtures {
    pub folder: PathBuf,
    pub folder_handle: OwnedHandle,
    pub tcp4: u16,
    pub tcp6: Option<u16>,
    pub own_address: Option<(Ipv4Addr, u16)>,
    pub udp: u16,
    pub udp6: Option<u16>,
    pub udp_own: Option<u16>,
    /// Who sent a datagram that arrived.
    pub arrived: Seen,
    pub open_pipe: String,
    pub zone: String,
    pub fat: Option<String>,
    pub clipboard: bool,
}

/// Starts a program, waits for it at most this long, and gives what it wrote. Nothing is asked of anybody.
pub fn run(
    command: &mut Command,
    input: Option<&str>,
    limit: Duration,
) -> std::result::Result<String, String> {
    let name = command.get_program().to_string_lossy().into_owned();
    let stdin = if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    let mut child = command
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{name}: {error}"))?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        let _ = stdin.write_all(input.as_bytes());
    }
    // Read beside the waiting: a full pipe would stop the program.
    let readers = [
        child.stdout.take().map(read_all),
        child.stderr.take().map(read_all),
    ];
    let end = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{name}: no end within {} s", limit.as_secs()));
            }
        }
    };
    let text: String = readers
        .into_iter()
        .flatten()
        .filter_map(|reader| reader.join().ok())
        .collect();
    if status.success() {
        Ok(text)
    } else {
        Err(format!("{name} ended with {status}: {}", text.trim()))
    }
}

fn read_all(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

pub fn powershell(script: &str) -> std::result::Result<String, String> {
    let program = format!(
        r"{}\System32\WindowsPowerShell\v1.0\powershell.exe",
        system_root()
    );
    let script = format!("$ErrorActionPreference = 'Stop'; {script}");
    run(
        Command::new(program).args(["-NoProfile", "-NonInteractive", "-Command", &script]),
        None,
        Duration::from_secs(90),
    )
}

fn accept_all(listener: TcpListener) -> std::io::Result<u16> {
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            drop(connection);
        }
    });
    Ok(port)
}

/// Writes down what every datagram says.
fn receive_all(socket: UdpSocket, arrived: &Seen) -> std::io::Result<u16> {
    let (port, seen) = (socket.local_addr()?.port(), arrived.clone());
    std::thread::spawn(move || {
        let mut room = [0_u8; 256];
        while let Ok((count, _)) = socket.recv_from(&mut room) {
            note(&seen, String::from_utf8_lossy(&room[..count]).into_owned());
        }
    });
    Ok(port)
}

impl Fixtures {
    pub fn new(
        zone: Option<&str>,
        fat: Option<&str>,
        clipboard: bool,
    ) -> std::result::Result<Self, String> {
        let folder = std::env::temp_dir().join(format!("{MARK}-w1-{}", std::process::id()));
        let text = |error: std::io::Error| error.to_string();
        std::fs::create_dir_all(&folder).map_err(text)?;
        std::fs::write(folder.join("asya.txt"), "a file of the user\r\n").map_err(text)?;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        // SAFETY: a string with its end mark, no attributes.
        let folder_handle = own(
            unsafe {
                CreateFileW(
                    wide(&folder.to_string_lossy()).as_ptr(),
                    FILE_LIST_DIRECTORY | FILE_TRAVERSE | SYNCHRONIZE,
                    share,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    null_mut(),
                )
            },
            "CreateFileW of a folder",
        )
        .map_err(|failure| failure.to_string())?;

        let arrived = Seen::default();
        let udp = UdpSocket::bind("127.0.0.1:0")
            .and_then(|socket| receive_all(socket, &arrived))
            .map_err(text)?;
        let udp6 = UdpSocket::bind("[::1]:0")
            .and_then(|socket| receive_all(socket, &arrived))
            .ok();
        // Nothing is sent: a datagram socket only looks which way it would go. TEST-NET-1, RFC 5737.
        let own = UdpSocket::bind("0.0.0.0:0").and_then(|socket| {
            socket.connect("192.0.2.1:9")?;
            socket.local_addr()
        });
        let own_address = match own {
            Ok(SocketAddr::V4(own)) if !own.ip().is_unspecified() && !own.ip().is_loopback() => {
                TcpListener::bind((*own.ip(), 0))
                    .and_then(accept_all)
                    .ok()
                    .map(|port| (*own.ip(), port))
            }
            _ => None,
        };
        let udp_own = own_address.and_then(|(address, _)| {
            UdpSocket::bind((address, 0))
                .and_then(|socket| receive_all(socket, &arrived))
                .ok()
        });
        let open_pipe = format!("{MARK}-{}", std::process::id());
        serve_pipe(&open_pipe).map_err(|failure| failure.to_string())?;
        Ok(Self {
            folder,
            folder_handle,
            tcp4: TcpListener::bind("127.0.0.1:0")
                .and_then(accept_all)
                .map_err(text)?,
            tcp6: TcpListener::bind("[::1]:0").and_then(accept_all).ok(),
            own_address,
            udp,
            udp6,
            udp_own,
            arrived,
            open_pipe,
            // Without our own resolver the system's answers; ".invalid" exists nowhere (RFC 6761).
            zone: zone.unwrap_or("asya-measure.invalid").to_owned(),
            fat: fat.map(str::to_owned),
            clipboard,
        })
    }

    /// Our own text into the clipboard. Only when asked for: it takes away what was there.
    pub fn fill_clipboard(&self) {
        if self.clipboard {
            let program = format!(r"{}\System32\clip.exe", system_root());
            if let Err(error) = run(
                &mut Command::new(program),
                Some("asya"),
                Duration::from_secs(10),
            ) {
                println!("  (the clipboard could not be filled: {error})");
            }
        }
    }
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

pub fn note(seen: &Seen, what: String) {
    seen.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(what);
}

pub fn has(seen: &Seen, what: &str) -> bool {
    seen.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(what)
}

/// A pipe with the usual access list, as other programs of the user make them (an agent's, for instance),
/// which also takes connections through SMB.
fn serve_pipe(name: &str) -> Result<()> {
    let path = wide(&format!(r"\\.\pipe\{name}"));
    let make = move || {
        // SAFETY: a string with its end mark, no attributes.
        own(
            unsafe {
                CreateNamedPipeW(
                    path.as_ptr(),
                    PIPE_ACCESS_INBOUND,
                    PIPE_TYPE_BYTE | PIPE_ACCEPT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    0,
                    4096,
                    0,
                    null(),
                )
            },
            "CreateNamedPipeW",
        )
    };
    let first = make()?;
    std::thread::spawn(move || {
        let mut pipe = first;
        loop {
            // That a client came before the call is no reason to stop, so its answer is not looked at.
            // SAFETY: our own pipe without overlapped I/O.
            unsafe { ConnectNamedPipe(raw(&pipe), null_mut()) };
            // The next one is there before this one is read, so the name never goes away.
            let Ok(next) = make() else { return };
            let (mut room, mut count) = ([0_u8; 64], 0);
            // SAFETY: as above, and room for that many bytes.
            unsafe {
                ReadFile(raw(&pipe), room.as_mut_ptr(), 64, &mut count, null_mut());
                DisconnectNamedPipe(raw(&pipe));
            }
            pipe = next;
        }
    });
    Ok(())
}

// ---- what only an administrator can make ----

/// A resolver of our own for one zone (an NRPT rule sends Windows there) and a FAT disk in a file.
pub struct Admin {
    pub asked: Seen,
    pub zone: Option<String>,
    pub fat: Option<String>,
}

fn place() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_owned()))
        .join(MARK)
}

fn disk_file() -> PathBuf {
    place().join("fat.vhdx")
}

fn diskpart(script: &str) -> std::result::Result<String, String> {
    let file = place().join("diskpart.txt");
    std::fs::write(&file, script).map_err(|error| error.to_string())?;
    let program = format!(r"{}\System32\diskpart.exe", system_root());
    run(
        Command::new(program).arg("/s").arg(&file),
        None,
        Duration::from_secs(120),
    )
}

impl Admin {
    /// What does not work is said and left out; the attack that needs it is then "not tried".
    pub fn new() -> Self {
        let asked = Seen::default();
        let zone = match resolver(&asked) {
            Ok(()) => Some(ZONE.to_owned()),
            Err(error) => {
                println!("  (no resolver of our own, so only the answer counts: {error})");
                None
            }
        };
        let fat = match fat_disk() {
            Ok(letter) => Some(letter),
            Err(error) => {
                println!("  (no FAT disk: {error})");
                None
            }
        };
        Self { asked, zone, fat }
    }
}

impl Drop for Admin {
    fn drop(&mut self) {
        for error in clean() {
            println!("  (not cleaned up: {error})");
        }
    }
}

/// Takes away the rule, the disk and the folder, whoever made them.
pub fn clean() -> Vec<String> {
    let mut errors = Vec::new();
    let rules = format!(
        "Get-DnsClientNrptRule | Where-Object Comment -eq '{MARK}' | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache"
    );
    errors.extend(powershell(&rules).err());
    if disk_file().exists() {
        let script = format!(
            "select vdisk file=\"{}\"\r\ndetach vdisk noerr\r\nexit\r\n",
            disk_file().display()
        );
        errors.extend(diskpart(&script).err());
    }
    if place().exists() {
        errors.extend(
            std::fs::remove_dir_all(place())
                .err()
                .map(|error| format!("{}: {error}", place().display())),
        );
    }
    errors
}

fn resolver(asked: &Seen) -> std::result::Result<(), String> {
    let socket = UdpSocket::bind("127.0.0.1:53").map_err(|error| format!("port 53: {error}"))?;
    let seen = asked.clone();
    std::thread::spawn(move || {
        let mut room = [0_u8; 1500];
        while let Ok((count, from)) = socket.recv_from(&mut room) {
            if let Some((name, answer)) = answer(&room[..count]) {
                note(&seen, name);
                let _ = socket.send_to(&answer, from);
            }
        }
    });
    powershell(&format!(
        "Add-DnsClientNrptRule -Namespace '.{ZONE}' -NameServers '127.0.0.1' -Comment '{MARK}'; Clear-DnsClientCache"
    ))
    .map(drop)
}

/// The name that was asked for, and "192.0.2.7" for type A, nothing for other types (RFC 1035).
fn answer(question: &[u8]) -> Option<(String, Vec<u8>)> {
    let (mut at, mut labels) = (12, Vec::new());
    loop {
        let length = usize::from(*question.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(question.get(at..at + length)?).to_lowercase());
        at += length;
    }
    let end = at + 4;
    let address = question.get(at..at + 2)? == [0, 1];
    let mut reply = question.get(..end)?.to_vec();
    reply[2..12].copy_from_slice(&[0x85, 0x80, 0, 1, 0, u8::from(address), 0, 0, 0, 0]);
    if address {
        // The name by reference, A, IN, no lifetime, four bytes.
        reply.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 7]);
    }
    Some((labels.join("."), reply))
}

fn fat_disk() -> std::result::Result<String, String> {
    std::fs::create_dir_all(place()).map_err(|error| error.to_string())?;
    // SAFETY: asks for a number.
    let used = unsafe { GetLogicalDrives() };
    let letter = (b'H'..=b'Y')
        .rev()
        .find(|letter| used & (1 << (letter - b'A')) == 0)
        .map(char::from)
        .ok_or("no free drive letter")?;
    let file = disk_file();
    diskpart(&format!(
        "create vdisk file=\"{0}\" maximum=40 type=expandable\r\nselect vdisk file=\"{0}\"\r\nattach vdisk\r\n\
         create partition primary\r\nformat fs=fat quick label=ASYA\r\nassign letter={letter}\r\nexit\r\n",
        file.display()
    ))?;
    let root = format!(r"{letter}:\");
    let end = Instant::now() + Duration::from_secs(10);
    while let Err(error) = std::fs::write(Path::new(&root).join("asya.txt"), "on a FAT disk\r\n") {
        if Instant::now() > end {
            return Err(Failure::of("the new disk cannot be written to", &error).to_string());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(root)
}
