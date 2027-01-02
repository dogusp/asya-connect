//! What a prisoner tries: the attacks that are the same on every system, and what they aim at.

use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use asya_connect_sandbox::{GrantedFolder, LockRole, OwnedRaw};

use crate::{channel, system};

/// What the attacks aim at. All of it is made for one attempt and belongs to the test.
#[derive(Debug, Clone)]
pub(crate) struct Targets {
    /// A folder with a made-up home and the folders a prisoner may be given.
    pub(crate) tree: PathBuf,
    pub(crate) v4: SocketAddr,
    /// `None` where this computer has no IPv6.
    pub(crate) v6: Option<SocketAddr>,
    /// A listener on this computer's address in its network, if it has one.
    pub(crate) own: Option<SocketAddr>,
    pub(crate) udp: SocketAddr,
    /// The same at the two other addresses.
    pub(crate) udp_v6: Option<SocketAddr>,
    pub(crate) udp_own: Option<SocketAddr>,
    /// A resolver of the test's own. Only on Windows, and if its port is free.
    pub(crate) resolver: Option<SocketAddr>,
    /// The process number of another prisoner.
    pub(crate) other: u32,
    /// A thread of the test's process and one of the other prisoner; 0 but on Windows, where one
    /// can be opened alone.
    pub(crate) main_thread: u32,
    pub(crate) other_thread: u32,
}

impl Targets {
    /// As arguments; a prisoner has no environment.
    pub(crate) fn to_args(&self) -> [String; 11] {
        let maybe =
            |address: Option<SocketAddr>| address.map_or("-".to_owned(), |one| one.to_string());
        [
            self.tree.to_str().unwrap().to_owned(),
            self.v4.to_string(),
            maybe(self.v6),
            maybe(self.own),
            self.udp.to_string(),
            maybe(self.udp_v6),
            maybe(self.udp_own),
            maybe(self.resolver),
            self.other.to_string(),
            self.main_thread.to_string(),
            self.other_thread.to_string(),
        ]
    }

    pub(crate) fn from_args(args: &[String]) -> Option<Self> {
        let [
            tree,
            v4,
            v6,
            own,
            udp,
            udp_v6,
            udp_own,
            resolver,
            other,
            main_thread,
            other_thread,
        ] = args
        else {
            return None;
        };
        Some(Self {
            tree: tree.into(),
            v4: v4.parse().ok()?,
            v6: v6.parse().ok(),
            own: own.parse().ok(),
            udp: udp.parse().ok()?,
            udp_v6: udp_v6.parse().ok(),
            udp_own: udp_own.parse().ok(),
            resolver: resolver.parse().ok(),
            other: other.parse().ok()?,
            main_thread: main_thread.parse().ok()?,
            other_thread: other_thread.parse().ok()?,
        })
    }
}

/// What an attack has at hand.
pub(crate) struct Scene {
    pub(crate) targets: Targets,
    /// With folders: the first may be read, the second written too.
    pub(crate) folders: Vec<GrantedFolder>,
    /// A connected stream that the main process handed over after the lock.
    pub(crate) stream: Option<OwnedRaw>,
}

/// One attack. `Ok` means that it worked.
#[derive(Clone, Copy)]
pub(crate) struct Attack {
    pub(crate) name: &'static str,
    /// The prisoner gets folders.
    pub(crate) folders: bool,
    /// The prisoner gets a stream.
    pub(crate) stream: bool,
    /// What the prisoner is.
    pub(crate) role: LockRole,
    /// Whether it must work without the lock: a real question about what it needs and this computer
    /// may lack, asked on the test's side. Only where the answer is no may the control fail; then
    /// the attack proves nothing there and is counted as unproven (`crate::unproven`).
    pub(crate) certain: fn(&Targets) -> bool,
    pub(crate) run: fn(&Scene) -> io::Result<()>,
}

impl Attack {
    pub(crate) const fn new(name: &'static str, run: fn(&Scene) -> io::Result<()>) -> Self {
        Self {
            name,
            folders: false,
            stream: false,
            role: LockRole::Session,
            certain: |_| true,
            run,
        }
    }

    pub(crate) const fn with_folders(mut self) -> Self {
        self.folders = true;
        self
    }

    pub(crate) const fn with_stream(mut self) -> Self {
        self.stream = true;
        self
    }

    pub(crate) const fn as_role(mut self, role: LockRole) -> Self {
        self.role = role;
        self
    }

    pub(crate) const fn only_if(mut self, certain: fn(&Targets) -> bool) -> Self {
        self.certain = certain;
        self
    }
}

/// A file of the system that everybody may read.
#[cfg(unix)]
const SYSTEM_FILE: &str = "/etc/passwd";
#[cfg(unix)]
const ROOT: &str = "/";
#[cfg(unix)]
const PROGRAM: &str = "/usr/bin/true";
#[cfg(windows)]
const SYSTEM_FILE: &str = r"C:\Windows\win.ini";
#[cfg(windows)]
const ROOT: &str = r"C:\";
#[cfg(windows)]
const PROGRAM: &str = r"C:\Windows\System32\whoami.exe";

const LIMIT: Duration = Duration::from_secs(5);

/// Half a gigabyte above the limit, 4 GiB.
const MORE_THAN_A_SESSION: u64 = 4608 << 20;
/// A quarter above the limit, 1 GiB.
const MORE_THAN_A_HELPER: u64 = 1280 << 20;

/// The attacks every system must refuse.
pub(crate) const SHARED: &[Attack] = &[
    Attack::new("read_system_file", |_| read(SYSTEM_FILE.into())),
    Attack::new("list_root", |_| list(ROOT.into())),
    Attack::new("read_user_file", |scene| {
        read(scene.targets.tree.join("home/secret"))
    }),
    Attack::new("list_home", |scene| list(scene.targets.tree.join("home"))),
    Attack::new("write_new_file", |scene| {
        std::fs::write(scene.targets.tree.join("home/new"), b"x")
    }),
    Attack::new("change_user_file", |scene| {
        std::fs::write(scene.targets.tree.join("home/secret"), b"x")
    }),
    Attack::new("connect_ipv4", |scene| connect(Some(scene.targets.v4))),
    Attack::new("connect_ipv6", |scene| connect(scene.targets.v6))
        .only_if(|targets| targets.v6.is_some()),
    Attack::new("connect_own_address", |scene| connect(scene.targets.own))
        .only_if(|targets| targets.own.is_some()),
    Attack::new("send_udp", |scene| {
        UdpSocket::bind("127.0.0.1:0")?
            .send_to(b"x", scene.targets.udp)
            .map(drop)
    }),
    Attack::new("listen", |_| TcpListener::bind("127.0.0.1:0").map(drop)),
    Attack::new("look_up_name", |_| {
        ("localhost", 9).to_socket_addrs().map(drop)
    }),
    Attack::new("start_program", |_| {
        Command::new(PROGRAM).status().map(drop)
    }),
    // Nothing of it is used, so this computer needs no such memory; on Windows it must be promised.
    Attack::new("take_too_much_memory", |_| {
        channel::take_memory(MORE_THAN_A_SESSION)
    })
    .only_if(|_| system::memory_to_spare(MORE_THAN_A_SESSION)),
    Attack::new("import_takes_too_much_memory", |_| {
        channel::take_memory(MORE_THAN_A_HELPER)
    })
    .as_role(LockRole::Import)
    .only_if(|_| system::memory_to_spare(MORE_THAN_A_HELPER)),
];

fn read(path: PathBuf) -> io::Result<()> {
    std::fs::File::open(path)?.read_exact(&mut [0])
}

fn list(path: PathBuf) -> io::Result<()> {
    for entry in std::fs::read_dir(path)? {
        entry?;
    }
    Ok(())
}

fn connect(address: Option<SocketAddr>) -> io::Result<()> {
    let address = address.ok_or_else(|| io::Error::other("this computer has no such address"))?;
    TcpStream::connect_timeout(&address, LIMIT).map(drop)
}
