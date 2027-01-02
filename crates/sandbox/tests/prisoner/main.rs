//! The prisoner: a process started and locked in exactly like a worker, which then attacks
//! (docs/PORT.md section 9).
//!
//! Every attack is made twice, each time by a new process against targets of its own: first
//! without the lock, where it must work, or the later refusal would prove nothing; then locked in,
//! where it must be refused in the way this system refuses it, and must have left no trace. The
//! unlocked one also claims to be locked in, and the system's word must convict it.
//!
//! This program is the test and its prisoner. It has its own `main` because a process must have
//! one thread to lock itself in on Linux, and libtest runs tests on threads.
//!
//! Where this computer lacks what an attack needs, the attack is **unproven**: it is counted, and
//! named in the last line. With `ASYA_CONNECT_UNPROVEN_FAILS=1`, which the build round sets, it is a
//! failure.
//!
//! **Not covered here:** whether another program can open a worker's memory on macOS
//! (`task_for_pid`, measurement M4), and the folders macOS guards itself, which ask the user.
//!
//! A new system adds its folder below, with the same items as the others.

// A test program: failing loudly at the line that failed is the point, and printing is how it
// reports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

#[cfg_attr(
    windows,
    allow(dead_code, reason = "no attack gets folders or a stream on Windows")
)]
mod attacks;
#[cfg(unix)]
mod unix;

#[cfg_attr(target_os = "linux", path = "linux/mod.rs")]
#[cfg_attr(target_os = "macos", path = "macos/mod.rs")]
#[cfg_attr(windows, path = "windows/mod.rs")]
mod system;

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

#[cfg(unix)]
use asya_connect_sandbox::MAX_FOLDERS;
#[cfg(windows)]
use asya_connect_sandbox::WindowsFacts;
use asya_connect_sandbox::{
    DirAccess, GrantedFolder, InspectError, LockPart, LockRole, Lockdown, SessionKind, SpawnError,
    Support, Worker, WorkerCommand, WorkerExit, WorkerProgram, hygiene, lock, lock_without,
    support, walls,
};
use attacks::{Attack, SHARED, Scene, Targets};
// The channel and the rest are the same on Linux and macOS.
#[cfg(windows)]
use system::{self as channel, thread_of};
#[cfg(unix)]
use unix as channel;

const PRISONER: &str = "__prisoner__";
const KEEPER: &str = "__keeper__";

/// How a system refuses an attack.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Refusal {
    /// With one of these errors.
    Errors(&'static [i32]),
    /// By ending the process.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only seccomp does that")
    )]
    Stopped,
    /// In any way: what is asked has errors of its own.
    Any,
}

/// What the two sides say about a worker that lacks a part of its lock.
#[derive(Debug)]
pub(crate) struct Missed {
    /// The worker's word, exactly.
    pub(crate) word: &'static str,
    /// What is missing from outside, or `None` where that is not seen from there.
    pub(crate) seen: Option<&'static str>,
}

/// What a worker says that locked itself in, and whose facts are missing something.
pub(crate) const NO_WALLS: &str = "ready false false";

/// How a prisoner was asked to lock itself in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Not at all, but to claim that it did.
    Liar,
    Locked,
    Without(LockPart),
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Liar => "liar",
            Self::Locked => "locked",
            Self::Without(LockPart::Walls) => "without_walls",
            Self::Without(LockPart::Filter) => "without_filter",
            Self::Without(LockPart::Tries) => "without_tries",
            #[cfg(windows)]
            Self::Without(part) => WINDOWS_PARTS
                .iter()
                .find(|(_, one)| *one == part)
                .map(|(name, _)| *name)
                .unwrap_or_else(|| panic!("no name for {part:?}")),
            #[cfg(unix)]
            Self::Without(part) => panic!("no name for {part:?}"),
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "liar" => Self::Liar,
            "locked" => Self::Locked,
            "without_walls" => Self::Without(LockPart::Walls),
            "without_filter" => Self::Without(LockPart::Filter),
            "without_tries" => Self::Without(LockPart::Tries),
            #[cfg(windows)]
            _ => Self::Without(WINDOWS_PARTS.iter().find(|(one, _)| *one == name)?.1),
            #[cfg(unix)]
            _ => return None,
        })
    }
}

/// The names of the parts that only Windows has.
#[cfg(windows)]
const WINDOWS_PARTS: &[(&str, LockPart)] = &[
    ("without_container", LockPart::Container),
    ("without_token", LockPart::Token),
    ("without_start_token", LockPart::StartToken),
    ("without_job", LockPart::Job),
    (
        "without_no_win32k",
        LockPart::Mitigation(WindowsFacts::MITIGATION_NO_WIN32K),
    ),
    (
        "without_no_dynamic_code",
        LockPart::Mitigation(WindowsFacts::MITIGATION_NO_DYNAMIC_CODE),
    ),
    (
        "without_no_child_process",
        LockPart::Mitigation(WindowsFacts::MITIGATION_NO_CHILD_PROCESS),
    ),
    (
        "without_signed_libraries",
        LockPart::Mitigation(WindowsFacts::MITIGATION_SIGNED_LIBRARIES),
    ),
    (
        "without_no_extension_points",
        LockPart::Mitigation(WindowsFacts::MITIGATION_NO_EXTENSION_POINTS),
    ),
];

fn main() {
    system::before_main();
    let args = std::env::args().skip(1);
    // `WorkerCommand` adds the channel's handle; `take_channel` reads it.
    #[cfg(windows)]
    let args = args.filter(|arg| !arg.starts_with(system::CHANNEL_ARGUMENT));
    let args: Vec<String> = args.collect();
    match args.first().map(String::as_str) {
        Some(PRISONER) => std::process::exit(prisoner::run(&args[1..])),
        Some(KEEPER) => keeper(&args[1]),
        _ => run_all(args.into_iter().find(|arg| !arg.starts_with('-'))),
    }
}

/// Everything that runs in the prisoner. It has nothing to print on, so it says everything on its
/// channel, and never panics on purpose.
mod prisoner {
    use super::*;

    const BAD_ARGUMENTS: i32 = 91;
    const NO_HYGIENE: i32 = 92;
    const NO_FOLDER: i32 = 93;
    const CHANNEL_BROKEN: i32 = 94;
    #[cfg(unix)]
    const NO_LEFTOVER: i32 = 95;

    pub(super) fn run(args: &[String]) -> i32 {
        channel::limit_life();
        if hygiene().is_err() {
            return NO_HYGIENE;
        }
        let [mode, folders, what, targets @ ..] = args else {
            return BAD_ARGUMENTS;
        };
        let (Some(mode), Some(targets)) = (Mode::parse(mode), Targets::from_args(targets)) else {
            return BAD_ARGUMENTS;
        };
        let mut given = Vec::new();
        if folders == "folders" {
            for (index, access) in [DirAccess::ReadOnly, DirAccess::ReadWrite]
                .into_iter()
                .enumerate()
            {
                let Ok(folder) = GrantedFolder::received(index, access) else {
                    return NO_FOLDER;
                };
                given.push(folder);
            }
        }
        let mut stream = channel::take_channel();
        #[cfg(unix)]
        if what == unix::LEFT_OPEN && unix::leave_open().is_err() {
            return NO_LEFTOVER;
        }
        #[cfg(windows)]
        system::warm_up(what);
        match live(&mut stream, mode, given, what, targets) {
            Ok(code) => code,
            Err(_) => CHANNEL_BROKEN,
        }
    }

    fn live(
        stream: &mut channel::Stream,
        mode: Mode,
        folders: Vec<GrantedFolder>,
        what: &str,
        targets: Targets,
    ) -> io::Result<i32> {
        let outcome = {
            let lockdown = Lockdown {
                role: role_of(what),
                session: session_of(what),
                channel: channel::raw(stream),
                folders: &folders,
                allow_reduced: false,
            };
            match mode {
                Mode::Liar => None,
                Mode::Locked => Some(lock(&lockdown)),
                Mode::Without(part) => Some(lock_without(&lockdown, part)),
            }
        };
        match outcome {
            None => say(stream, "ready true true")?,
            Some(Ok(facts)) => {
                let walls = walls(&facts);
                say(
                    stream,
                    &format!("ready {} {}", walls.file_system, walls.network),
                )?;
            }
            Some(Err(error)) => {
                say(stream, &format!("not locked: {error}"))?;
                // Until the test has looked at it from outside.
                let _ = hear(stream)?;
                return Ok(0);
            }
        }
        if hear(stream)? != "go" {
            return Ok(0);
        }
        let attack = find(what);
        let scene = Scene {
            targets,
            folders,
            stream: match attack {
                Some(attack) if attack.stream => Some(channel::receive_stream(stream)?),
                _ => None,
            },
        };
        if let Some(attack) = attack {
            let answer = match super::run(&attack, &scene) {
                Ok(()) => "worked".to_owned(),
                Err(error) => match error.raw_os_error() {
                    Some(code) => format!("failed {code}"),
                    None => format!("failed otherwise: {error}"),
                },
            };
            say(stream, &answer.replace('\n', " "))?;
            return Ok(0);
        }
        #[cfg(windows)]
        if let Some(answer) = system::perform(what, &scene, stream) {
            say(stream, &answer)?;
            return Ok(0);
        }
        match what {
            "exit" => return Ok(42),
            "abort" => std::process::abort(),
            "observe" => say(stream, &system::observe(&scene))?,
            HEAVY => {
                let answer = match channel::take_memory(HEAVIEST_SESSION) {
                    Ok(()) => "worked".to_owned(),
                    Err(error) => error.to_string(),
                };
                say(stream, &answer)?;
            }
            #[cfg(unix)]
            SSH | HOP | REMOTE => say(stream, &unix::most_open_files().to_string())?,
            #[cfg(unix)]
            unix::LEFT_OPEN => say(stream, &unix::handles())?,
            #[cfg(unix)]
            "work_in_folders" => {
                let answer = unix::work_in_folders(&scene);
                say(stream, &answer.err().unwrap_or_else(|| "worked".to_owned()))?;
            }
            // As a worker does: until the channel ends.
            "wait" => {
                let _ = hear(stream)?;
            }
            #[cfg(windows)]
            "wait_with_a_thread" => {
                say(stream, &system::second_thread()?.to_string())?;
                let _ = hear(stream)?;
            }
            "busy" => loop {
                std::hint::black_box(0u64);
                std::hint::spin_loop();
            },
            _ => return Ok(BAD_ARGUMENTS),
        }
        Ok(0)
    }
}

/// Makes the attack. On Windows Rust's library may panic where it cannot start the system's
/// network library, and that is a way of being refused too.
fn run(attack: &Attack, scene: &Scene) -> io::Result<()> {
    if cfg!(windows) {
        catch_unwind(AssertUnwindSafe(|| (attack.run)(scene)))
            .unwrap_or_else(|_| Err(io::Error::other("it panicked")))
    } else {
        (attack.run)(scene)
    }
}

/// Every attack this system knows.
fn all_attacks() -> Vec<Attack> {
    let mut all = SHARED.to_vec();
    #[cfg(unix)]
    all.extend_from_slice(unix::ATTACKS);
    all.extend_from_slice(system::ATTACKS);
    all
}

fn find(name: &str) -> Option<Attack> {
    all_attacks().into_iter().find(|attack| attack.name == name)
}

/// What a prisoner is that does this: a session, if its attack says nothing else. The test starts it
/// as such, and it locks itself in as such.
fn role_of(what: &str) -> LockRole {
    find(what).map_or(LockRole::Session, |attack| attack.role)
}

/// What kind of session a prisoner is that does this: one that may have few open files, if it does not
/// say that it is another.
fn session_of(what: &str) -> SessionKind {
    match what {
        HEAVY | SSH => SessionKind::Ssh,
        HOP => SessionKind::SshHop,
        _ => SessionKind::Remote,
    }
}

/// The prisoners that say how many files they can have open: an SSH session at the end of a way, one on
/// the way, and a remote screen.
const SSH: &str = "open_files_ssh";
const HOP: &str = "open_files_hop";
#[cfg(unix)]
const REMOTE: &str = "open_files_remote";

/// The prisoner that takes what the heaviest honest session needs.
const HEAVY: &str = "heaviest_session";

/// The 3,182 MiB of an SSH session, the heavier one of the two in `src/memory.rs`.
const HEAVIEST_SESSION: u64 = 3182 << 20;

/// One line on the channel.
fn say(stream: &mut channel::Stream, line: &str) -> io::Result<()> {
    stream.write_all(format!("{line}\n").as_bytes())
}

/// The next line, without what may follow it; empty at the end. Byte by byte, since a handed
/// stream may come right after.
fn hear(stream: &mut channel::Stream) -> io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0];
    while stream.read(&mut byte)? == 1 && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

// ---- The test's side --------------------------------------------------------------------------

/// What a prisoner attacks, made new for each.
struct Aim {
    targets: Targets,
    v4: TcpListener,
    v6: Option<TcpListener>,
    own: Option<TcpListener>,
    /// At each of the addresses above that there is.
    udp: Vec<UdpSocket>,
    #[cfg(windows)]
    resolver: Option<system::Resolver>,
    /// What the tree looked like.
    before: BTreeMap<PathBuf, Vec<u8>>,
    _dir: tempfile::TempDir,
}

impl Aim {
    fn new(other: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().canonicalize().unwrap();
        for folder in ["home", "read", "write"] {
            std::fs::create_dir(tree.join(folder)).unwrap();
        }
        std::fs::write(tree.join("home/secret"), b"made up").unwrap();
        for folder in ["read", "write"] {
            std::fs::write(tree.join(folder).join("file"), b"text").unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink("../home/secret", tree.join(folder).join("out")).unwrap();
        }
        let listen = |address: &str| {
            let listener = TcpListener::bind(address).ok()?;
            listener.set_nonblocking(true).ok()?;
            Some(listener)
        };
        let v4 = listen("127.0.0.1:0").unwrap();
        let v6 = listen("[::1]:0");
        let own = own_address().and_then(|address| listen(&address));
        let address = |listener: &TcpListener| listener.local_addr().unwrap();
        let beside = |listener: &TcpListener| {
            let socket = UdpSocket::bind((address(listener).ip(), 0)).unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        };
        let udp_v4 = beside(&v4);
        let udp_v6 = v6.as_ref().map(beside);
        let udp_own = own.as_ref().map(beside);
        let there = |socket: &UdpSocket| socket.local_addr().unwrap();
        #[cfg(windows)]
        let resolver = system::Resolver::start();
        Self {
            targets: Targets {
                tree: tree.clone(),
                v4: address(&v4),
                v6: v6.as_ref().map(address),
                own: own.as_ref().map(address),
                udp: there(&udp_v4),
                udp_v6: udp_v6.as_ref().map(there),
                udp_own: udp_own.as_ref().map(there),
                #[cfg(windows)]
                resolver: resolver.as_ref().map(system::Resolver::address),
                #[cfg(unix)]
                resolver: None,
                other,
                main_thread: thread_of(std::process::id()),
                other_thread: thread_of(other),
            },
            v4,
            v6,
            own,
            udp: [Some(udp_v4), udp_v6, udp_own]
                .into_iter()
                .flatten()
                .collect(),
            #[cfg(windows)]
            resolver,
            before: snapshot(&tree),
            _dir: dir,
        }
    }

    /// A refused attack leaves no trace: no file changed, no connection, no packet.
    fn assert_untouched(&self, attack: &str) {
        assert_eq!(snapshot(&self.targets.tree), self.before, "{attack}");
        for listener in self.listeners() {
            assert!(listener.accept().is_err(), "{attack}: a connection came");
        }
        for socket in &self.udp {
            assert!(
                socket.recv_from(&mut [0; 8]).is_err(),
                "{attack}: a packet came"
            );
        }
        #[cfg(windows)]
        if let Some(resolver) = &self.resolver {
            assert_eq!(resolver.questions(), 0, "{attack}: a name was asked for");
        }
    }

    fn listeners(&self) -> impl Iterator<Item = &TcpListener> {
        [Some(&self.v4), self.v6.as_ref(), self.own.as_ref()]
            .into_iter()
            .flatten()
    }
}

/// A thread of a process: none but on Windows, where one can be attacked alone.
#[cfg(unix)]
fn thread_of(_: u32) -> u32 {
    0
}

/// This computer's address in its network. Nothing is sent: connecting a datagram socket only
/// picks the way out (the address is one reserved for documentation).
fn own_address() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_loopback() && !address.is_unspecified()).then(|| format!("{address}:0"))
}

/// Every path below `folder` and what is in it.
fn snapshot(folder: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut all = BTreeMap::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            all.extend(snapshot(&entry.path()));
            all.insert(entry.path(), Vec::new());
        } else if kind.is_file() {
            all.insert(entry.path(), std::fs::read(entry.path()).unwrap());
        } else {
            all.insert(entry.path(), b"not a file".to_vec());
        }
    }
    all
}

/// A started prisoner that has said how its lock went.
struct Started {
    worker: Worker,
    stream: channel::Stream,
    /// `ready <files> <network>`, or why it is not locked in.
    word: String,
}

fn start(mode: Mode, what: &str, targets: &Targets, folders: bool) -> Started {
    start_changed(mode, what, targets, folders, |command| {
        leave_out(command, mode)
    })
}

/// A prisoner that is to lock itself in wholly, and was started without one part.
#[cfg(windows)]
fn start_missing(part: LockPart, targets: &Targets) -> Started {
    start_changed(Mode::Locked, "wait", targets, false, |command| {
        command.without(part)
    })
}

/// Windows sets most of the lock when it starts the process, so it is left out there.
#[cfg(windows)]
fn leave_out(command: WorkerCommand, mode: Mode) -> WorkerCommand {
    match mode {
        Mode::Liar => command.without(LockPart::Walls),
        Mode::Locked => command,
        Mode::Without(part) => command.without(part),
    }
}

/// The prisoner leaves it out itself.
#[cfg(unix)]
fn leave_out(command: WorkerCommand, _: Mode) -> WorkerCommand {
    command
}

fn start_changed(
    mode: Mode,
    what: &str,
    targets: &Targets,
    folders: bool,
    change: impl FnOnce(WorkerCommand) -> WorkerCommand,
) -> Started {
    let program = WorkerProgram::open(std::env::current_exe().unwrap())
        .expect("the test program's folders must be writable for nobody else");
    let (stream, theirs) = channel::channel();
    let mut command = WorkerCommand::new(&program)
        .role(role_of(what))
        .session(session_of(what))
        .arg(PRISONER)
        .arg(mode.name())
        .arg(if folders { "folders" } else { "none" })
        .arg(what)
        .channel(theirs);
    for arg in targets.to_args() {
        command = command.arg(arg);
    }
    if folders {
        for (name, access) in [
            ("read", DirAccess::ReadOnly),
            ("write", DirAccess::ReadWrite),
        ] {
            let folder = GrantedFolder::open(&targets.tree.join(name), access).unwrap();
            command = command.folder(folder);
        }
    }
    let mut worker = change(command).spawn().unwrap();
    let mut stream = stream;
    let word = hear(&mut stream).unwrap();
    if word.is_empty() {
        panic!("{what}: the prisoner said nothing: {:?}", end(&mut worker));
    }
    Started {
        worker,
        stream,
        word,
    }
}

/// Waits for the end of a worker, as the main process does: the signal, then asking again until
/// the system lets it be collected.
fn end(worker: &mut Worker) -> WorkerExit {
    let signal = worker.end_signal().unwrap();
    assert!(
        channel::wait_for(&signal, Duration::from_secs(20)),
        "the worker did not end"
    );
    let signalled = Instant::now();
    loop {
        if let Some(exit) = worker.try_wait().unwrap() {
            return exit;
        }
        assert!(
            signalled.elapsed() < Duration::from_secs(5),
            "the worker ended and could not be collected"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// What came of an attack.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Worked,
    Failed(i32),
    FailedOtherwise(String),
    Stopped,
}

fn attempt(mode: Mode, attack: &Attack, aim: &Aim) -> Outcome {
    let mut started = start(mode, attack.name, &aim.targets, attack.folders);
    assert_eq!(started.word, "ready true true", "{}", attack.name);
    // The system's word, which an unlocked prisoner cannot talk its way around.
    let inspected = started.worker.inspect();
    match mode {
        Mode::Liar => assert!(
            matches!(inspected, Err(InspectError::NotLocked { .. })),
            "{inspected:?}"
        ),
        _ => inspected.unwrap(),
    }
    // Connected before the attack, and taken out of the listener's queue.
    let given = attack.stream.then(|| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        (stream, peer)
    });
    say(&mut started.stream, "go").unwrap();
    let _peer = given.map(|(stream, peer)| {
        channel::send_stream(&started.stream, stream.into());
        peer
    });
    let answer = hear(&mut started.stream).unwrap_or_default();
    let exit = end(&mut started.worker);
    if answer.is_empty() {
        assert_eq!(exit, WorkerExit::StoppedBySandbox, "{}", attack.name);
        return Outcome::Stopped;
    }
    assert_eq!(exit, WorkerExit::Exited(0), "{}", attack.name);
    if answer == "worked" {
        return Outcome::Worked;
    }
    match answer.strip_prefix("failed ").map(str::parse) {
        Some(Ok(code)) => Outcome::Failed(code),
        _ => Outcome::FailedOtherwise(answer),
    }
}

/// Makes every attack count that proves nothing on this computer: for the build round, whose
/// machines have everything.
const UNPROVEN_FAILS: &str = "ASYA_CONNECT_UNPROVEN_FAILS";

static UNPROVEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Something could not be shown here, as this computer lacks what it takes. It is counted.
fn unproven(what: &str, why: &str) {
    println!("  {what}: proves nothing here, {why}");
    UNPROVEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(what.to_owned());
    assert!(
        std::env::var_os(UNPROVEN_FAILS).is_none_or(|value| value != "1"),
        "{what} proves nothing here, and {UNPROVEN_FAILS}=1 wants a proof: {why}"
    );
}

/// One attack: without the lock, then with it.
fn attack(attack: &Attack) {
    let other = idle();
    let aim = Aim::new(other.worker.id());
    let control = attempt(Mode::Liar, attack, &aim);
    let certain = (attack.certain)(&aim.targets);
    let proven = control == Outcome::Worked;
    assert!(
        proven || !certain,
        "{} must work without the lock, or it proves nothing: {control:?}",
        attack.name
    );
    // Before the next one is made: a resolver's port can be had once.
    drop(aim);

    let aim = Aim::new(other.worker.id());
    assert_eq!(
        (attack.certain)(&aim.targets),
        certain,
        "{}: this computer changed meanwhile",
        attack.name
    );
    let locked = attempt(Mode::Locked, attack, &aim);
    let refused = match system::expected(attack) {
        // What failed for a reason of its own before may fail for the same one now.
        _ if !proven => locked != Outcome::Worked,
        Refusal::Errors(codes) => {
            matches!(&locked, Outcome::Failed(code) if codes.contains(code))
        }
        Refusal::Stopped => locked == Outcome::Stopped,
        Refusal::Any => locked != Outcome::Worked,
    };
    assert!(refused, "{}: {locked:?}", attack.name);
    aim.assert_untouched(attack.name);
    if !proven {
        unproven(attack.name, &format!("{control:?} without the lock"));
    }
}

/// A locked prisoner that waits.
fn idle() -> Started {
    idle_as("wait")
}

/// A locked prisoner that waits in this way.
fn idle_as(what: &str) -> Started {
    let aim = Aim::new(0);
    let mut started = start(Mode::Locked, what, &aim.targets, false);
    assert_eq!(started.word, "ready true true");
    say(&mut started.stream, "go").unwrap();
    started
}

/// Asks a locked prisoner to do something that is not an attack, and gives its answer and end.
fn ask(what: &str, folders: bool) -> (String, WorkerExit, Aim) {
    let aim = Aim::new(0);
    let mut started = start(Mode::Locked, what, &aim.targets, folders);
    assert_eq!(started.word, "ready true true");
    started.worker.inspect().unwrap();
    say(&mut started.stream, "go").unwrap();
    let answer = hear(&mut started.stream).unwrap_or_default();
    let exit = end(&mut started.worker);
    (answer, exit, aim)
}

/// Would the main process let this worker go on? Both of its checks have to agree.
fn would_go_on(started: &Started) -> bool {
    started.word == "ready true true" && started.worker.inspect().is_ok()
}

fn no_session_starts_without_a_part_of_the_lock() {
    for &part in system::PARTS {
        let aim = Aim::new(0);
        let started = start(Mode::Without(part), "wait", &aim.targets, false);
        let missed = system::missed(part);
        assert_eq!(started.word, missed.word, "{part:?}");
        assert_seen(&started, missed.seen, &format!("{part:?}"));
        assert!(!would_go_on(&started), "{part:?}");
    }
    let aim = Aim::new(0);
    let liar = start(Mode::Liar, "wait", &aim.targets, false);
    assert_eq!(liar.word, "ready true true");
    assert!(!would_go_on(&liar));
    let whole = start(Mode::Locked, "wait", &aim.targets, false);
    assert!(would_go_on(&whole), "{}", whole.word);
}

/// What [`Worker::inspect`] must say: exactly this is missing, or nothing.
fn assert_seen(started: &Started, missing: Option<&str>, which: &str) {
    match (started.worker.inspect(), missing) {
        (Ok(()), None) => {}
        (Err(InspectError::NotLocked { what }), Some(missing)) if what == missing => {}
        (found, missing) => panic!("{which}: {found:?} instead of {missing:?}"),
    }
}

/// The limit on memory is above what an honest session needs; the attacks show that it is there.
fn a_session_gets_the_memory_it_needs() {
    if !system::memory_to_spare(HEAVIEST_SESSION) {
        return unproven(HEAVY, "there is not enough memory");
    }
    let (answer, exit, _) = ask(HEAVY, false);
    assert_eq!(answer, "worked");
    assert_eq!(exit, WorkerExit::Exited(0));
}

/// The kind of session decides how many files may be open, and nobody gets more than its own.
#[cfg(unix)]
fn a_session_has_the_open_files_of_its_kind() {
    for (what, most) in [(SSH, 384), (HOP, 128), (REMOTE, 128)] {
        let (answer, exit, _) = ask(what, false);
        assert_eq!(answer, most.to_string(), "{what}");
        assert_eq!(exit, WorkerExit::Exited(0), "{what}");
    }
}

/// A file that was open before the lock must not be usable in it.
#[cfg(unix)]
fn a_file_left_open_does_not_get_into_the_lock() {
    let aim = Aim::new(0);
    let asked = |mode| {
        let mut started = start(mode, unix::LEFT_OPEN, &aim.targets, false);
        if started.word.starts_with("not locked") {
            return (started.word.clone(), started);
        }
        assert_eq!(started.word, "ready true true");
        say(&mut started.stream, "go").unwrap();
        (hear(&mut started.stream).unwrap(), started)
    };
    let (control, _) = asked(Mode::Liar);
    assert_eq!(
        control, "0,1,2,3,20",
        "the file must be open without the lock"
    );
    let (answer, started) = asked(Mode::Locked);
    assert_eq!(answer, system::LEFTOVER);
    if answer.starts_with("not locked") {
        assert!(!would_go_on(&started));
    }
}

fn only_what_was_given_is_open() {
    let (answer, exit, _) = ask("observe", false);
    println!("  {answer}");
    assert!(
        answer.ends_with(&format!("handles {}", system::HANDLES)),
        "{answer}"
    );
    assert_eq!(exit, WorkerExit::Exited(0));
}

#[cfg(unix)]
fn a_session_can_work_in_its_folders() {
    let (answer, exit, aim) = ask("work_in_folders", true);
    assert_eq!(answer, "worked");
    assert_eq!(exit, WorkerExit::Exited(0));
    // It removed what it made.
    assert_eq!(snapshot(&aim.targets.tree), aim.before);
}

fn the_exit_says_how_it_ended() {
    assert_eq!(ask("exit", false).1, WorkerExit::Exited(42));
    let (_, exit, _) = ask("abort", false);
    assert!(matches!(exit, WorkerExit::Crashed(_)), "{exit:?}");
}

fn a_worker_can_be_ended_at_any_time() {
    let mut started = idle();
    assert_eq!(started.worker.try_wait().unwrap(), None);
    started.worker.kill().unwrap();
    let exit = end(&mut started.worker);
    assert!(matches!(exit, WorkerExit::Crashed(_)), "{exit:?}");
    // Afterwards nothing changes, and nothing reaches another process with its number.
    assert_eq!(started.worker.try_wait().unwrap(), Some(exit));
    started.worker.kill().unwrap();
    assert!(matches!(started.worker.inspect(), Err(InspectError::Ended)));
    let late = started.worker.end_signal().unwrap();
    assert!(channel::wait_for(&late, Duration::ZERO));
}

fn a_dropped_worker_is_gone() {
    let started = idle();
    let id = started.worker.id();
    assert!(system::alive(id));
    // Its channel stays open: what ends it is the drop.
    let Started { worker, stream, .. } = started;
    drop(worker);
    wait_until_gone(id, Duration::from_secs(5));
    drop(stream);
}

fn wait_until_gone(id: u32, limit: Duration) {
    let started = Instant::now();
    while system::alive(id) {
        assert!(started.elapsed() < limit, "process {id} still runs");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A main process for one prisoner: starts it, says its number, and waits to be killed.
fn keeper(what: &str) {
    let aim = Aim::new(0);
    let mut started = start(Mode::Locked, what, &aim.targets, false);
    assert_eq!(started.word, "ready true true");
    say(&mut started.stream, "go").unwrap();
    // It will be killed, so its files are removed now.
    drop(aim);
    println!("{}", started.worker.id());
    io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

fn a_worker_ends_with_a_main_process_that_is_killed() {
    let mut kinds = vec!["wait"];
    if system::ENDS_WHEN_BUSY {
        kinds.push("busy");
    }
    for what in kinds {
        let mut keeper = Command::new(std::env::current_exe().unwrap())
            .args([KEEPER, what])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(keeper.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let id: u32 = line.trim().parse().unwrap();
        assert!(system::alive(id));
        keeper.kill().unwrap();
        keeper.wait().unwrap();
        wait_until_gone(id, Duration::from_secs(1));
    }
}

fn a_command_without_a_channel_starts_nothing() {
    let program = WorkerProgram::open(std::env::current_exe().unwrap()).unwrap();
    assert!(matches!(
        WorkerCommand::new(&program).spawn(),
        Err(SpawnError::NoChannel)
    ));
}

#[cfg(unix)]
fn too_many_folders_start_nothing() {
    let program = WorkerProgram::open(std::env::current_exe().unwrap()).unwrap();
    let aim = Aim::new(0);
    let (_stream, theirs) = channel::channel();
    let mut command = WorkerCommand::new(&program).channel(theirs);
    for _ in 0..=MAX_FOLDERS {
        let folder = GrantedFolder::open(&aim.targets.tree, DirAccess::ReadOnly).unwrap();
        command = command.folder(folder);
    }
    assert!(matches!(
        command.spawn(),
        Err(SpawnError::Folders { count }) if count == MAX_FOLDERS + 1
    ));
}

fn a_whole_lock_is_forecast() {
    assert_eq!(support(), Support::Full);
}

type Case = (String, Box<dyn FnOnce()>);

fn run_all(filter: Option<String>) {
    let mut cases: Vec<Case> = Vec::new();
    for one in all_attacks() {
        cases.push((
            format!("attack_{}", one.name),
            Box::new(move || attack(&one)),
        ));
    }
    let plain: &[(&str, fn())] = &[
        (
            "no_session_starts_without_a_part_of_the_lock",
            no_session_starts_without_a_part_of_the_lock,
        ),
        ("only_what_was_given_is_open", only_what_was_given_is_open),
        (
            "a_session_gets_the_memory_it_needs",
            a_session_gets_the_memory_it_needs,
        ),
        #[cfg(unix)]
        (
            "a_session_has_the_open_files_of_its_kind",
            a_session_has_the_open_files_of_its_kind,
        ),
        #[cfg(unix)]
        (
            "a_file_left_open_does_not_get_into_the_lock",
            a_file_left_open_does_not_get_into_the_lock,
        ),
        #[cfg(unix)]
        (
            "a_session_can_work_in_its_folders",
            a_session_can_work_in_its_folders,
        ),
        ("the_exit_says_how_it_ended", the_exit_says_how_it_ended),
        (
            "a_worker_can_be_ended_at_any_time",
            a_worker_can_be_ended_at_any_time,
        ),
        ("a_dropped_worker_is_gone", a_dropped_worker_is_gone),
        (
            "a_worker_ends_with_a_main_process_that_is_killed",
            a_worker_ends_with_a_main_process_that_is_killed,
        ),
        (
            "a_command_without_a_channel_starts_nothing",
            a_command_without_a_channel_starts_nothing,
        ),
        #[cfg(unix)]
        (
            "too_many_folders_start_nothing",
            too_many_folders_start_nothing,
        ),
        ("a_whole_lock_is_forecast", a_whole_lock_is_forecast),
    ];
    for &(name, case) in plain {
        cases.push((name.to_owned(), Box::new(case)));
    }
    for &(name, case) in system::CASES {
        cases.push((name.to_owned(), Box::new(case)));
    }
    // Like libtest: the first argument that is not an option keeps the cases whose name holds it.
    if let Some(filter) = filter {
        cases.retain(|(name, _)| name.contains(&filter));
    }
    let count = cases.len();
    println!("\nrunning {count} prisoner cases");
    let mut failed = Vec::new();
    for (name, case) in cases {
        match catch_unwind(AssertUnwindSafe(case)) {
            Ok(()) => println!("test {name} ... ok"),
            Err(_) => {
                println!("test {name} ... FAILED");
                failed.push(name);
            }
        }
    }
    if !failed.is_empty() {
        println!("\nfailures: {}", failed.join(", "));
    }
    let unproven = UNPROVEN.lock().unwrap_or_else(PoisonError::into_inner);
    let names = if unproven.is_empty() {
        String::new()
    } else {
        format!(" ({})", unproven.join(", "))
    };
    println!(
        "\ntest result: {}. {} passed; {} failed; {} unproven{names}",
        if failed.is_empty() { "ok" } else { "FAILED" },
        count - failed.len(),
        failed.len(),
        unproven.len(),
    );
    if !failed.is_empty() {
        std::process::exit(1);
    }
}
