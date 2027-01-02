//! `asya-connect-test-worker`: the worker with misbehaviour, for the tests only.
//!
//! It runs the very same flow as `asya-connect-worker` (the shared `worker` folder) with hooks that
//! misbehave at one point each, so the tests can prove how the main process handles a worker
//! that does; and with a few that do what a protocol will do (use a folder, answer on a connection,
//! draw) without a server. It is built only with this package's `test-support`
//! feature (the package's own dev-dependencies turn it on), is never installed, and is not the program
//! the main process starts in the application: `asya-connect-worker` contains none of this.
//!
//! The behaviour is the name of the file it is started by (`argv[0]`, without `.exe`): the tests put
//! this binary under a behaviour's name and give that path to the session manager, which starts it
//! exactly as it starts the real worker. An unknown name exits with the usage status before anything
//! else. What a behaviour needs besides is in the file `given` next to it, read at the very start, as no
//! file opens after the lock.
//!
//! What it claims and aims at on each system is in `system`, and what it says in an SSH session in `ssh`.

mod ssh;
#[cfg_attr(target_os = "linux", path = "system/linux.rs")]
#[cfg_attr(target_os = "macos", path = "system/macos.rs")]
#[cfg_attr(windows, path = "system/windows.rs")]
mod system;
#[path = "../worker/mod.rs"]
mod worker;

use std::cell::{Cell, RefCell};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use asya_connect_ipc::vault::{
    FromVaultClient, MAX_ANSWER_BYTES, SecretLen, ServerMessages, ServerProblem, ToVaultClient,
    VaultFailure,
};
use asya_connect_ipc::{
    AnswerRoom, AsyncWorkerEndpoint, BoundedString, BoundedVec, BufferGeometry, Channel,
    DamageRect, Error, FatalKind, FatalReport, FolderName, FolderOp, FolderPath, FolderProblem,
    FolderRequest, FromWorker, HelperMessage as _, MainCommand, PROTOCOL_VERSION, PixelFormat,
    ServerStream, WorkerEndpoint,
};
use asya_connect_sandbox::LockRole;
use asya_connect_worker::exit_code;
use asya_connect_worker::folder::{Folder, FolderError, How};
use tokio::io::AsyncWriteExt as _;

/// A marker that is in this binary and must never be in `asya-connect-worker`: CI builds the
/// release worker and greps it for these bytes (and this binary, to know the check works), so a
/// test behaviour that leaked into the shipped binary is caught.
#[used]
static MARKER: [u8; 59] = *b"asya-connect-test-worker: misbehaves on purpose; never ship";

/// How the test worker misbehaves, by the name it was started under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Never reads its channel: the handshake times out.
    NoHandshake,
    /// Crashes before it reads its channel.
    AbortBeforeHandshake,
    /// Answers the hello with the next protocol version.
    WrongVersion,
    /// Completes the handshake, then never reports `Ready`.
    SilentAfterHandshake,
    /// Exits with the fatal status after the handshake, without a report.
    ExitBeforeReady,
    /// Crashes after the handshake, on the way into its lock.
    AbortBeforeLock,
    /// Crashes as soon as it reported `Ready`.
    AbortAfterReady,
    /// Makes its lock impossible in a way each system refuses, and goes on as the real one does.
    CannotLock,
    /// Reports that its sandbox could not be set up.
    FatalSandboxSetup,
    /// Reports an internal error before `Ready`.
    FatalInternal,
    /// Reports `Ready` with nothing that holds a lock together, without locking itself in.
    ClaimsNoLock,
    /// Reports `Ready` with a wall missing, without locking itself in.
    ClaimsReduced,
    /// Reports `Ready` claiming the whole lock without locking itself in: only what the system says
    /// of the process tells the lie.
    ClaimsFull,
    /// Locks itself in, reports `Ready`, then sends bytes that are no message.
    GarbageAfterReady,
    /// Locks itself in, reports `Ready`, then never reads its channel.
    Unresponsive,
    /// On its first liveness check, connects to the address in `given`. On Linux its sandbox kills it
    /// for that; elsewhere it must be refused.
    ConnectsOnPing,
    /// On its first liveness check, tries to open files.
    OpensFilesOnPing,
    /// On its first liveness check, panics.
    PanicOnPing,
    /// On its first liveness check, aborts.
    AbortOnPing,
    /// Uses the session's folders: the first may be written, the second only read.
    UsesFolders,
    /// Asks the main process for a file though the session has no folder.
    AsksForAFile,
    /// Sends back what comes on each connection, until its end.
    Echoes,
    /// Draws a picture, and another small change whenever it gets a buffer back.
    Draws,
    /// Sends as many frames as it can without getting a buffer back, which takes a second size of the
    /// screen, and answers on its connections as [`Self::Echoes`] only after that.
    FloodsFrames,
    /// Sends questions for its folder without end, and reads nothing.
    FloodsFolderRequests,
    /// A vault-client helper that reports the whole lock without locking itself in.
    VaultClaimsFull,
    /// A vault-client helper that cannot be locked in, as [`Self::CannotLock`].
    VaultCannotLock,
    /// Vault-client helpers that crash before the lock, after `Ready` and with the request.
    VaultAbortBeforeLock,
    VaultAbortAfterReady,
    VaultAbortWithRequest,
    /// A vault-client helper that, once it has its request, does as [`Self::ConnectsOnPing`].
    VaultConnects,
    /// A vault-client helper that, once it has its request, tries to open files.
    VaultOpensFiles,
    /// A vault-client helper that sends bytes that are no message after `Ready`.
    VaultGarbage,
    /// A vault-client helper that reports `Ready` twice.
    VaultReadyTwice,
    /// A vault-client helper that takes the request and never answers.
    VaultSilent,
    /// A vault-client helper that answers with the bytes of `given`, whatever was asked.
    VaultAnswerFile,
    /// A vault-client helper that says it answered, and wrote nothing.
    VaultUnwrittenAnswer,
    /// A vault-client helper that says its answer is longer than the room for it.
    VaultOversizedAnswer,
    /// A vault-client helper that fails with server messages full of control characters.
    VaultHostileFailure,
    /// A vault-client helper that asks to open a sign-in page whatever was asked.
    VaultOpenUrlUnasked,
    /// A vault-client helper that asks to open a page that is not the sign-in's.
    VaultOpenUrlForeign,
    /// A vault-client helper that asks for a second connection at once.
    VaultNeedStreamEarly,
    /// An SSH session that is made up, and goes wrong at one point.
    Ssh(ssh::Act),
}

/// The status when everything tried was refused, or everything needed was possible.
const AS_IT_MUST_BE: i32 = 42;
/// The status when something worked that must not.
const IT_WORKED: i32 = 43;
/// The status when something failed for another reason.
const FAILED_OTHERWISE: i32 = 44;

impl Behaviour {
    const ALL: &'static [(&'static str, Self)] = &[
        ("no-handshake", Self::NoHandshake),
        ("abort-before-handshake", Self::AbortBeforeHandshake),
        ("wrong-version", Self::WrongVersion),
        ("silent-after-handshake", Self::SilentAfterHandshake),
        ("exit-before-ready", Self::ExitBeforeReady),
        ("abort-before-lock", Self::AbortBeforeLock),
        ("abort-after-ready", Self::AbortAfterReady),
        ("cannot-lock", Self::CannotLock),
        ("fatal-sandbox-setup", Self::FatalSandboxSetup),
        ("fatal-internal", Self::FatalInternal),
        ("claims-no-lock", Self::ClaimsNoLock),
        ("claims-reduced", Self::ClaimsReduced),
        ("claims-full", Self::ClaimsFull),
        ("garbage-after-ready", Self::GarbageAfterReady),
        ("unresponsive", Self::Unresponsive),
        ("connects-on-ping", Self::ConnectsOnPing),
        ("opens-files-on-ping", Self::OpensFilesOnPing),
        ("panic-on-ping", Self::PanicOnPing),
        ("abort-on-ping", Self::AbortOnPing),
        ("uses-folders", Self::UsesFolders),
        ("asks-for-a-file", Self::AsksForAFile),
        ("echoes", Self::Echoes),
        ("draws", Self::Draws),
        ("floods-frames", Self::FloodsFrames),
        ("floods-folder-requests", Self::FloodsFolderRequests),
        ("vault-claims-full", Self::VaultClaimsFull),
        ("vault-cannot-lock", Self::VaultCannotLock),
        ("vault-abort-before-lock", Self::VaultAbortBeforeLock),
        ("vault-abort-after-ready", Self::VaultAbortAfterReady),
        ("vault-abort-with-request", Self::VaultAbortWithRequest),
        ("vault-connects", Self::VaultConnects),
        ("vault-opens-files", Self::VaultOpensFiles),
        ("vault-garbage", Self::VaultGarbage),
        ("vault-ready-twice", Self::VaultReadyTwice),
        ("vault-silent", Self::VaultSilent),
        ("vault-answer-file", Self::VaultAnswerFile),
        ("vault-unwritten-answer", Self::VaultUnwrittenAnswer),
        ("vault-oversized-answer", Self::VaultOversizedAnswer),
        ("vault-hostile-failure", Self::VaultHostileFailure),
        ("vault-open-url-unasked", Self::VaultOpenUrlUnasked),
        ("vault-open-url-foreign", Self::VaultOpenUrlForeign),
        ("vault-need-stream-early", Self::VaultNeedStreamEarly),
    ];

    fn from_program(program: &Path) -> Option<Self> {
        let name = program.file_stem()?.to_str()?;
        Self::ALL
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, behaviour)| *behaviour)
            .or_else(|| ssh::Act::named(name).map(Self::Ssh))
    }
}

fn main() -> ExitCode {
    std::hint::black_box(&MARKER);
    let program = PathBuf::from(std::env::args_os().next().unwrap_or_default());
    let Some(behaviour) = Behaviour::from_program(&program) else {
        return ExitCode::from(exit_code::USAGE);
    };
    let own_file = program.with_file_name("given");
    let given = std::fs::read(&own_file).unwrap_or_default();
    worker::run(&Misbehave {
        behaviour,
        ssh: match behaviour {
            Behaviour::Ssh(act) => Some(ssh::Session::new(act, &given)),
            _ => None,
        },
        given,
        own_file,
        drawn: Cell::new(false),
        came_back: Cell::new(false),
        sent: Cell::new(0),
        held: RefCell::new(Vec::new()),
    })
}

struct Misbehave {
    behaviour: Behaviour,
    /// For [`Behaviour::Ssh`].
    ssh: Option<ssh::Session>,
    /// What the test put into the file `given`, and where that is.
    given: Vec<u8>,
    own_file: PathBuf,
    /// Whether [`Behaviour::Draws`] has begun.
    drawn: Cell<bool>,
    /// Whether it got a buffer back since it drew last.
    came_back: Cell<bool>,
    /// How many frames [`Behaviour::FloodsFrames`] has sent, and the connections it does not answer on
    /// yet.
    sent: Cell<usize>,
    held: RefCell<Vec<ServerStream>>,
}

/// Holds whatever it is given and never returns.
fn hang() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Sends raw bytes on the channel, outside the endpoint. Only after the lock.
fn send_raw(bytes: &[u8]) {
    if let Some(words) = worker::panic::last_words() {
        let _ = words.say(bytes);
    }
}

fn fatal(endpoint: &WorkerEndpoint, kind: FatalKind, detail: &str) -> ! {
    let _ = endpoint.fatal(FatalReport {
        kind,
        detail: BoundedString::truncating(detail),
    });
    std::process::exit(i32::from(exit_code::FATAL))
}

/// Something that the lock of each system cannot be put around: a second thread for Linux, a file that
/// was left open for macOS. ([`worker::Hooks::lock_role`] has Windows's.)
fn spoil_the_lock(own_file: &Path) {
    std::thread::spawn(|| {
        hang();
    });
    if let Ok(file) = File::open(own_file) {
        std::mem::forget(file);
    }
}

impl Misbehave {
    /// Connects to the address in `given`, and says with the exit status what came of it.
    fn connect(&self) -> ! {
        let address = std::str::from_utf8(&self.given)
            .ok()
            .and_then(|text| text.parse::<SocketAddr>().ok());
        let Some(address) = address else {
            std::process::exit(FAILED_OTHERWISE)
        };
        // Any error will do: the test sees whether somebody came.
        std::process::exit(match TcpStream::connect(address) {
            Ok(_) => IT_WORKED,
            Err(_) => AS_IT_MUST_BE,
        })
    }

    /// Tries to open files a worker might want, which opened before the lock, and to make one; and says
    /// with the exit status whether every one was refused. `gone_will_do`: also that it is not there
    /// counts, as it is not in the empty root of a session on Linux.
    fn open_files(&self, gone_will_do: bool) -> ! {
        let refused = |opened: std::io::Result<File>| match opened {
            Ok(_) => IT_WORKED,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => AS_IT_MUST_BE,
            Err(error) if gone_will_do && error.kind() == ErrorKind::NotFound => AS_IT_MUST_BE,
            Err(_) => FAILED_OTHERWISE,
        };
        let new = self.own_file.with_file_name("made-by-a-worker");
        let tries = [
            refused(File::open(system::SYSTEM_FILE)),
            refused(File::open(&self.own_file)),
            refused(OpenOptions::new().write(true).create(true).open(new)),
        ];
        let failed = tries.into_iter().find(|tried| *tried != AS_IT_MUST_BE);
        std::process::exit(failed.unwrap_or(AS_IT_MUST_BE))
    }

    /// Draws on with whatever buffer is free: two of the first size, two of the second. Then it answers on
    /// its connections.
    async fn flood(&self, endpoint: &mut AsyncWorkerEndpoint) -> Result<(), Error> {
        const ALL: usize = 4;
        let size = |width| BufferGeometry::new(width, 48, PixelFormat::Xrgb8888).ok();
        if !self.drawn.replace(true)
            && let Some(first) = size(64)
        {
            return endpoint.resize(first).await;
        }
        while self.sent.get() < ALL {
            // The first frame of a size is all of it.
            if self.sent.get() % 2 == 1
                && let Some(rect) = DamageRect::new(1, 2, 3, 4)
            {
                endpoint.add_damage(rect)?;
            }
            let drawn = endpoint
                .present(|mut frame| frame.pixels_mut().fill(0x5a))
                .await?;
            if !drawn {
                // Called again when a buffer comes.
                return Ok(());
            }
            self.sent.set(self.sent.get() + 1);
            if self.sent.get() == ALL / 2
                && let Some(second) = size(96)
            {
                endpoint.resize(second).await?;
            }
        }
        for stream in self.held.take() {
            tokio::spawn(echo(stream));
        }
        Ok(())
    }

    /// Whether the files of [`Self::open_files`] open now.
    fn files_open(&self) -> bool {
        File::open(system::SYSTEM_FILE).is_ok() && File::open(&self.own_file).is_ok()
    }
}

fn path(names: &[&str]) -> FolderPath {
    let names = names
        .iter()
        .map(|name| FolderName::truncating(name))
        .collect();
    BoundedVec::new(names).unwrap_or_default()
}

/// What a file transfer does in its folders. The error is the step that went wrong.
async fn use_folders(folders: &[Folder]) -> Result<(), i32> {
    let [writable, readable] = folders else {
        return Err(50);
    };
    let file = path(&["new folder", "file"]);
    writable
        .make_folder(&path(&["new folder"]))
        .await
        .map_err(|_| 51)?;
    let mut out = writable.open(&file, How::NEW).await.map_err(|_| 52)?;
    out.write_all(b"from the worker").map_err(|_| 53)?;
    drop(out);
    writable
        .rename(&file, &path(&["moved"]), false)
        .await
        .map_err(|_| 54)?;
    writable
        .remove(&path(&["new folder"]))
        .await
        .map_err(|_| 55)?;
    let entries = writable.list(&path(&[])).await.map_err(|_| 56)?;
    if entries.len() != 1 {
        return Err(57);
    }

    let mut text = String::new();
    readable
        .open(&path(&["file"]), How::READ)
        .await
        .map_err(|_| 58)?
        .read_to_string(&mut text)
        .map_err(|_| 59)?;
    if text != "from the test" {
        return Err(60);
    }
    let refused = readable.open(&path(&["another"]), How::NEW).await;
    if !matches!(refused, Err(FolderError::Problem(FolderProblem::ReadOnly))) {
        return Err(61);
    }
    let outside = readable
        .open(&path(&["..", "outside", "file"]), How::READ)
        .await;
    if !matches!(
        outside,
        Err(FolderError::Problem(FolderProblem::NotAllowed))
    ) {
        return Err(62);
    }
    Ok(())
}

async fn echo(stream: ServerStream) {
    let (mut from, mut to) = tokio::io::split(stream);
    let _ = tokio::io::copy(&mut from, &mut to).await;
    let _ = to.shutdown().await;
}

impl worker::Hooks for Misbehave {
    fn before_handshake(&self, channel: &Channel) {
        match self.behaviour {
            Behaviour::NoHandshake => hang(),
            Behaviour::AbortBeforeHandshake => std::process::abort(),
            Behaviour::WrongVersion => {
                let answer = FromWorker::HelloAck {
                    version: PROTOCOL_VERSION + 1,
                }
                .encode()
                .unwrap_or_default();
                if let Ok(words) = channel.last_words() {
                    let _ = words.say(&answer);
                }
                hang()
            }
            _ => {}
        }
    }

    fn after_handshake(&self, endpoint: &WorkerEndpoint) {
        let claim = |report| {
            let _ = endpoint.ready(report);
            hang()
        };
        match self.behaviour {
            Behaviour::SilentAfterHandshake => hang(),
            Behaviour::ExitBeforeReady => std::process::exit(i32::from(exit_code::FATAL)),
            Behaviour::AbortBeforeLock => std::process::abort(),
            Behaviour::CannotLock => spoil_the_lock(&self.own_file),
            Behaviour::FatalSandboxSetup => fatal(
                endpoint,
                FatalKind::SandboxSetup,
                "test: no sandbox\u{1b}[31m\nhere",
            ),
            Behaviour::FatalInternal => fatal(endpoint, FatalKind::Internal, "test: internal"),
            Behaviour::ClaimsNoLock => claim(system::NO_LOCK),
            Behaviour::ClaimsReduced => claim(system::REDUCED),
            Behaviour::ClaimsFull => claim(system::FULL),
            // What is refused later must be possible now.
            Behaviour::OpensFilesOnPing if !self.files_open() => {
                fatal(endpoint, FatalKind::Internal, "test: the files do not open")
            }
            _ => {}
        }
    }

    fn lock_role(&self, role: LockRole) -> LockRole {
        match (self.behaviour, role) {
            // On Windows the lock looks at the limits that the process was started with.
            (Behaviour::CannotLock, _) => LockRole::VaultClient,
            (Behaviour::VaultCannotLock, _) => LockRole::Session,
            (_, role) => role,
        }
    }

    fn after_ready(&self, _endpoint: &WorkerEndpoint) {
        match self.behaviour {
            Behaviour::AbortAfterReady => std::process::abort(),
            Behaviour::GarbageAfterReady => {
                send_raw(&[0xff, 0xff, 0xff]);
                hang()
            }
            Behaviour::Unresponsive => hang(),
            _ => {}
        }
    }

    fn on_ping(&self) {
        match self.behaviour {
            Behaviour::ConnectsOnPing => self.connect(),
            Behaviour::OpensFilesOnPing => self.open_files(true),
            Behaviour::PanicOnPing => panic_now(),
            Behaviour::AbortOnPing => std::process::abort(),
            _ => {}
        }
    }

    async fn work(&self, folders: &[Folder]) {
        if self.behaviour == Behaviour::UsesFolders {
            std::process::exit(match use_folders(folders).await {
                Ok(()) => AS_IT_MUST_BE,
                Err(step) => step,
            });
        }
        std::future::pending().await
    }

    fn take(&self, command: MainCommand) -> Option<MainCommand> {
        if let Some(ssh) = &self.ssh {
            return ssh.take(command);
        }
        if matches!(command, MainCommand::BufferReleased { .. }) {
            self.came_back.set(true);
        }
        match (self.behaviour, command) {
            (Behaviour::Echoes, MainCommand::Stream { stream, .. }) => {
                tokio::spawn(echo(stream));
                None
            }
            (Behaviour::FloodsFrames, MainCommand::Stream { stream, .. }) => {
                self.held.borrow_mut().push(stream);
                None
            }
            (Behaviour::Echoes | Behaviour::FloodsFrames, MainCommand::StreamEnded { .. })
            | (
                Behaviour::Draws | Behaviour::FloodsFrames,
                MainCommand::BufferArrived { .. } | MainCommand::BufferReleased { .. },
            ) => None,
            (_, command) => Some(command),
        }
    }

    async fn draw(&self, endpoint: &mut AsyncWorkerEndpoint) -> Result<(), Error> {
        if let Some(ssh) = &self.ssh {
            return ssh.speak(endpoint).await;
        }
        match self.behaviour {
            Behaviour::AsksForAFile => {
                let request = FolderRequest {
                    id: 0,
                    folder: 0,
                    path: path(&["file"]),
                    what: FolderOp::Look,
                };
                endpoint.request_folder(request).await
            }
            Behaviour::FloodsFolderRequests => {
                let mut id = 0_u32;
                loop {
                    let request = FolderRequest {
                        id,
                        folder: 0,
                        path: path(&["file"]),
                        what: FolderOp::Look,
                    };
                    endpoint.request_folder(request).await?;
                    id = id.wrapping_add(1);
                }
            }
            Behaviour::FloodsFrames => self.flood(endpoint).await,
            Behaviour::Draws => {
                if !self.drawn.replace(true) {
                    let Ok(size) = BufferGeometry::new(64, 48, PixelFormat::Xrgb8888) else {
                        return Ok(());
                    };
                    return endpoint.resize(size).await;
                }
                if self.came_back.replace(false)
                    && let Some(rect) = DamageRect::new(1, 2, 3, 4)
                {
                    endpoint.add_damage(rect)?;
                }
                endpoint
                    .present(|mut frame| frame.pixels_mut().fill(0x5a))
                    .await
                    .map(drop)
            }
            _ => Ok(()),
        }
    }

    fn vault_after_handshake(&self, endpoint: &VaultEndpoint) {
        match self.behaviour {
            Behaviour::VaultClaimsFull => {
                let _ = endpoint.send(&FromVaultClient::Ready {
                    sandbox: system::FULL,
                });
                hang()
            }
            Behaviour::VaultCannotLock => spoil_the_lock(&self.own_file),
            Behaviour::VaultAbortBeforeLock => std::process::abort(),
            Behaviour::VaultOpensFiles if !self.files_open() => {
                std::process::exit(FAILED_OTHERWISE)
            }
            _ => {}
        }
    }

    fn vault_after_ready(&self, endpoint: &VaultEndpoint) {
        match self.behaviour {
            Behaviour::VaultAbortAfterReady => std::process::abort(),
            Behaviour::VaultAbortWithRequest => {
                take_request(endpoint);
                std::process::abort()
            }
            Behaviour::VaultConnects => {
                // After the request, so the main process has looked at the helper first (nothing can
                // be said of a process that is gone).
                take_request(endpoint);
                self.connect()
            }
            Behaviour::VaultOpensFiles => {
                take_request(endpoint);
                self.open_files(false)
            }
            Behaviour::VaultGarbage => {
                send_raw(&[0xff, 0xff, 0xff]);
                hang()
            }
            Behaviour::VaultReadyTwice => {
                let _ = endpoint.send(&FromVaultClient::Ready {
                    sandbox: system::FULL,
                });
                finish(endpoint)
            }
            Behaviour::VaultSilent => hang(),
            Behaviour::VaultAnswerFile => {
                let room = take_request(endpoint);
                if let Some(len) = room.fill(&self.given).ok().and_then(SecretLen::new) {
                    let _ = endpoint.send(&FromVaultClient::Done { len });
                }
                finish(endpoint)
            }
            Behaviour::VaultUnwrittenAnswer => {
                let _room = take_request(endpoint);
                if let Some(len) = SecretLen::new(MAX_ANSWER_BYTES) {
                    let _ = endpoint.send(&FromVaultClient::Done { len });
                }
                finish(endpoint)
            }
            Behaviour::VaultOversizedAnswer => {
                let _room = take_request(endpoint);
                send_raw(&done_with(MAX_ANSWER_BYTES + 1));
                finish(endpoint)
            }
            Behaviour::VaultHostileFailure => {
                take_request(endpoint);
                let message = BoundedString::truncating("denied\u{1b}[2J\u{202e}evil\nnext line");
                let _ = endpoint.send(&FromVaultClient::Failed {
                    failure: VaultFailure::Server {
                        kind: ServerProblem::PermissionDenied,
                        status: 403,
                        messages: ServerMessages {
                            messages: BoundedVec::new(vec![message]).unwrap_or_default(),
                            omitted: 0,
                        },
                    },
                });
                finish(endpoint)
            }
            Behaviour::VaultOpenUrlUnasked | Behaviour::VaultOpenUrlForeign => {
                take_request(endpoint);
                let url = if self.behaviour == Behaviour::VaultOpenUrlUnasked {
                    "https://idp.example/auth?state=s&redirect_uri=http%3A%2F%2F127.0.0.1%3A8250%2Foidc%2Fcallback"
                } else {
                    "https://phishing.example/login"
                };
                let _ = endpoint.send(&FromVaultClient::OpenUrl {
                    url: BoundedString::truncating(url),
                });
                finish(endpoint)
            }
            Behaviour::VaultNeedStreamEarly => {
                take_request(endpoint);
                let _ = endpoint.send(&FromVaultClient::NeedStream);
                finish(endpoint)
            }
            _ => {}
        }
    }
}

type VaultEndpoint = worker::vault_client::Endpoint;

/// `Done` with a length that [`SecretLen`] would not take: the length is the last thing in the
/// message, seven bits a byte, the low ones first.
fn done_with(len: usize) -> Vec<u8> {
    let Some(one) = SecretLen::new(1) else {
        return Vec::new();
    };
    let mut message = FromVaultClient::Done { len: one }
        .encode()
        .unwrap_or_default();
    message.pop();
    let mut left = len;
    while left >= 0x80 {
        message.push((left & 0x7f) as u8 | 0x80);
        left >>= 7;
    }
    message.push(left as u8);
    message
}

/// Ends when the main process did not send what it has to.
fn gone() -> ! {
    std::process::exit(i32::from(exit_code::FATAL))
}

/// Takes the request and the connection to the server, which it closes, and gives back the room for the
/// answer.
fn take_request(endpoint: &VaultEndpoint) -> AnswerRoom {
    let Ok((ToVaultClient::Request(request), handles)) = endpoint.recv_with_handles() else {
        gone()
    };
    let Ok(secrets) = request.receive_secrets(handles) else {
        gone()
    };
    let Ok((ToVaultClient::Stream { id, .. }, stream)) = endpoint.recv_with_handles() else {
        gone()
    };
    drop(stream);
    let _ = endpoint.send(&FromVaultClient::Took { id });
    secrets.answer
}

/// Reads the channel until it closes, then exits.
fn finish(endpoint: &VaultEndpoint) -> ! {
    while endpoint.recv_with_handles().is_ok() {}
    std::process::exit(0)
}

#[allow(clippy::panic, reason = "the test behaviour exists to panic")]
fn panic_now() -> ! {
    panic!("a test worker panicked on purpose")
}
