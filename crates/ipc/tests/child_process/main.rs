//! The channel across a real process boundary: this binary runs as the main process and starts
//! itself again as a worker, handing it one end of a channel the way the worker executable is
//! started: on descriptor 3 (Linux, macOS), or as an inherited handle whose number is on the
//! command line (Windows).
//!
//! It has its own `main` (no libtest harness) so that the child role is not a test of its own, and
//! so that no other thread spawns a process while it prepares the handles for the child (the only
//! other threads are a watchdog that sleeps and those on which the crate closes a socket). The main
//! side runs on a current-thread Tokio runtime, so on Linux and macOS the number of open
//! descriptors is exact, which the leak checks rely on. On Windows nothing is counted, and the run
//! says so: the system's own threads open and close handles at any time. What is shown there
//! instead is that no handle gets in and that one that was not sent is taken back
//! (`channel/windows.rs`).
//!
//! What a system does in its own way, its malformed packets too, is in `linux.rs`, `macos.rs` and
//! `windows.rs`.
//!
//! Arguments follow libtest where they matter: words that are not flags filter the scenarios by
//! substring, `--skip <word>` leaves matching ones out, `--exact` matches whole names, `--list`
//! lists them on stdout, `--ignored` runs none (there are no ignored scenarios).

#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a harness-less test reports like libtest: results on stderr, --list on stdout"
)]

use std::process::{Child, Command, ExitCode};
use std::time::{Duration, Instant};

use asya_connect_ipc::{
    AsyncMainEndpoint, BorrowedRaw, BoundedVec, BufferGeometry, BufferId, Channel, DamageRect,
    Error, Extra, FromWorker, MainCommand, PROTOCOL_VERSION, PixelFormat, ProtocolBytes,
    ReceivedExtra, SandboxReport, SecretMemory, SocketId, StreamKind, WorkerEndpoint, WorkerEvent,
};
use tokio::io::AsyncWriteExt;

#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod sys;
#[cfg(unix)]
mod unix;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// What a hostile worker sends, and the check that its refusal is the right one.
struct Hostile {
    name: &'static str,
    send: How,
    refused: fn(&Error) -> bool,
}

/// How it is sent.
enum How {
    /// As a well-formed packet with these bytes.
    Packet(fn() -> Result<Vec<u8>, Error>),
    /// Past every check of the crate, straight into the channel.
    Raw(fn(BorrowedRaw<'_>) -> TestResult),
}

/// A named scenario of the main process's side.
type Scenario = (&'static str, fn() -> TestResult);

const SCENARIOS: &[Scenario] = &[
    ("a_worker_process_round_trip", a_worker_process_round_trip),
    (
        "hostile_worker_processes_are_refused_without_leaks",
        hostile_worker_processes_are_refused_without_leaks,
    ),
];

const WIDTH: u32 = 64;
const HEIGHT: u32 = 32;
const DEADLINE: Duration = Duration::from_secs(30);

const REPORT: SandboxReport = sys::REPORT;

/// What is well formed for the channel and wrong as a message; the same on every system.
const HOSTILE: &[Hostile] = &[
    Hostile {
        name: "garbage",
        send: How::Packet(|| Ok(vec![0xff; 32])),
        refused: |e| matches!(e, Error::Decode(_)),
    },
    Hostile {
        name: "a byte too many",
        send: How::Packet(|| {
            let mut bytes = FromWorker::Took { id: SocketId(1) }.encode()?;
            bytes.push(0);
            Ok(bytes)
        }),
        refused: |e| matches!(e, Error::TrailingBytes { extra: 1 }),
    },
    Hostile {
        name: "a second hello",
        send: How::Packet(|| {
            FromWorker::HelloAck {
                version: PROTOCOL_VERSION,
            }
            .encode()
        }),
        refused: |e| matches!(e, Error::Unexpected { .. }),
    },
    Hostile {
        name: "a second ready",
        send: How::Packet(|| FromWorker::Ready { sandbox: REPORT }.encode()),
        refused: |e| matches!(e, Error::Unexpected { .. }),
    },
    Hostile {
        name: "a frame for no buffer",
        send: How::Packet(|| {
            let (Some(buffer), Some(rect)) = (BufferId::new(0), DamageRect::new(0, 0, 1, 1)) else {
                return Err(Error::Closed);
            };
            let rects = BoundedVec::new(vec![rect])?;
            FromWorker::Damage { buffer, rects }.encode()
        }),
        refused: |e| matches!(e, Error::Frame(_)),
    },
    Hostile {
        name: "a connection that was never handed over",
        send: How::Packet(|| FromWorker::Took { id: SocketId(1) }.encode()),
        refused: |e| matches!(e, Error::Unexpected { .. }),
    },
    Hostile {
        name: "a secret that was never sent",
        send: How::Packet(|| FromWorker::TookSecret.encode()),
        refused: |e| matches!(e, Error::Unexpected { .. }),
    },
    Hostile {
        name: "a protocol's message over its bound",
        send: How::Packet(|| {
            // Variant 8, then a length of 60 KiB and one, and nothing of it.
            Ok(vec![8, 0x81, 0xe0, 0x03])
        }),
        refused: |e| matches!(e, Error::Decode(_)),
    },
];

/// libtest's options that take a value.
const VALUED: &[&str] = &[
    "--skip",
    "--test-threads",
    "--format",
    "--color",
    "--logfile",
    "--shuffle-seed",
    "-Z",
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(at) = args.iter().position(|a| a == "--child") {
        return child(&args[at + 1..]);
    }
    // See `unix.rs`; held to the end of this process.
    let _places = match sys::hold_the_channel_s_place() {
        Ok(places) => places,
        Err(e) => {
            eprintln!("child_process: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut filters = Vec::new();
    let mut skips = Vec::new();
    let (mut list, mut exact, mut ignored_only) = (false, false, false);
    let mut words = args.iter();
    while let Some(arg) = words.next() {
        match arg.as_str() {
            "--list" => list = true,
            "--exact" => exact = true,
            "--ignored" => ignored_only = true,
            "--skip" => skips.extend(words.next().cloned()),
            flag if flag.starts_with("--skip=") => {
                skips.extend(flag.split_once('=').map(|(_, word)| word.to_owned()));
            }
            flag if VALUED.contains(&flag) => {
                words.next();
            }
            flag if flag.starts_with('-') => {}
            word => filters.push(word.to_owned()),
        }
    }
    if let Ok(None) = sys::open_handles() {
        eprintln!("child_process: handles left open are not looked for on this system");
    }
    let matches = |name: &str, word: &str| {
        if exact {
            name == word
        } else {
            name.contains(word)
        }
    };
    let selected: Vec<&Scenario> = SCENARIOS
        .iter()
        .filter(|_| !ignored_only)
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| matches(name, f)))
        .filter(|(name, _)| !skips.iter().any(|s| matches(name, s)))
        .collect();
    if list {
        for (name, _) in &selected {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    // A hung peer must fail the run, not stall it.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(120));
        eprintln!("child_process: timed out after 120 s");
        std::process::exit(1);
    });
    let mut failed = 0;
    for (name, scenario) in &selected {
        match scenario() {
            Ok(()) => eprintln!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                eprintln!("test {name} ... FAILED: {e}");
            }
        }
    }
    eprintln!(
        "child_process: {} passed, {failed} failed",
        selected.len() - failed
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// A started worker, killed and reaped if the scenario ends early.
struct Worker(Child);

impl Worker {
    fn start(scenario: &str) -> Result<(Worker, Channel), Box<dyn std::error::Error>> {
        let (mut main, end) = Channel::pair()?;
        let mut command = Command::new(std::env::current_exe()?);
        command.args(["--child", scenario]);
        // The parent keeps no copy of the worker's end, so the worker's exit closes the channel.
        let worker = Worker(sys::spawn(command, end)?);
        main.bind_peer(sys::peer(&worker.0)?)?;
        Ok((worker, main))
    }

    fn wait_success(mut self) -> TestResult {
        let status = self.0.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("worker exited with {status}").into())
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, std::io::Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn ensure(condition: bool, what: &str) -> TestResult {
    if condition { Ok(()) } else { Err(what.into()) }
}

/// Checks that as many handles are open as `before`. Some are closed on another thread, so it may
/// take a moment.
fn nothing_left_open(before: Option<usize>, what: &str) -> TestResult {
    let Some(before) = before else {
        return Ok(());
    };
    let by = Instant::now() + Duration::from_secs(10);
    loop {
        let now = sys::open_handles()?;
        if now == Some(before) {
            return Ok(());
        }
        if Instant::now() >= by {
            return Err(format!("{what}: {before} handles were open, now {now:?}").into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn pattern(index: usize) -> u8 {
    (index % 251) as u8
}

/// The main process's side of a well-behaved session.
fn a_worker_process_round_trip() -> TestResult {
    runtime()?.block_on(async {
        let before = sys::open_handles()?;
        {
            let (worker, channel) = Worker::start("round_trip")?;
            let mut main = AsyncMainEndpoint::handshake(channel, DEADLINE).await?;
            match main.recv().await? {
                WorkerEvent::Ready(report) => {
                    ensure(report == REPORT, "sandbox report changed in transit")?
                }
                other => return Err(format!("expected Ready, got {other:?}").into()),
            }
            main.ping(0xfeed)?;
            ensure(
                matches!(main.recv().await?, WorkerEvent::Pong { nonce: 0xfeed }),
                "pong",
            )?;
            let WorkerEvent::NeedBuffers(order) = main.recv().await? else {
                return Err("expected a request for buffers".into());
            };
            ensure(
                order.geometry() == BufferGeometry::new(WIDTH, HEIGHT, PixelFormat::Xrgb8888)?,
                "geometry changed in transit",
            )?;
            main.give_buffers(order.make()?)?;
            let WorkerEvent::Frame(frame) = main.recv().await? else {
                return Err("expected a frame".into());
            };
            let geometry = frame.buffer().geometry();
            ensure(
                frame.rects() == [geometry.full_rect()],
                "first frame is the screen",
            )?;
            let mut pixels = vec![0u8; geometry.byte_len()];
            frame
                .buffer()
                .copy_rect(&geometry.full_rect(), &mut pixels)?;
            ensure(
                pixels.iter().enumerate().all(|(i, &b)| b == pattern(i)),
                "pixels differ from what the worker wrote",
            )?;
            main.release(frame)?;

            // The broker's part: a connection, handed over; the worker writes to it.
            let (stream, server) = sys::connection().await?;
            main.send_stream(SocketId(1), StreamKind::Server, stream)?;
            ensure(
                matches!(main.recv().await?, WorkerEvent::Took { id: SocketId(1) }),
                "the worker took the connection",
            )?;
            ensure(
                server.read_all().await? == GREETING,
                "the connection's data",
            )?;

            // A message of a session's protocol with a secret beside it, and its answer.
            let secret = Extra::Secret(SecretMemory::holding(SECRET)?);
            main.send_protocol(ProtocolBytes::copy_from(QUESTION)?, secret)?;
            ensure(
                matches!(
                    main.recv().await?,
                    WorkerEvent::Protocol { message } if message.as_slice() == QUESTION
                ),
                "the worker read the secret and answered",
            )?;

            main.shutdown()?;
            ensure(
                matches!(main.recv().await, Err(Error::Closed)),
                "channel closes on exit",
            )?;
            worker.wait_success()?;
        }
        nothing_left_open(before, "after a whole session")
    })
}

/// What the worker writes to its connection.
const GREETING: &[u8] = b"through the broker's connection";

/// A protocol's message, and the secret beside it.
const QUESTION: &[u8] = b"sign in";
const SECRET: &[u8] = b"correct horse battery staple";

/// The main process's side of sessions whose workers each break one rule.
fn hostile_worker_processes_are_refused_without_leaks() -> TestResult {
    runtime()?.block_on(async {
        let before = sys::open_handles()?;
        for hostile in HOSTILE.iter().chain(sys::HOSTILE) {
            let what = hostile.name;
            // What the session before closes on another thread would disturb the count below.
            nothing_left_open(before, "before the next hostile session")?;
            let (worker, channel) = Worker::start(what)?;
            let mut main = AsyncMainEndpoint::handshake(channel, DEADLINE).await?;
            ensure(matches!(main.recv().await?, WorkerEvent::Ready(_)), "ready")?;
            let baseline = sys::open_handles()?;
            match main.recv().await {
                Err(e) if (hostile.refused)(&e) => {}
                Err(e) => return Err(format!("{what}: wrong error {e:?}").into()),
                Ok(event) => return Err(format!("{what}: accepted {event:?}").into()),
            }
            // Not a moment later: what it sent must not be open here at all.
            ensure(
                sys::open_handles()? == baseline,
                &format!("{what}: something it sent is open"),
            )?;
            worker.wait_success()?;
        }
        nothing_left_open(before, "after the hostile sessions")
    })
}

// --- The worker role -------------------------------------------------------------------------

fn child(args: &[String]) -> ExitCode {
    let result = (|| -> TestResult {
        let scenario = args.first().ok_or("no scenario")?;
        let channel = Channel::take(sys::channel_start(args)?)?;
        ensure(
            matches!(
                Channel::take(sys::channel_start(args)?),
                Err(Error::AlreadyTaken)
            ),
            "the channel was taken twice",
        )?;
        if scenario == "round_trip" {
            return worker_round_trip(channel);
        }
        let hostile = HOSTILE
            .iter()
            .chain(sys::HOSTILE)
            .find(|hostile| hostile.name == scenario)
            .ok_or("unknown scenario")?;
        worker_hostile(channel, hostile)
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("worker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn worker_round_trip(channel: Channel) -> TestResult {
    // The start of a worker: handshake and report without a runtime, then one.
    let worker = WorkerEndpoint::handshake(channel)?;
    worker.ready(REPORT)?;
    runtime()?.block_on(async {
        let mut worker = worker.into_async()?;
        let MainCommand::Ping { nonce } = worker.recv().await? else {
            return Err("expected Ping".into());
        };
        worker.pong(nonce).await?;
        worker
            .resize(BufferGeometry::new(WIDTH, HEIGHT, PixelFormat::Xrgb8888)?)
            .await?;
        for _ in 0..2 {
            ensure(
                matches!(worker.recv().await?, MainCommand::BufferArrived { .. }),
                "expected a buffer",
            )?;
        }
        let sent = worker
            .present(|mut target| {
                for (i, byte) in target.pixels_mut().iter_mut().enumerate() {
                    *byte = pattern(i);
                }
            })
            .await?;
        ensure(sent, "the first frame was not sent")?;
        ensure(
            matches!(worker.recv().await?, MainCommand::BufferReleased { .. }),
            "expected BufferReleased",
        )?;
        let MainCommand::Stream {
            id: SocketId(1),
            kind: StreamKind::Server,
            mut stream,
        } = worker.recv().await?
        else {
            return Err("expected Stream".into());
        };
        stream.write_all(GREETING).await?;
        stream.shutdown().await?;
        let MainCommand::Protocol {
            message,
            extra: ReceivedExtra::Secret(secret),
        } = worker.recv().await?
        else {
            return Err("expected a protocol message with a secret".into());
        };
        ensure(
            secret.read_and_wipe()?.as_slice() == SECRET,
            "the secret is the one that was sent",
        )?;
        worker.protocol(message).await?;
        // The stream stays open until the main process has read everything and says so.
        ensure(
            matches!(worker.recv().await?, MainCommand::Shutdown),
            "expected Shutdown",
        )
    })
}

fn worker_hostile(channel: Channel, hostile: &Hostile) -> TestResult {
    // Sends any bytes as a packet, past the message types.
    let words = channel.last_words()?;
    let worker = WorkerEndpoint::handshake(channel)?;
    worker.ready(REPORT)?;
    match hostile.send {
        How::Packet(bytes) => ensure(words.say(&bytes()?), "the packet was not sent"),
        How::Raw(send) => send(worker.raw_handle()),
    }
}
