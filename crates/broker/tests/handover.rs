//! End to end: the broker looks up `localhost` and opens a connection, the main process hands it to
//! a real worker process through `asya_connect_ipc`, and the worker and the server talk through it.
//!
//! This binary plays every part: it starts itself again as the worker, the way the worker
//! executable is started (on Linux and macOS the channel is descriptor 3, on Windows an inherited
//! handle whose number is on the command line), and on Linux as the resolver helper (`common`). No
//! other process is started while the worker's is: the only other thread is the runner's watchdog,
//! which starts none, and the resolver helpers have all ended before.
//!
//! On Linux and macOS the worker also checks that it inherited nothing but its channel: the broker's
//! socket, open in the parent when the worker was started, must not have leaked into it.

#![allow(clippy::print_stderr, reason = "a harness-less test reports on stderr")]

mod common;
#[cfg_attr(target_os = "linux", path = "handover/linux.rs")]
#[cfg_attr(target_os = "macos", path = "handover/macos.rs")]
#[cfg_attr(windows, path = "handover/windows.rs")]
mod system;
#[cfg(unix)]
#[path = "handover/unix.rs"]
mod unix;

use std::future::Future;
use std::process::{Child, Command, ExitCode};
use std::time::Duration;

use asya_connect_broker::{Broker, BrokerConfig, SessionId, Target, hand_over};
use asya_connect_ipc::{
    AsyncMainEndpoint, Channel, Error, MainCommand, SocketId, StreamEnd, WorkerEndpoint,
    WorkerEvent,
};
use common::{TestResult, block_on, open_handles};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

const QUESTION: &[u8] = b"written by the server";
const ANSWER: &[u8] = b"written by the worker";
const ID: SocketId = SocketId(7);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(at) = args.iter().position(|a| a == "--child") {
        return match child(&args[at + 1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("worker: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(code) = common::system::play_a_role(&args) {
        return code;
    }
    // Held to the end of this process.
    let _places = match system::prepare() {
        Ok(places) => places,
        Err(e) => {
            eprintln!("handover: {e}");
            return ExitCode::FAILURE;
        }
    };
    common::main(
        "handover",
        &[
            (
                "a_connection_reaches_a_worker_process",
                a_connection_reaches_a_worker_process,
            ),
            (
                "a_worker_process_that_dies_ends_its_connection",
                a_worker_process_that_dies_ends_its_connection,
            ),
        ],
    )
}

/// A started worker, killed and reaped if the test ends early.
struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Waits for `what`; a hang is an error.
async fn soon<F: Future>(what: F) -> Result<F::Output, &'static str> {
    tokio::time::timeout(Duration::from_secs(20), what)
        .await
        .map_err(|_| "it hangs")
}

/// A relay's reason for an end, and how it learns that it was sent.
type End = (StreamEnd, oneshot::Sender<()>);

/// A worker that has a connection: everything up to its `Took`.
struct Session {
    worker: Worker,
    main: AsyncMainEndpoint,
    server: TcpStream,
    ends: mpsc::Receiver<End>,
}

/// Opens a connection by name, starts a worker while it is open, and hands it over.
async fn session() -> Result<Session, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let broker = Broker::new(BrokerConfig::default(), common::resolver()?)?;
    let target = Target::parse("localhost", listener.local_addr()?.port())?;
    let connection = broker.open(SessionId(42), &target).await?;
    if connection.peer() != listener.local_addr()? {
        return Err(format!("connected to {}", connection.peer()).into());
    }
    system::wait_for_helpers()?;

    let (mut channel, workers_end) = Channel::pair()?;
    let mut command = Command::new(std::env::current_exe()?);
    command.arg("--child");
    let worker = Worker(system::spawn(command, workers_end)?);
    channel.bind_peer(system::peer(&worker.0)?)?;
    let mut main = AsyncMainEndpoint::handshake(channel, Duration::from_secs(10)).await?;
    match soon(main.recv()).await?? {
        WorkerEvent::Ready(_) => {}
        other => return Err(format!("expected Ready, got {other:?}").into()),
    }

    let (server, _) = listener.accept().await?;
    let handover = hand_over(connection.into_socket())?;
    main.send_stream(ID, handover.kind, handover.handles)?;
    let (say, ends) = mpsc::channel(1);
    if let Some(relay) = handover.relay {
        tokio::spawn(relay.run(move |why| async move {
            let (said, was_said) = oneshot::channel();
            if say.send((why, said)).await.is_ok() {
                let _ = was_said.await;
            }
        }));
    }
    match soon(main.recv()).await?? {
        WorkerEvent::Took { id: ID } => {}
        other => return Err(format!("expected Took, got {other:?}").into()),
    }
    Ok(Session {
        worker,
        main,
        server,
        ends,
    })
}

/// How long what was open may take to be closed: `asya_connect_ipc` closes its copies of what it handed
/// over on a thread of its own, and on Windows the system closes a pipe after its last operation.
const CLOSING: Duration = Duration::from_secs(5);

/// Runs `scenario` and checks that it left no descriptor open here.
fn without_leaks<F>(scenario: impl FnOnce() -> F) -> TestResult
where
    F: Future<Output = TestResult>,
{
    // The first runtime with I/O sets up what Tokio keeps for the whole process (its signal
    // driver's Unix stream pair, whenever the `signal` feature is compiled in, as it is in any
    // build together with Asya Connect's interface): counted before, so that only what the broker
    // and the handover leave behind is measured.
    block_on(async {})?;
    let before = open_handles()?;
    block_on(scenario())??;
    let until = std::time::Instant::now() + CLOSING;
    let mut after = open_handles()?;
    while after != before && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
        after = open_handles()?;
    }
    if after != before {
        return Err(format!("descriptors leaked: {before:?} before, {after:?} after").into());
    }
    Ok(())
}

/// The server asks and ends its side, the worker reads to that end, answers and ends its own.
fn a_connection_reaches_a_worker_process() -> TestResult {
    without_leaks(|| async {
        let Session {
            mut worker,
            mut main,
            mut server,
            mut ends,
        } = session().await?;
        server.write_all(QUESTION).await?;
        server.shutdown().await?;
        // Where a relay has the socket, it says why the server's side ended before the worker sees
        // it; elsewhere nobody says anything, as the sender is gone.
        if let Some((why, said)) = soon(ends.recv()).await? {
            main.stream_ended(ID, why)?;
            let _ = said.send(());
        }
        let mut answer = Vec::new();
        soon(server.read_to_end(&mut answer)).await??;
        if answer != [QUESTION, ANSWER].concat() {
            return Err(format!("received {:?}", String::from_utf8_lossy(&answer)).into());
        }
        main.shutdown()?;
        if !matches!(soon(main.recv()).await?, Err(Error::Closed)) {
            return Err("the channel did not close when the worker exited".into());
        }
        let status = worker.0.wait()?;
        if !status.success() {
            return Err(format!("the worker exited with {status}").into());
        }
        Ok(())
    })
}

/// A worker that is killed while the server is silent: the main process holds nothing that would
/// keep the connection open, so the server sees its end.
fn a_worker_process_that_dies_ends_its_connection() -> TestResult {
    without_leaks(|| async {
        let Session {
            mut worker,
            main,
            mut server,
            ends,
        } = session().await?;
        worker.0.kill()?;
        worker.0.wait()?;
        let mut heard = Vec::new();
        match soon(server.read_to_end(&mut heard)).await? {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => return Err(format!("the server got {other:?}").into()),
        }
        drop((main, ends));
        Ok(())
    })
}

// --- The worker role -------------------------------------------------------------------------

fn child(args: &[String]) -> TestResult {
    system::check_nothing_else_was_inherited()?;
    let channel = Channel::take(system::channel_start(args)?)?;
    let worker = WorkerEndpoint::handshake(channel)?;
    // What this system's worker would say; this one is not confined, and the main side only checks
    // that it is this system's report.
    worker.ready(system::REPORT)?;
    block_on(async {
        let mut worker = worker.into_async()?;
        let MainCommand::Stream {
            id: ID, mut stream, ..
        } = worker.recv().await?
        else {
            return Err("expected the connection".into());
        };
        let talk = async {
            let mut question = Vec::new();
            stream.read_to_end(&mut question).await?;
            stream.write_all(&question).await?;
            stream.write_all(ANSWER).await?;
            stream.shutdown().await
        };
        // The endpoint is read all the while, as a real worker does.
        let mut talk = std::pin::pin!(talk);
        let mut talking = true;
        loop {
            tokio::select! {
                done = &mut talk, if talking => {
                    done?;
                    talking = false;
                }
                command = worker.recv() => match command? {
                    MainCommand::StreamEnded { id: ID, why: StreamEnd::Closed } => {}
                    MainCommand::Shutdown => {
                        // The server can have read the end before this side knows it was sent.
                        if talking {
                            talk.await?;
                        }
                        return Ok(());
                    }
                    other => return Err(format!("unexpected {other:?}").into()),
                },
            }
        }
    })?
}
