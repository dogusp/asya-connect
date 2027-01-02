//! The relay between made-up ends: the worker's pipes are tokio's `duplex`, which end as Windows'
//! do (a closed other end is read as the end and refuses a write), the server is one too, or a real
//! connection where it has to reset, or a script where it has to fail in its own way.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use proptest::prelude::*;
use tokio::io::{DuplexStream, ReadBuf, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::*;

/// What the pipes of a test hold: as much as Windows'.
const PIPE: usize = 64 * 1024;

/// A worker's two ends, and what it was told.
struct Worker {
    down: DuplexStream,
    up: DuplexStream,
    told: Arc<Mutex<Vec<StreamEnd>>>,
    relay: JoinHandle<()>,
}

impl Worker {
    fn told(&self) -> Vec<StreamEnd> {
        self.told.lock().unwrap().clone()
    }
}

/// Starts a relay for `server`.
fn start(server: impl AsyncRead + AsyncWrite + Send + Unpin + 'static) -> Worker {
    let (down, relays_down) = duplex(PIPE);
    let (up, relays_up) = duplex(PIPE);
    let told = Arc::new(Mutex::new(Vec::new()));
    let tell = Arc::clone(&told);
    let relay = tokio::spawn(Relay::between(server, relays_up, relays_down).run(
        move |why| async move {
            tell.lock().unwrap().push(why);
        },
    ));
    Worker {
        down,
        up,
        told,
        relay,
    }
}

/// Waits for `what`, and fails the test if it hangs.
async fn soon<F: Future>(what: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), what)
        .await
        .unwrap()
}

async fn read_all(from: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut all = Vec::new();
    soon(from.read_to_end(&mut all)).await.unwrap();
    all
}

/// Bytes that show when one is missing, doubled or in the wrong place.
fn pattern(count: usize) -> Vec<u8> {
    (0..count).map(|n| (n * 31 % 251) as u8).collect()
}

/// The two ends of a real connection.
async fn connection() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

// --- Half closes ---------------------------------------------------------------------------------

#[tokio::test]
async fn the_server_ends_its_side_first_and_still_hears_the_worker() {
    let (relays, mut server) = duplex(PIPE);
    let mut worker = start(relays);
    server.write_all(b"goodbye").await.unwrap();
    server.shutdown().await.unwrap();
    assert_eq!(read_all(&mut worker.down).await, b"goodbye");
    assert_eq!(worker.told(), [StreamEnd::Closed]);
    worker.up.write_all(b"one thing more").await.unwrap();
    worker.up.shutdown().await.unwrap();
    assert_eq!(read_all(&mut server).await, b"one thing more");
    soon(worker.relay).await.unwrap();
}

#[tokio::test]
async fn the_worker_ends_its_side_first_and_still_hears_the_server() {
    let (relays, mut server) = duplex(PIPE);
    let mut worker = start(relays);
    worker.up.write_all(b"the question").await.unwrap();
    worker.up.shutdown().await.unwrap();
    assert_eq!(read_all(&mut server).await, b"the question");
    assert!(worker.told().is_empty());
    server.write_all(b"the answer").await.unwrap();
    drop(server);
    assert_eq!(read_all(&mut worker.down).await, b"the answer");
    assert_eq!(worker.told(), [StreamEnd::Closed]);
    soon(worker.relay).await.unwrap();
}

// --- The worker lets go --------------------------------------------------------------------------

/// A worker that ends, or closes the connection, leaves nothing behind, though the server is silent
/// and would never notice; what it wrote last still arrives.
#[tokio::test]
async fn a_worker_that_is_gone_ends_the_connection_of_a_silent_server() {
    let (relays, mut server) = duplex(PIPE);
    let Worker {
        down,
        mut up,
        told,
        relay,
    } = start(relays);
    up.write_all(b"last words").await.unwrap();
    drop((down, up));
    soon(relay).await.unwrap();
    assert_eq!(read_all(&mut server).await, b"last words");
    assert!(server.write_all(b"x").await.is_err(), "still connected");
    assert!(told.lock().unwrap().is_empty());
}

/// The same while the relay is stuck in a write, as the worker had stopped reading.
#[tokio::test]
async fn a_worker_that_is_gone_ends_a_write_to_it() {
    let (relays, mut server) = duplex(PIPE);
    let worker = start(relays);
    let flood = tokio::spawn(async move {
        let block = vec![1; PIPE];
        while server.write_all(&block).await.is_ok() {}
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!worker.relay.is_finished());
    drop((worker.down, worker.up));
    soon(worker.relay).await.unwrap();
    soon(flood).await.unwrap();
}

/// A hostile worker closes only the end it reads: it can go on writing and gets nothing more.
#[tokio::test]
async fn a_worker_that_stops_reading_can_still_write() {
    let (relays, mut server) = duplex(PIPE);
    let Worker {
        down,
        mut up,
        relay,
        ..
    } = start(relays);
    drop(down);
    up.write_all(b"still here").await.unwrap();
    drop(up);
    assert_eq!(read_all(&mut server).await, b"still here");
    soon(relay).await.unwrap();
}

/// Bytes that come back on the pipe a worker only reads (on Windows its end has no right to write)
/// go nowhere, and end nothing.
#[tokio::test]
async fn what_comes_back_on_the_way_down_is_thrown_away() {
    let (relays, mut server) = duplex(PIPE);
    let mut worker = start(relays);
    let flood = vec![9; 4 * PIPE];
    soon(worker.down.write_all(&flood)).await.unwrap();
    server.write_all(b"still whole").await.unwrap();
    let mut heard = [0; 11];
    soon(worker.down.read_exact(&mut heard)).await.unwrap();
    assert_eq!(&heard, b"still whole");
    worker.up.write_all(b"the real way").await.unwrap();
    worker.up.shutdown().await.unwrap();
    assert_eq!(read_all(&mut server).await, b"the real way");
    worker.relay.abort();
}

/// Dropping a relay, started or not, closes all three ends.
#[tokio::test]
async fn a_relay_that_is_dropped_closes_everything() {
    let (relays, mut server) = duplex(PIPE);
    let (mut down, relays_down) = duplex(PIPE);
    let (mut up, relays_up) = duplex(PIPE);
    drop(Relay::between(relays, relays_up, relays_down));
    assert!(read_all(&mut server).await.is_empty());
    assert!(read_all(&mut down).await.is_empty());
    assert!(up.write_all(b"x").await.is_err());

    let (relays, mut server) = duplex(PIPE);
    let mut worker = start(relays);
    worker.relay.abort();
    assert!(soon(&mut worker.relay).await.unwrap_err().is_cancelled());
    assert!(read_all(&mut server).await.is_empty());
    assert!(read_all(&mut worker.down).await.is_empty());
}

// --- Errors --------------------------------------------------------------------------------------

#[tokio::test]
async fn a_reset_is_told_as_one() {
    let (relays, server) = connection().await;
    let mut worker = start(relays);
    server.set_zero_linger().unwrap();
    drop(server);
    assert!(read_all(&mut worker.down).await.is_empty());
    assert_eq!(worker.told(), [StreamEnd::Reset]);
    soon(worker.relay).await.unwrap();
    assert!(worker.up.write_all(b"x").await.is_err());
}

/// The reason is sent before the worker can see the end, however long the sending takes.
#[tokio::test]
async fn the_end_waits_until_the_reason_was_sent() {
    let (relays, server) = duplex(PIPE);
    let (mut down, relays_down) = duplex(PIPE);
    let (_up, relays_up) = duplex(PIPE);
    let (send, sent) = tokio::sync::oneshot::channel::<()>();
    let asked = Arc::new(AtomicBool::new(false));
    let was_asked = Arc::clone(&asked);
    let relay = tokio::spawn(Relay::between(relays, relays_up, relays_down).run(
        move |why| async move {
            assert_eq!(why, StreamEnd::Closed);
            was_asked.store(true, Ordering::SeqCst);
            let _ = sent.await;
        },
    ));
    drop(server);
    let mut byte = [0; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), down.read(&mut byte))
            .await
            .is_err(),
        "the end was seen before the reason was sent"
    );
    assert!(asked.load(Ordering::SeqCst));
    send.send(()).unwrap();
    assert_eq!(soon(down.read(&mut byte)).await.unwrap(), 0);
    relay.abort();
}

/// What a server does next, by script.
enum Step {
    Give(&'static [u8]),
    Fail(io::ErrorKind),
}

/// A server whose reads follow a script and then wait for ever, and whose writes fail with one
/// kind of error once `writes` bytes were taken.
struct Scripted {
    reads: VecDeque<Step>,
    writes: usize,
    refusal: io::ErrorKind,
}

impl AsyncRead for Scripted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.reads.pop_front() {
            Some(Step::Give(bytes)) => {
                room.put_slice(bytes);
                Poll::Ready(Ok(()))
            }
            Some(Step::Fail(kind)) => Poll::Ready(Err(kind.into())),
            None => Poll::Pending,
        }
    }
}

impl AsyncWrite for Scripted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.writes == 0 {
            return Poll::Ready(Err(self.refusal.into()));
        }
        let taken = bytes.len().min(self.writes);
        self.writes -= taken;
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A server that went silent: the system gives the connection up, and the worker is told that, after
/// what had come before.
#[tokio::test]
async fn silence_and_other_errors_are_told_as_what_they_are() {
    for (kind, why) in [
        (io::ErrorKind::TimedOut, StreamEnd::TimedOut),
        (io::ErrorKind::ConnectionReset, StreamEnd::Reset),
        (io::ErrorKind::HostUnreachable, StreamEnd::Other),
    ] {
        let mut worker = start(Scripted {
            reads: VecDeque::from([Step::Give(b"before"), Step::Fail(kind)]),
            writes: usize::MAX,
            refusal: io::ErrorKind::Other,
        });
        assert_eq!(read_all(&mut worker.down).await, b"before");
        assert_eq!(worker.told(), [why]);
        soon(worker.relay).await.unwrap();
    }
}

/// A connection that breaks while the worker writes: it is told why once and its next write fails.
/// A server that says nothing more does not hold up the end.
#[tokio::test(start_paused = true)]
async fn a_write_that_fails_ends_the_connection() {
    let mut worker = start(Scripted {
        reads: VecDeque::new(),
        writes: 3,
        refusal: io::ErrorKind::TimedOut,
    });
    worker.up.write_all(b"abcdef").await.unwrap();
    assert!(read_all(&mut worker.down).await.is_empty());
    assert_eq!(worker.told(), [StreamEnd::TimedOut]);
    assert!(worker.up.write_all(b"x").await.is_err());
    soon(worker.relay).await.unwrap();
}

// --- Slow readers --------------------------------------------------------------------------------

/// A server that sends without end, counting what is read from it, and takes nothing, ever.
struct Endless(Arc<AtomicUsize>);

impl AsyncRead for Endless {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = room.remaining();
        room.put_bytes(7, count);
        self.0.fetch_add(count, Ordering::SeqCst);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Endless {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A worker that never reads stops the reading from the server once the pipe and one block are
/// full; a server that never reads stops the worker the same way.
#[tokio::test]
async fn who_does_not_read_is_not_read_for() {
    let taken = Arc::new(AtomicUsize::new(0));
    let mut worker = start(Endless(Arc::clone(&taken)));
    let mut written = 0;
    let block = [1; 4096];
    while let Ok(result) =
        tokio::time::timeout(Duration::from_millis(200), worker.up.write(&block)).await
    {
        written += result.unwrap();
        assert!(written <= PIPE + BLOCK_BYTES, "{written} bytes wait");
    }
    assert!(written >= PIPE, "only {written} bytes wait");
    assert_eq!(taken.load(Ordering::SeqCst), PIPE + BLOCK_BYTES);
    // As soon as the worker reads, it goes on.
    let mut room = vec![0; 3 * PIPE];
    soon(worker.down.read_exact(&mut room)).await.unwrap();
    assert!(room.iter().all(|byte| *byte == 7));
    worker.relay.abort();
}

/// A server that sends without a pause does not keep the worker's bytes waiting.
#[tokio::test]
async fn a_flood_one_way_leaves_the_other_way_open() {
    let (relays, server) = duplex(PIPE);
    let Worker {
        mut down,
        mut up,
        relay,
        ..
    } = start(relays);
    let (mut from_worker, mut to_worker) = split(server);
    let flood = tokio::spawn(async move {
        let block = vec![7; PIPE];
        while to_worker.write_all(&block).await.is_ok() {}
    });
    let drain = tokio::spawn(async move {
        let mut block = vec![0; PIPE];
        while down.read(&mut block).await.is_ok_and(|count| count > 0) {}
    });
    up.write_all(b"stop").await.unwrap();
    let mut heard = [0; 4];
    soon(from_worker.read_exact(&mut heard)).await.unwrap();
    assert_eq!(&heard, b"stop");
    drain.abort();
    relay.abort();
    flood.abort();
}

// --- Every byte, in order ------------------------------------------------------------------------

/// Writes [`pattern`] in pieces, then ends.
async fn write_pieces(mut to: impl AsyncWrite + Unpin, pieces: Vec<usize>) {
    let all = pattern(pieces.iter().sum());
    let mut rest = all.as_slice();
    for piece in pieces {
        let (now, later) = rest.split_at(piece);
        to.write_all(now).await.unwrap();
        rest = later;
    }
    to.shutdown().await.unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Whatever the sizes of the writes, both directions carry every byte once and in order, at the
    /// same time.
    #[test]
    fn every_byte_arrives_once_and_in_order(
        down in proptest::collection::vec(0_usize..200_000, 0..6),
        up in proptest::collection::vec(0_usize..200_000, 0..6),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let expected = (pattern(down.iter().sum()), pattern(up.iter().sum()));
        let arrived = runtime.block_on(async {
            let (relays, server) = duplex(PIPE);
            let (mut from_worker, to_worker) = split(server);
            let Worker { down: mut reads, up: writes, relay, .. } = start(relays);
            let ((), (), got_down, got_up) = tokio::join!(
                write_pieces(to_worker, down),
                write_pieces(writes, up),
                read_all(&mut reads),
                read_all(&mut from_worker),
            );
            soon(relay).await.unwrap();
            (got_down, got_up)
        });
        prop_assert!(arrived == expected);
    }
}
