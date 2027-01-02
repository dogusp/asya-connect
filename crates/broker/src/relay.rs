//! Copies between a server's socket, which this process keeps, and the two pipes of the worker that
//! uses the connection (docs/PORT.md 3.1). Only Windows needs it, as a worker there may not hold a
//! socket: its firewall looks at who made the socket, not at who uses it. It works on anything that
//! can be read and written, so every system tests it.
//!
//! ```text
//! server <--> socket <--> relay --> "down" --> worker
//!                               <--  "up"  <--
//! ```
//!
//! - **It never looks at a byte.** It counts them and passes them on.
//! - **Each way ends by itself**, as TCP's do (RFC 9293 section 3.6). When the server ends its side,
//!   the worker reads the end of "down" and can go on writing. When the worker closes "up", the
//!   server gets what was still in it and then the end (`shutdown`), and can go on writing.
//! - **A slow reader slows the writer down.** One block of [`BLOCK_BYTES`] is read, and the next only
//!   after the pipe or the socket took it. Windows' pipe takes a block by copying it aside, so at
//!   most three blocks wait in each direction: one here, one there, and the pipe's own buffer.
//! - **Why it ended is said before it is seen.** A pipe only ends; it cannot say that the server
//!   reset the connection. So the reason goes to the worker first, as a message, and the pipe is
//!   closed once that was sent.
//! - **When the worker lets go of the connection**, or ends, nobody reads "down" any more. The
//!   relay sees that at once, stops reading from the server, still delivers what the worker wrote
//!   before, and closes the socket, as a kernel does for a program that closed it.
//! - **A server that takes nothing holds nobody up for ever.** One whose window is closed, and which
//!   still answers the probes, never fails by itself (RFC 9293 section 3.8.6.1). While the worker uses
//!   the connection that is its business. Once one side is over, the server must go on taking what is
//!   left ([`GONE_WORKER`], [`GONE_SERVER`]), or the connection is closed.
//! - **Nobody is without an owner.** [`Relays`] holds those of one session, so many and no more, and
//!   ends them with it.

use std::future::Future;
use std::io;
use std::pin::pin;
use std::time::Duration;

use asya_connect_ipc::StreamEnd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::sys;
use crate::way::Way;

/// How much is copied at once.
pub(crate) const BLOCK_BYTES: usize = 64 * 1024;

/// How long a connection that broke while writing may go on being silent until it is given up. What
/// the server sent before is there already, and so is the error that a read gets after it.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// How long a server may go without taking a single byte of what a worker wrote before it let go of the
/// connection. Nobody waits for it any more, so this is only the grace of the last bytes.
const GONE_WORKER: Duration = Duration::from_secs(10);

/// The same while the worker still has the connection and the server ended its own side: as long as a
/// peer may leave data unanswered ([`KeepAlive::user_timeout`](crate::KeepAlive::user_timeout)).
const GONE_SERVER: Duration = Duration::from_secs(120);

/// The most connections one session may have at once that this process carries: those of a server that
/// need a relay (Windows), and the ways (every system).
///
/// Only a browser behind a tunnel opens many at once, and Chromium opens at most 256 to all servers
/// together. So there is room for these, for 32 of programs with windows (X11) or 32 ways through a
/// jump host, for the server itself, and some to spare (docs/SSH.md 10.1). Each costs up to 256 KiB when
/// both its ends are slow (a block and a pipe each way), so a session that was taken over can make this
/// process keep 80 MiB, and its server no more sockets than these.
pub const MAX_RELAYS: usize = 320;

/// A session has [`MAX_RELAYS`] connections already. The new one is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the session has {} connections open already", MAX_RELAYS)]
pub struct TooManyRelays;

/// The relays and ways of one session, or the relays of one helper. Dropping it ends them all at once.
#[derive(Debug, Default)]
pub struct Relays {
    running: JoinSet<()>,
}

impl Relays {
    /// Starts a relay ([`Relay::run`]), on this runtime.
    ///
    /// # Errors
    ///
    /// [`TooManyRelays`]; the connection is closed then.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn start<E, F>(&mut self, relay: Relay, ended: E) -> Result<(), TooManyRelays>
    where
        E: FnOnce(StreamEnd) -> F + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        self.spawn(relay.run(ended))
    }

    /// Starts a relay that is closed when `limit` has passed, whatever it is doing then: for a browser's
    /// connection to a sign-in, which may live for `asya_connect_ipc::vault::BROWSER_STREAM_LIMIT`. Not
    /// ended before because the helper is done with it: the page's last bytes may still be on their
    /// way. The worker sees only that it ended.
    ///
    /// # Errors
    ///
    /// [`TooManyRelays`]; the connection is closed then.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn start_for<E, F>(
        &mut self,
        limit: Duration,
        relay: Relay,
        ended: E,
    ) -> Result<(), TooManyRelays>
    where
        E: FnOnce(StreamEnd) -> F + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        self.spawn(async move {
            // Dropping the relay closes everything it has.
            let _ = tokio::time::timeout(limit, relay.run(ended)).await;
        })
    }

    /// Starts to carry a way ([`Way::run`]), which counts as a relay does.
    ///
    /// # Errors
    ///
    /// [`TooManyRelays`]; both ends are closed then.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn start_way(&mut self, way: Way) -> Result<(), TooManyRelays> {
        self.spawn(way.run())
    }

    fn spawn(
        &mut self,
        running: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), TooManyRelays> {
        // Those that are over make room.
        if self.living() >= MAX_RELAYS {
            return Err(TooManyRelays);
        }
        self.running.spawn(running);
        Ok(())
    }

    /// How many are not over yet.
    pub fn living(&mut self) -> usize {
        while self.running.try_join_next().is_some() {}
        self.running.len()
    }

    /// Ends them, once the worker has ended: what it wrote last gets `grace` in all to be taken, and then
    /// every connection is closed, whatever its server does.
    pub async fn end(mut self, grace: Duration) {
        let all = async { while self.running.join_next().await.is_some() {} };
        if tokio::time::timeout(grace, all).await.is_err() {
            self.running.shutdown().await;
        }
    }
}

/// Something that can be read and written.
trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

/// The copying between one connection and its worker. Nothing is copied until [`run`](Self::run).
/// Dropping it closes the connection and both pipes.
pub struct Relay {
    server: Box<dyn Duplex>,
    up: Box<dyn AsyncRead + Send + Unpin>,
    down: Box<dyn Duplex>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay").finish_non_exhaustive()
    }
}

impl Relay {
    /// A relay between `server` and a worker that writes into `up` and reads from `down`.
    ///
    /// `down` is written. It is read only to learn that nobody is at its other end any more: that
    /// read must wait for as long as somebody is, and bytes that come from it are thrown away.
    pub fn between(
        server: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        up: impl AsyncRead + Send + Unpin + 'static,
        down: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    ) -> Self {
        Self {
            server: Box::new(server),
            up: Box::new(up),
            down: Box::new(down),
        }
    }

    /// Copies until the connection is over, and closes it. Returns when nothing is left to do.
    ///
    /// `ended` is called when the server ended the connection or it broke, at most once, and not
    /// when the worker let go of it first. What it returns is awaited before the worker can see the
    /// end: it is done when `ToWorker::StreamEnded` was sent. If that cannot be sent any more, it
    /// returns all the same.
    pub async fn run<E, F>(self, ended: E)
    where
        E: FnOnce(StreamEnd) -> F,
        F: Future<Output = ()>,
    {
        let Self { server, up, down } = self;
        let (mut from_server, to_server) = split(server);
        let (mut nobody, mut to_worker) = split(down);
        let (broken, breaks) = watch::channel(false);
        let (patience, limit) = watch::channel(None);
        let mut ended = Some(ended);

        let mut upward = pin!(send(up, to_server, limit));
        let mut upward_runs = true;
        let over = {
            let mut downward = pin!(receive(&mut from_server, &mut to_worker, breaks));
            let mut let_go = pin!(until_nobody_reads(&mut nobody));
            loop {
                // In no fixed order: a server that sends without a pause must not keep the worker's
                // own bytes waiting.
                tokio::select! {
                    over = &mut downward => break over,
                    () = &mut let_go => break Over::NobodyReads,
                    sent = &mut upward, if upward_runs => {
                        upward_runs = false;
                        if let Err(Broken { why, up }) = sent {
                            // The worker's next write fails once its pipe is closed, so the reason
                            // goes first. What the server had sent is still delivered.
                            tell(&mut ended, why).await;
                            drop(up);
                            broken.send_replace(true);
                        }
                    }
                }
            }
        };
        let (server_lives, wait) = match over {
            Over::Server(why) => {
                tell(&mut ended, why).await;
                // Its own side is over; ours goes on only if it ended in order.
                (why == StreamEnd::Closed, GONE_SERVER)
            }
            Over::NobodyReads => (true, GONE_WORKER),
        };
        windows_relay_end_of_down(nobody, to_worker);
        if server_lives && upward_runs {
            patience.send_replace(Some(wait));
            // Ends when the worker closes "up", which the end of its process does too, or when the
            // server takes nothing any more. Nobody is left to be told how.
            let _ = upward.await;
        }
    }
}

/// Calls `ended` if it was not called yet, and waits for it.
async fn tell<E, F>(ended: &mut Option<E>, why: StreamEnd)
where
    E: FnOnce(StreamEnd) -> F,
    F: Future<Output = ()>,
{
    if let Some(ended) = ended.take() {
        ended(why).await;
    }
}

/// Closes the pipe the worker reads, after the last byte for it was written. The runtime closes it
/// in its event loop once the write under way is done, and the worker reads what is in it before it
/// reads the end: both are measured by `windows-relay` (W3). The runtime is the main process's and
/// goes on, so there is nothing to wait for here.
fn windows_relay_end_of_down<T>(nobody: ReadHalf<T>, to_worker: WriteHalf<T>) {
    drop((nobody, to_worker));
}

/// Waits until the other end of "down" is closed. A read from a pipe ends then, which is how this
/// learns of it without writing; measured by `windows-relay` (W3).
async fn until_nobody_reads(down: &mut (impl AsyncRead + Unpin)) {
    let mut block = [0; 64];
    while let Ok(1..) = down.read(&mut block).await {}
}

/// The connection broke while the worker's bytes were written to it.
struct Broken<U> {
    why: StreamEnd,
    /// Not closed yet, so that the worker does not see it before it was told why.
    up: U,
}

/// Copies from the worker to the server, and ends that side when the worker did. `limit` is how long the
/// server may take for its next byte, if that matters by now.
async fn send<U: AsyncRead + Unpin>(
    mut up: U,
    mut to_server: impl AsyncWrite + Unpin,
    mut limit: watch::Receiver<Option<Duration>>,
) -> Result<(), Broken<U>> {
    let mut block = vec![0; BLOCK_BYTES];
    // An error is a pipe's way to say that its other end is closed.
    while let Ok(count @ 1..) = up.read(&mut block).await {
        if let Err(error) = write_within(&mut limit, &mut to_server, &block[..count]).await {
            let why = sys::silent_peer_end(&error);
            return Err(Broken { why, up });
        }
    }
    // Fails when the connection is gone, which the other way notices by itself.
    let _ = within(&mut limit, to_server.shutdown()).await;
    Ok(())
}

/// Writes all of `bytes`; each part that is taken starts the limit anew.
async fn write_within(
    limit: &mut watch::Receiver<Option<Duration>>,
    to: &mut (impl AsyncWrite + Unpin),
    mut bytes: &[u8],
) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = within(limit, to.write(bytes)).await?;
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[count..];
    }
    within(limit, to.flush()).await
}

/// Waits for `step` as long as `limit` allows, which may be set while it waits.
async fn within<T>(
    limit: &mut watch::Receiver<Option<Duration>>,
    step: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::select! {
        biased;
        done = step => done,
        () = used_up(limit) => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Returns once the limit has passed; never while there is none.
async fn used_up(limit: &mut watch::Receiver<Option<Duration>>) {
    loop {
        let now = *limit.borrow_and_update();
        let changed = match now {
            None => limit.changed().await,
            Some(wait) => match tokio::time::timeout(wait, limit.changed()).await {
                Ok(changed) => changed,
                Err(_) => return,
            },
        };
        if changed.is_err() {
            // The relay itself is being dropped.
            std::future::pending::<()>().await;
        }
    }
}

/// Writes all of `bytes`, for however long it takes: to a worker, whose end is noticed elsewhere.
async fn write(to: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    to.write_all(bytes).await?;
    to.flush().await
}

/// How the way from the server to the worker ended.
enum Over {
    /// The server ended it, or the connection broke.
    Server(StreamEnd),
    /// The worker closed its end.
    NobodyReads,
}

/// Copies from the server to the worker. `breaks` turns true when writing to the server failed.
async fn receive(
    from_server: &mut (impl AsyncRead + Unpin),
    to_worker: &mut (impl AsyncWrite + Unpin),
    mut breaks: watch::Receiver<bool>,
) -> Over {
    let mut block = vec![0; BLOCK_BYTES];
    loop {
        let read = tokio::select! {
            biased;
            read = from_server.read(&mut block) => read,
            () = silence_after_a_break(&mut breaks) => return Over::Server(StreamEnd::Other),
        };
        match read {
            Ok(0) => return Over::Server(StreamEnd::Closed),
            Ok(count) => {
                if write(to_worker, &block[..count]).await.is_err() {
                    return Over::NobodyReads;
                }
            }
            Err(error) => return Over::Server(sys::silent_peer_end(&error)),
        }
    }
}

/// Never ends while the connection is whole; [`LAST_WORDS`] after it broke, otherwise.
async fn silence_after_a_break(breaks: &mut watch::Receiver<bool>) {
    if breaks.wait_for(|broken| *broken).await.is_err() {
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(LAST_WORDS).await;
}

#[cfg(test)]
mod tests;
