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

use std::future::Future;
use std::io;
use std::pin::pin;
use std::time::Duration;

use asya_connect_ipc::StreamEnd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::sync::watch;

use crate::sys;

/// How much is copied at once.
const BLOCK_BYTES: usize = 64 * 1024;

/// How long a connection that broke while writing may go on being silent until it is given up. What
/// the server sent before is there already, and so is the error that a read gets after it.
const LAST_WORDS: Duration = Duration::from_secs(1);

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
        let mut ended = Some(ended);

        let mut upward = pin!(send(up, to_server));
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
        let server_lives = match over {
            Over::Server(why) => {
                tell(&mut ended, why).await;
                // Its own side is over; ours goes on only if it ended in order.
                why == StreamEnd::Closed
            }
            Over::NobodyReads => true,
        };
        windows_relay_end_of_down(nobody, to_worker);
        if server_lives && upward_runs {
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

/// Copies from the worker to the server, and ends that side when the worker did.
async fn send<U: AsyncRead + Unpin>(
    mut up: U,
    mut to_server: impl AsyncWrite + Unpin,
) -> Result<(), Broken<U>> {
    let mut block = vec![0; BLOCK_BYTES];
    // An error is a pipe's way to say that its other end is closed.
    while let Ok(count @ 1..) = up.read(&mut block).await {
        if let Err(error) = write(&mut to_server, &block[..count]).await {
            let why = sys::silent_peer_end(&error);
            return Err(Broken { why, up });
        }
    }
    // Fails when the connection is gone, which the other way notices by itself.
    let _ = to_server.shutdown().await;
    Ok(())
}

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
