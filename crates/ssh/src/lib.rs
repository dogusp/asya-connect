//! The SSH client of Asya Connect, as it runs inside a session's locked worker (docs/SSH.md).
//!
//! It is given connections that are open already, commands from the main process and a [`Link`] back to it,
//! and nothing else: it opens no connection, reads no file and knows no private key. What it speaks with is
//! untrusted, and so is all that comes from there.
//!
//! - **It decides nothing about trust.** The server's key goes to the main process, and nothing of a
//!   sign-in leaves before the answer (`connection.rs`). Signatures are made in the main process
//!   (`auth.rs`). There is no switch for either.
//! - **Everything of the server's is bounded**, and every wait has its time limit: channels and their
//!   queues (`channels.rs`), terminals (`terminal.rs`), banners, questions, announced keys, notes.
//! - **A session outlives its connection**: [`SshCommand::Connect`] can come again, with a new attempt, and
//!   the terminals go on. Not after something that is no honest server was at the other end
//!   ([`run`]).
//!
//! What a session will have and has not yet is refused by name, never passed over in silence: files,
//! tunnels, and the forwarding of the agent and of X11. Their place is between [`Opener`], which opens
//! channels on the connection of the moment, and [`Offered`], which is what a server wants to open.

mod algorithms;
mod auth;
mod channels;
mod connection;
mod counted;
mod now;
mod session;
mod silence;
mod streams;
mod terminal;
#[cfg(test)]
mod tests;
mod ways;

use asya_connect_ipc::{ReceivedExtra, ServerStream};
use asya_connect_ssh_wire::{SshCommand, SshEvent};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

pub use channels::{Incoming, Offered, Opener, Pumped, Reply};
pub use streams::{Streams, TooManyStreams};

/// Nobody is at the other end any more: of the link to the main process, or of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the other end is gone")]
pub struct Gone;

/// The way back to the main process.
pub trait Link {
    /// Says `event`. It may wait, and everything that has something to say waits with it then.
    ///
    /// # Errors
    ///
    /// The main process is gone, which ends the session.
    fn send(&self, event: SshEvent) -> impl Future<Output = Result<(), Gone>>;
}

/// Events on their way to the [`Link`].
pub(crate) type Out = mpsc::Sender<SshEvent>;

/// Runs the SSH of one session, until `commands` or the link ends.
///
/// Each command comes with what travelled beside it, which the caller has checked
/// ([`SshCommand::check_companion`]). A connection is put into `streams` before the command that names
/// it.
///
/// After a host key that was refused or did not sign, after something that does not speak SSH, and after a
/// violation of the protocol, every further [`SshCommand::Connect`] is answered with the same
/// [`SshEvent::Lost`]: what was there may have used a fault in this process (docs/SSH.md section 7.4).
///
/// It needs a tokio runtime with time, and starts tasks on it that end with it.
pub async fn run(
    link: impl Link,
    commands: mpsc::Receiver<(SshCommand, ReceivedExtra)>,
    streams: Streams,
) {
    run_on::<ServerStream>(link, commands, streams).await;
}

/// The same over any stream, for the tests.
pub(crate) async fn run_on<S>(
    link: impl Link,
    commands: mpsc::Receiver<(SshCommand, ReceivedExtra)>,
    streams: Streams<S>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    session::run(link, commands, streams).await;
}
