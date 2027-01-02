//! Handing a connection to a worker.
//!
//! - **Linux and macOS** (`handover/unix.rs`): the worker gets the socket itself. The sender keeps a
//!   copy until the worker said that it took it, which `asya_connect_ipc` does
//!   ([`asya_connect_ipc::UntakenStreams`]).
//! - **Windows** (`handover/windows.rs`): the worker gets two pipes, and the socket stays here with a
//!   [`Relay`] between them (docs/PORT.md 3.1).

use std::io;

use asya_connect_ipc::{StreamHandles, StreamKind};

use crate::relay::Relay;
use crate::socket::BrokeredSocket;

#[cfg_attr(unix, path = "handover/unix.rs")]
#[cfg_attr(windows, path = "handover/windows.rs")]
mod system;

/// A connection, ready for one worker: to a server ([`hand_over`]), or to something that this process
/// carries it to ([`Way`](crate::Way)).
#[derive(Debug)]
pub struct Handover {
    /// What is at the other end, which goes with the handles: the worker checks that they are of this
    /// kind.
    pub kind: StreamKind,
    /// What the worker gets: send it with `asya_connect_ipc::AsyncMainEndpoint::send_stream`, or
    /// through `UntakenStreams` to a helper.
    pub handles: StreamHandles,
    /// What must run here for as long as the connection lives, where the worker does not get the
    /// socket itself; never for an end of a way, which the way itself carries. Start it among the
    /// session's [`Relays`](crate::Relays) once the handles were sent; drop it if they could not be.
    pub relay: Option<Relay>,
}

/// Makes `socket` ready for a worker. It has no other use afterwards: the main process reads and
/// writes nothing on it. The same code is right on every system:
///
/// ```no_run
/// # async fn example(
/// #     socket: asya_connect_broker::BrokeredSocket,
/// #     endpoint: &mut asya_connect_ipc::AsyncMainEndpoint,
/// #     relays: &mut asya_connect_broker::Relays,
/// #     ends: tokio::sync::mpsc::Sender<(asya_connect_ipc::SocketId, asya_connect_ipc::StreamEnd, tokio::sync::oneshot::Sender<()>)>,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use asya_connect_broker::hand_over;
///
/// let id = asya_connect_ipc::SocketId(1);
/// let handover = hand_over(socket)?;
/// endpoint.send_stream(id, handover.kind, handover.handles)?;
/// if let Some(relay) = handover.relay {
///     // The session's own: they end with it.
///     relays.start(relay, move |why| async move {
///         // To the task that has the endpoint: it calls `stream_ended(id, why)`, then answers.
///         let (said, was_said) = tokio::sync::oneshot::channel();
///         if ends.send((id, why, said)).await.is_ok() {
///             let _ = was_said.await;
///         }
///     })?;
/// }
/// # Ok(()) }
/// ```
///
/// # Errors
///
/// The system refused the pipes, or there is no runtime to copy on. The connection is closed then.
///
/// # Panics
///
/// On Windows, in a Tokio runtime without I/O; Asya Connect's have it.
pub fn hand_over(socket: BrokeredSocket) -> io::Result<Handover> {
    system::hand_over(socket.stream)
}

#[cfg(test)]
mod tests;
