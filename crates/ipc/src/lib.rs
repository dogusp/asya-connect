//! Messages, handles and shared memory between the Asya Connect main process and its workers and
//! helpers, on Linux, Windows and macOS (ARCHITECTURE section 2.4).
//!
//! The main process treats everything a worker sends as hostile: a worker runs a protocol against
//! a remote server and may have been taken over by it. This crate is the wall between the two:
//!
//! - [`Channel`]: one per worker, one message per packet of at most [`MAX_PACKET_BYTES`]. Linux
//!   keeps the packets apart itself; on macOS and Windows a frame of ours does ([`framed`]).
//! - **Handles go to the worker only.** The main process makes everything that is shared and hands
//!   it over; a packet with a handle from a worker is refused, whatever it says.
//! - [`ToWorker`] and [`FromWorker`]: one `enum` per direction, encoded with `postcard`; every
//!   variable-length field is a [`BoundedString`], [`BoundedBytes`] or [`BoundedVec`] whose maximum
//!   is enforced while decoding, so a hostile peer cannot make the decoder allocate more than the
//!   bounds allow. What a session's own protocol says travels in one pair of variants that this
//!   crate does not look into ([`ProtocolBytes`]), with at most one secret or file ([`Extra`]).
//! - [`AsyncMainEndpoint`], [`WorkerEndpoint`] and [`AsyncWorkerEndpoint`]: the typed ends. They
//!   exist only after the version handshake succeeded, send only their own direction, check every
//!   handle on arrival, and on the main side keep the session's message order. The main process
//!   never waits on a worker: its sends are tried once and its handshake has a deadline.
//! - [`ReadOnlyBuffer`], [`WritableBuffer`], [`BufferOrder`], [`HeldFrame`]: framebuffers in shared
//!   memory of a fixed size, the damage rectangles that say what changed in them, and the release
//!   that hands them back; the endpoints own the buffers and enforce the hand-over.
//! - [`StreamHandles`], [`ServerStream`], [`UntakenStreams`]: a connection the main process made,
//!   on its way to a worker, and as the worker uses it.
//! - [`SecretMemory`] and what comes of it: one secret in memory of its own, used once, never in a
//!   message.
//!
//! # Waiting and async
//!
//! A worker does its handshake and its confinement with the waiting [`WorkerEndpoint`], before it
//! has any other thread, then turns it into an [`AsyncWorkerEndpoint`]. The main process handshakes
//! with [`AsyncMainEndpoint::handshake`] directly.
//!
//! # Helpers
//!
//! Helper processes that are not session workers (the portal helper, the vault-client helper)
//! speak their own message pair over the same channel, with the same packets, bounds and frozen
//! hello: [`HelperMessage`], [`AsyncHelperClient`] on the main side, [`HelperEndpoint`] and
//! [`AsyncHelperEndpoint`] on the helper's. The vault-client helper's messages are in [`vault`]; a
//! secret decoded from its answer is [`WipedText`].
//!
//! # Systems
//!
//! What a system does in its own way is in one file per system, behind the same few functions:
//! `channel`, `memory`, `raw`, `stream` and `system`. Everything else is the same on all three.

mod bounded;
mod channel;
mod endpoint;
mod error;
mod folder;
pub mod framed;
mod frames;
mod handle;
mod helper;
mod mapping;
mod memory;
mod message;
mod raw;
mod secret;
mod shm;
mod stream;
mod system;
pub mod vault;
mod wiped;

pub use bounded::{BoundedBytes, BoundedString, BoundedVec};
pub use channel::{
    Channel, ChannelStart, ChildEnd, LastWords, MAX_HANDLES_PER_PACKET, MAX_LAST_WORDS_BYTES,
    PeerProcess,
};
pub use endpoint::{
    AsyncMainEndpoint, AsyncWorkerEndpoint, Extra, MAX_UNREAD_SECRETS, MainCommand, ReceivedExtra,
    WorkerEndpoint, WorkerEvent,
};
pub use error::{CodecError, Error, FrameError, GeometryError, HandleRejection, LengthError};
pub use folder::{
    EntryInfo, EntryKind, FolderAnswer, FolderEntry, FolderName, FolderOp, FolderPath,
    FolderProblem, FolderRequest, FolderResult, MAX_FOLDER_DEPTH, MAX_FOLDER_ENTRIES,
    MAX_FOLDER_FILES, MAX_FOLDER_NAME_BYTES, MAX_FOLDER_REQUESTS,
};
pub use frames::{
    BufferOrder, FrameTarget, HeldFrame, MAX_BUFFERS_ALIVE, MAX_SESSION_BUFFER_BYTES, NewBuffers,
};
pub use handle::{BorrowedRaw, OwnedRaw};
pub use helper::{AsyncHelperClient, AsyncHelperEndpoint, HelperEndpoint, HelperMessage};
pub use message::{
    BufferId, Carries, DamageRect, FatalKind, FatalReport, FromWorker, LandlockStatus, MAX_BUFFERS,
    MAX_DAMAGE_RECTS, MAX_FATAL_DETAIL_BYTES, MAX_PROTOCOL_BYTES, MAX_PROTOCOL_SECRET_BYTES,
    NamespaceStatus, ProtocolBytes, SandboxReport, SocketId, StreamEnd, StreamKind, ToWorker,
    report_bits,
};
pub use secret::{
    AnswerRoom, ExpectedSecret, MAX_SECRET_BYTES, OutgoingSecret, ReceivedSecret, SecretMemory,
};
pub use shm::{
    BufferGeometry, MAX_BUFFER_BYTES, MAX_DIMENSION, PixelFormat, ReadOnlyBuffer, WritableBuffer,
};
pub use stream::{MAX_UNTAKEN_STREAMS, ServerStream, StreamHandles, UntakenStreams};
pub use wiped::WipedText;

/// The version of the message protocol. Both sides send it in their first message and stop on a
/// mismatch ([`Error::VersionMismatch`]); it changes whenever an encoded message changes.
///
/// - 2 (2026-12-22): [`SandboxReport`] carries the namespace facts ([`NamespaceStatus`]) instead of
///   one flag.
/// - 3 (2027-01-02): the three systems: the main process makes the framebuffers, connections are
///   acknowledged, folders can be asked for, and each system has its own sandbox report.
/// - 4 (2027-01-02): the messages of a session's own protocol ([`ToWorker::Protocol`],
///   [`FromWorker::Protocol`]) with a secret or a file beside them, [`FromWorker::TookSecret`], and
///   what a connection is ([`StreamKind`]).
pub const PROTOCOL_VERSION: u32 = 4;

/// The largest packet either side sends or accepts, in bytes. Bulk data never travels in
/// messages: framebuffers go through shared memory.
pub const MAX_PACKET_BYTES: usize = 64 * 1024;
