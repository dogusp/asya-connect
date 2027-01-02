//! The typed errors of the IPC crate.
//!
//! Every error a peer can cause is a value here, never a panic. A protocol violation is not
//! recovered from: the main process ends the session of a worker whose channel reports one.

use std::io;

use crate::framed::FramingError;

/// Everything that can go wrong on a channel, in a message or with a shared buffer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The other side closed its end: everything it sent has been received, or a send found the
    /// other end gone. After a send says so, messages of the other side may still be waiting
    /// (its last one says why it went): receive until this comes from a receive.
    #[error("the other side closed the channel")]
    Closed,

    /// An empty packet arrived (from an open peer, or followed by more packets). No message is
    /// empty; only a misbehaving peer sends one.
    #[error("an empty packet arrived")]
    EmptyPacket,

    /// The worker is not reading its messages: the main process's send would have had to wait.
    /// The main process sends only small, rare messages and never waits on a worker, so this ends
    /// the session.
    #[error("the worker is not reading its messages")]
    PeerBacklogged,

    /// The other side did not answer in time (the handshake's deadline).
    #[error("the other side did not answer in time")]
    Timeout,

    /// A system call on the channel, on a handle or for shared memory failed.
    #[error("system call failed")]
    Io(#[from] io::Error),

    /// A packet to send is empty or larger than [`crate::MAX_PACKET_BYTES`].
    #[error("a packet of {len} bytes cannot be sent (1 to {max} bytes)")]
    PacketSize {
        /// The size of the packet.
        len: usize,
        /// The largest packet allowed.
        max: usize,
    },

    /// A received packet was larger than [`crate::MAX_PACKET_BYTES`] and the kernel cut it
    /// (`MSG_TRUNC`).
    #[error("a received packet was larger than {max} bytes")]
    Truncated {
        /// The largest packet allowed.
        max: usize,
    },

    /// A received packet carried more handles than [`crate::MAX_HANDLES_PER_PACKET`], so the
    /// kernel cut them off (`MSG_CTRUNC`, Linux). Those that did arrive were closed.
    #[error("a received packet carried more handles than allowed")]
    ControlTruncated,

    /// What came is not a frame (macOS, Windows). The channel is not read again.
    #[error("the channel is broken")]
    Framing(#[from] FramingError),

    /// A worker sent a handle. Handles go to workers only; the main process takes none.
    #[error("the worker sent a handle")]
    HandleFromWorker,

    /// More handles were given to send than one packet may carry.
    #[error("{count} handles cannot be sent in one packet (at most {max})")]
    TooManyHandles {
        /// The number of handles given.
        count: usize,
        /// The most one packet may carry.
        max: usize,
    },

    /// A message arrived with, or was to be sent with, a different number of handles than its
    /// type carries. Received handles were closed.
    #[error("message {message} carries {expected} handles, not {actual}")]
    HandleCount {
        /// The message's variant name.
        message: &'static str,
        /// What the message type carries.
        expected: usize,
        /// What came with it.
        actual: usize,
    },

    /// A handle is to be sent and the channel was not told whom it goes to
    /// ([`crate::Channel::bind_peer`], Windows).
    #[error("the channel does not know the process its handles go to")]
    NoPeer,

    /// The channel this process was started with was taken before ([`crate::Channel::take`]).
    #[error("the channel was taken already")]
    AlreadyTaken,

    /// The bytes of a received packet are not a valid message.
    #[error("malformed message")]
    Decode(#[source] CodecError),

    /// A message could not be encoded within [`crate::MAX_PACKET_BYTES`].
    #[error("message could not be encoded")]
    Encode(#[source] CodecError),

    /// A received packet holds a valid message followed by bytes that belong to none.
    #[error("{extra} bytes after the end of the message")]
    TrailingBytes {
        /// How many bytes were left over.
        extra: usize,
    },

    /// The other side speaks a different protocol version: one of the two executables was
    /// replaced (for example by a package update) while the other was running.
    #[error("protocol version mismatch: this side speaks {ours}, the other side {theirs}")]
    VersionMismatch {
        /// [`crate::PROTOCOL_VERSION`] of this side.
        ours: u32,
        /// The version the other side sent.
        theirs: u32,
    },

    /// A valid message arrived at a moment the protocol does not allow it (a second hello, or
    /// anything but a hello first).
    #[error("unexpected message {actual}, expected {expected}")]
    Unexpected {
        /// What the protocol allowed here.
        expected: &'static str,
        /// The variant that arrived.
        actual: &'static str,
    },

    /// A received handle is not what its message says it is.
    #[error("handle refused")]
    HandleRejected(#[from] HandleRejection),

    /// A connection that was handed over was lost on the way: the server ended it after it was
    /// made and before the worker looked at it. Nothing is wrong with the handle.
    #[error("the connection was lost before it was taken over")]
    ConnectionLost(#[source] io::Error),

    /// A connection with this number was handed over already and the worker did not take it yet.
    #[error("connection {id} is on its way already")]
    StreamInUse {
        /// The number.
        id: u32,
    },

    /// The main process tried to send something that needs a running session (a connection, a
    /// framebuffer) before the worker reported it is ready, or after it stopped.
    #[error("cannot send {message} while the worker is not running its session")]
    NotRunning {
        /// The message that was not sent.
        message: &'static str,
    },

    /// The async types need a Tokio runtime with I/O and time enabled, and none is running on
    /// this thread.
    #[error("no Tokio runtime is running on this thread")]
    NoRuntime,

    /// A buffer geometry is outside the limits.
    #[error("invalid buffer geometry")]
    Geometry(#[from] GeometryError),

    /// A framebuffer message breaks the buffer hand-over protocol.
    #[error("framebuffer protocol violated")]
    Frame(#[from] FrameError),

    /// A value is longer than its bounded type allows.
    #[error("value too long")]
    TooLong(#[from] LengthError),

    /// A secret is empty, or larger than its memory or its message allows.
    #[error("a secret of {len} bytes (1 to {max} allowed)")]
    SecretSize {
        /// The size given or stated.
        len: usize,
        /// The most allowed.
        max: usize,
    },
}

/// The reason a `postcard` encoding or decoding failed. Opaque so that the codec stays an
/// implementation detail; its text names the failure.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CodecError(pub(crate) postcard::Error);

/// Why a received handle was refused. The handle itself is closed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandleRejection {
    /// A worker's channel was expected and this is something else, or nothing.
    #[error("not a channel")]
    NotAChannel,
    /// A number that names no open handle (Windows).
    #[error("not a handle")]
    NotAHandle,
    /// A connection comes as another number of handles.
    #[error("a connection is {expected} handles, not {actual}")]
    WrongCount {
        /// How many a connection is on this system.
        expected: usize,
        /// How many were given.
        actual: usize,
    },
    /// A socket was expected and this is another kind of file.
    #[error("not a socket")]
    NotASocket,
    /// A pipe was expected and this is another kind of file (Windows).
    #[error("not a pipe")]
    NotAPipe,
    /// The socket is of the wrong address family.
    #[error("wrong socket address family")]
    WrongSocketFamily,
    /// The socket is of the wrong type (stream, datagram, sequenced packets).
    #[error("wrong socket type")]
    WrongSocketType,
    /// A connected socket was expected and this one has no peer: it was never connected, or it
    /// is listening.
    #[error("socket is not connected")]
    NotConnected,
    /// A file with its data on a disk was expected and this is something else: a folder, a pipe, a
    /// socket, a device.
    #[error("not a file")]
    NotAFile,
    /// Shared memory was expected and this is another kind of file.
    #[error("not shared memory")]
    NotMemory,
    /// The memory's size differs from the size its message states.
    #[error("memory of {actual} bytes, its message says {expected}")]
    WrongSize {
        /// The size the message gives.
        expected: u64,
        /// The size it has.
        actual: u64,
    },
}

/// Why a buffer geometry was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GeometryError {
    /// Width or height is zero or above [`crate::MAX_DIMENSION`].
    #[error("{width}x{height} is outside 1..={max} pixels per side")]
    Dimensions {
        /// The width given.
        width: u32,
        /// The height given.
        height: u32,
        /// The largest side allowed.
        max: u32,
    },
    /// The buffer would be larger than [`crate::MAX_BUFFER_BYTES`].
    #[error("buffer would be larger than {max} bytes")]
    TooLarge {
        /// The largest buffer allowed.
        max: usize,
    },
}

/// Why a framebuffer message breaks the hand-over protocol of ARCHITECTURE section 2.4.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Damage names a buffer the worker was never given.
    #[error("buffer {0} is unknown")]
    UnknownBuffer(u8),
    /// The worker damaged a buffer the main process still holds.
    #[error("buffer {0} is held by the main process")]
    BufferHeld(u8),
    /// The worker asked for framebuffers while an earlier request was open.
    #[error("framebuffers were asked for twice")]
    AlreadyAsked,
    /// The worker sent a frame after it asked for other framebuffers and before it got them.
    #[error("a frame between asking for framebuffers and getting them")]
    AwaitingBuffers,
    /// Framebuffers came that were not asked for, or of another size.
    #[error("framebuffers that were not asked for")]
    NotAsked,
    /// Too many older framebuffers are still in use; ask again once they are let go.
    #[error("{0} framebuffers are still in use")]
    TooManyAlive(usize),
    /// The main process released a buffer it does not hold.
    #[error("buffer {0} is not held by the main process")]
    BufferNotHeld(u8),
    /// A damage message without rectangles.
    #[error("damage without rectangles")]
    EmptyDamage,
    /// A rectangle that is empty or reaches outside its buffer.
    #[error("rectangle {x},{y} {width}x{height} lies outside the buffer")]
    RectOutOfBounds {
        /// Left edge.
        x: u32,
        /// Top edge.
        y: u32,
        /// Width.
        width: u32,
        /// Height.
        height: u32,
    },
    /// The worker has no framebuffers yet (no geometry was set).
    #[error("no framebuffers yet")]
    NoBuffers,
    /// The destination of a rectangle copy has the wrong length.
    #[error("destination holds {actual} bytes, the rectangle needs {expected}")]
    Destination {
        /// The bytes the rectangle needs.
        expected: usize,
        /// The bytes the destination has.
        actual: usize,
    },
}

/// A value longer than its bounded type allows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{len} is more than the {max} allowed")]
pub struct LengthError {
    /// The length given (bytes for strings, elements for vectors).
    pub len: usize,
    /// The maximum of the type.
    pub max: usize,
}
