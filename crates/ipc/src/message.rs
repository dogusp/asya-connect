//! The messages between the main process and a worker: one `enum` per direction, encoded with
//! `postcard`, and the plain data they carry.
//!
//! # Wire stability
//!
//! The first variant of each direction, [`ToWorker::Hello`] and [`FromWorker::HelloAck`], is frozen
//! for all versions: variant index 0, then the version as a `postcard` varint. A later version may
//! append fields to it but never change those two, so that two different builds can always read
//! each other's version and report the mismatch instead of a decoding error. Any other change to
//! an encoded message raises [`crate::PROTOCOL_VERSION`].
//!
//! # Encodings are not unique
//!
//! `postcard` accepts a varint with redundant continuation bytes (`0xff 0x00` for 127) as well as
//! the shortest form, so one message can have more than one encoding. Nothing compares or hashes
//! encodings, so this is harmless; the decoded value is what counts, and re-encoding it gives the
//! shortest form (the fuzz targets check this).
//!
//! # Handles
//!
//! Handles travel next to the encoded bytes, not inside them, and only to a worker. Each variant of
//! [`ToWorker`] states how many it carries ([`ToWorker::handle_count`]); a packet with any other
//! number is refused and its handles are closed. No message of a worker carries one: the channel
//! itself refuses it.

use serde::{Deserialize, Serialize};

use crate::MAX_PACKET_BYTES;
use crate::bounded::{BoundedString, BoundedVec};
use crate::error::{CodecError, Error};
use crate::folder::{FolderAnswer, FolderRequest, FolderResult};
use crate::shm::{BufferGeometry, MAX_DIMENSION};
use crate::stream::StreamHandles;

/// How many framebuffers a session has: the worker writes one while the main process draws the
/// other (ARCHITECTURE section 2.4). [`BufferId`] is below this.
pub const MAX_BUFFERS: u8 = 2;

/// The most damage rectangles in one message. A worker with more merges them (for example into
/// their bounding box); 256 rectangles encode in under 6 KiB.
pub const MAX_DAMAGE_RECTS: usize = 256;

/// The longest detail text of a [`FatalReport`], in bytes.
pub const MAX_FATAL_DETAIL_BYTES: usize = 1024;

/// Messages from the main process to a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToWorker {
    /// The first message on a channel: the main process's protocol version. Frozen (module
    /// documentation). The worker answers [`FromWorker::HelloAck`].
    Hello {
        /// [`crate::PROTOCOL_VERSION`] of the main process.
        version: u32,
    },
    /// A liveness check; the worker answers [`FromWorker::Pong`] with the same nonce.
    Ping {
        /// Chosen by the main process, echoed back.
        nonce: u64,
    },
    /// End the session and exit.
    Shutdown,
    /// A connection the broker made for the worker, which makes none of its own. Carries the
    /// connection's handles ([`StreamHandles::COUNT`]). The worker answers
    /// [`FromWorker::Took`] as soon as it has them.
    Stream {
        /// Names the connection.
        id: SocketId,
    },
    /// The main process is done with a framebuffer; the worker may write into it again.
    BufferReleased {
        /// The buffer handed back.
        buffer: BufferId,
    },
    /// Why a connection is about to end, where the worker cannot see it itself: on Windows, sent
    /// before the pipe ends. The worker hears of an end that is not [`StreamEnd::Closed`] first
    /// from here or first from the pipe.
    StreamEnded {
        /// The connection.
        id: SocketId,
        /// Why.
        why: StreamEnd,
    },
    /// One of the two framebuffers the worker asked for ([`FromWorker::NeedBuffers`]). Carries
    /// one handle: shared memory of `geometry`'s size. It replaces the buffer with this id.
    Buffer {
        /// Which of the session's buffers this is.
        id: BufferId,
        /// Its size and pixel format, as asked for.
        geometry: BufferGeometry,
    },
    /// The answer to a [`FromWorker::FolderRequest`]. Carries one handle when it is
    /// [`FolderResult::Opened`].
    FolderAnswer(FolderAnswer),
}

/// Why a connection ended, as the process that holds its socket saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StreamEnd {
    /// The server closed it.
    Closed,
    /// The server, or something on the way, reset it.
    Reset,
    /// Nothing was heard for too long.
    TimedOut,
    /// Another network error.
    Other,
}

/// Messages from a worker to the main process. Everything here may be written by a compromised
/// worker: it is decoded with bounds and checked before use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FromWorker {
    /// The answer to [`ToWorker::Hello`]: the worker's protocol version. Frozen (module
    /// documentation). Sent even on a mismatch, so the main process can report both versions.
    HelloAck {
        /// [`crate::PROTOCOL_VERSION`] of the worker.
        version: u32,
    },
    /// The worker has confined itself and is ready for its session.
    Ready {
        /// What confinement the worker achieved.
        sandbox: SandboxReport,
    },
    /// The answer to [`ToWorker::Ping`].
    Pong {
        /// The nonce of the ping.
        nonce: u64,
    },
    /// The worker cannot go on and is about to exit.
    Fatal {
        /// What went wrong.
        report: FatalReport,
    },
    /// The worker needs two framebuffers of this size: at the start, and when the screen changes.
    /// The main process makes them, when it is ready for it, and answers with two
    /// [`ToWorker::Buffer`]. Until both came the worker sends no frame and asks for no others.
    NeedBuffers {
        /// Their size and pixel format.
        geometry: BufferGeometry,
    },
    /// The worker has written a frame into `buffer`: the rectangles changed since the previous
    /// frame, and in this buffer they hold the new pixels. The buffer now belongs to the main
    /// process until it sends [`ToWorker::BufferReleased`].
    Damage {
        /// The buffer written.
        buffer: BufferId,
        /// The changed areas, each non-empty and inside the screen.
        rects: BoundedVec<DamageRect, MAX_DAMAGE_RECTS>,
    },
    /// The worker needs something from a folder it may use (Windows; elsewhere a broken protocol).
    FolderRequest(FolderRequest),
    /// The worker has the connection of a [`ToWorker::Stream`]: the main process closes what it
    /// kept of it.
    Took {
        /// The connection.
        id: SocketId,
    },
}

impl ToWorker {
    /// How many handles travel with this message.
    pub fn handle_count(&self) -> usize {
        match self {
            ToWorker::Stream { .. } => StreamHandles::COUNT,
            ToWorker::Buffer { .. } => 1,
            ToWorker::FolderAnswer(answer) => usize::from(answer.result == FolderResult::Opened),
            ToWorker::Hello { .. }
            | ToWorker::Ping { .. }
            | ToWorker::Shutdown
            | ToWorker::BufferReleased { .. }
            | ToWorker::StreamEnded { .. } => 0,
        }
    }

    /// The variant's name, for errors and logs (never its contents).
    pub fn name(&self) -> &'static str {
        match self {
            ToWorker::Hello { .. } => "Hello",
            ToWorker::Ping { .. } => "Ping",
            ToWorker::Shutdown => "Shutdown",
            ToWorker::Stream { .. } => "Stream",
            ToWorker::BufferReleased { .. } => "BufferReleased",
            ToWorker::StreamEnded { .. } => "StreamEnded",
            ToWorker::Buffer { .. } => "Buffer",
            ToWorker::FolderAnswer(_) => "FolderAnswer",
        }
    }

    /// Encodes the message into one packet's bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(self)
    }

    /// Decodes one packet's bytes. The whole packet must be exactly one message.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes)
    }
}

impl FromWorker {
    /// The variant's name, for errors and logs (never its contents).
    pub fn name(&self) -> &'static str {
        match self {
            FromWorker::HelloAck { .. } => "HelloAck",
            FromWorker::Ready { .. } => "Ready",
            FromWorker::Pong { .. } => "Pong",
            FromWorker::Fatal { .. } => "Fatal",
            FromWorker::NeedBuffers { .. } => "NeedBuffers",
            FromWorker::Damage { .. } => "Damage",
            FromWorker::FolderRequest(_) => "FolderRequest",
            FromWorker::Took { .. } => "Took",
        }
    }

    /// Encodes the message into one packet's bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(self)
    }

    /// Decodes one packet's bytes. The whole packet must be exactly one message.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes)
    }
}

pub(crate) fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, Error> {
    let bytes = postcard::to_allocvec(message).map_err(|e| Error::Encode(CodecError(e)))?;
    if bytes.len() > MAX_PACKET_BYTES {
        return Err(Error::PacketSize {
            len: bytes.len(),
            max: MAX_PACKET_BYTES,
        });
    }
    Ok(bytes)
}

pub(crate) fn decode<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, Error> {
    let (message, rest) =
        postcard::take_from_bytes(bytes).map_err(|e| Error::Decode(CodecError(e)))?;
    if !rest.is_empty() {
        return Err(Error::TrailingBytes { extra: rest.len() });
    }
    Ok(message)
}

/// Reads the version from a packet that starts with a frozen hello (variant 0, then a varint),
/// ignoring anything a later version appended. `None` if the packet does not start with one.
pub(crate) fn hello_version(bytes: &[u8]) -> Option<u32> {
    match postcard::take_from_bytes::<(u32, u32)>(bytes) {
        Ok(((0, version), _)) => Some(version),
        _ => None,
    }
}

/// Names a connection handed to a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SocketId(pub u32);

/// Names one of a session's framebuffers; always below [`MAX_BUFFERS`], also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct BufferId(u8);

impl BufferId {
    /// The id `index`, if it is below [`MAX_BUFFERS`].
    pub fn new(index: u8) -> Option<Self> {
        (index < MAX_BUFFERS).then_some(Self(index))
    }

    /// The index, below [`MAX_BUFFERS`].
    pub fn index(self) -> u8 {
        self.0
    }

    /// Every id, in order.
    pub fn all() -> impl Iterator<Item = BufferId> {
        (0..MAX_BUFFERS).map(BufferId)
    }
}

impl TryFrom<u8> for BufferId {
    type Error = String;

    fn try_from(index: u8) -> Result<Self, String> {
        Self::new(index).ok_or_else(|| format!("buffer id {index} is not below {MAX_BUFFERS}"))
    }
}

impl From<BufferId> for u8 {
    fn from(id: BufferId) -> u8 {
        id.0
    }
}

/// An area of a framebuffer, in pixels: never empty and never reaching past [`MAX_DIMENSION`],
/// also when decoded. Whether it fits its buffer is checked against the buffer
/// ([`BufferGeometry::check_rect`]), which the endpoints do before a frame is handed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RectWire", into = "RectWire")]
pub struct DamageRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

impl DamageRect {
    /// The rectangle at `x`,`y` of `width` × `height` pixels, if it is not empty and lies within
    /// [`MAX_DIMENSION`] on both axes.
    pub fn new(x: u32, y: u32, width: u32, height: u32) -> Option<Self> {
        let fits = |start: u32, len: u32| {
            len > 0
                && start
                    .checked_add(len)
                    .is_some_and(|end| end <= MAX_DIMENSION)
        };
        (fits(x, width) && fits(y, height)).then_some(Self {
            x,
            y,
            width,
            height,
        })
    }

    /// The whole of `geometry`. Valid without a check: a geometry's sides are 1 to
    /// [`MAX_DIMENSION`], exactly what a rectangle at the origin needs.
    pub(crate) fn covering(geometry: &BufferGeometry) -> Self {
        Self {
            x: 0,
            y: 0,
            width: geometry.width(),
            height: geometry.height(),
        }
    }

    /// Left edge.
    pub fn x(&self) -> u32 {
        self.x
    }

    /// Top edge.
    pub fn y(&self) -> u32 {
        self.y
    }

    /// Width, at least 1.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Height, at least 1.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The smallest rectangle that covers both.
    pub fn union(&self, other: &DamageRect) -> DamageRect {
        // Both lie within MAX_DIMENSION, so the right and bottom edges fit a u32 and so does the
        // union; it is not empty because neither is.
        let left = self.x.min(other.x);
        let top = self.y.min(other.y);
        let right = (self.x + self.width).max(other.x + other.width);
        let bottom = (self.y + self.height).max(other.y + other.height);
        DamageRect {
            x: left,
            y: top,
            width: right - left,
            height: bottom - top,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct RectWire {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

impl TryFrom<RectWire> for DamageRect {
    type Error = &'static str;

    fn try_from(r: RectWire) -> Result<Self, &'static str> {
        DamageRect::new(r.x, r.y, r.width, r.height)
            .ok_or("damage rectangle is empty or outside the largest screen")
    }
}

impl From<DamageRect> for RectWire {
    fn from(r: DamageRect) -> Self {
        RectWire {
            x: r.x,
            y: r.y,
            width: r.width,
            height: r.height,
        }
    }
}

/// The confinement a worker achieved, sent in [`FromWorker::Ready`]: **facts, never a verdict**.
/// The main process works out from them which walls stand (the file system, the network) and so
/// whether the session may start (ARCHITECTURE section 2.2) and what the session header says.
///
/// One variant per system. A worker that reports another system's is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SandboxReport {
    /// Landlock, seccomp and namespaces.
    Linux {
        /// Landlock's state.
        landlock: LandlockStatus,
        /// Whether the seccomp-bpf filter is installed.
        seccomp: bool,
        /// The worker's namespaces.
        namespaces: NamespaceStatus,
    },
    /// A container, a restricted token, a job and mitigation policies.
    Windows {
        /// The process runs in an AppContainer.
        container: bool,
        /// How many capabilities its container has.
        capabilities: u16,
        /// Its token is restricted, and the one it started with was given up.
        restricted: bool,
        /// It is in a job with the limits it must have.
        job: bool,
        /// The policies in force: bits of [`report_bits::windows`].
        mitigations: u32,
        /// What was tried and refused as it must be: bits of [`report_bits::windows`].
        tried: u8,
    },
    /// A Seatbelt profile.
    Macos {
        /// The profile is in force.
        profile: bool,
        /// What was tried and refused as it must be: bits of [`report_bits::macos`].
        tried: u8,
    },
}

/// The bits of [`SandboxReport`], with the values of the `sandbox` crate's facts
/// (`WindowsFacts`, `MacosFacts`), which a worker copies into its report as they are. A bit that is
/// not named here means nothing and is ignored.
pub mod report_bits {
    /// The bits of [`SandboxReport::Windows`](super::SandboxReport::Windows).
    pub mod windows {
        /// `mitigations`: no call into the window part of the kernel.
        pub const MITIGATION_NO_WIN32K: u32 = 1;
        /// `mitigations`: no new executable memory.
        pub const MITIGATION_NO_DYNAMIC_CODE: u32 = 1 << 1;
        /// `mitigations`: no child process.
        pub const MITIGATION_NO_CHILD_PROCESS: u32 = 1 << 2;
        /// `mitigations`: only libraries that Microsoft signed.
        pub const MITIGATION_SIGNED_LIBRARIES: u32 = 1 << 3;
        /// `mitigations`: no extension points.
        pub const MITIGATION_NO_EXTENSION_POINTS: u32 = 1 << 4;
        /// `tried`: a file of the system could no longer be opened.
        pub const TRIED_SYSTEM_FILE: u8 = 1;
        /// `tried`: executable memory was refused.
        pub const TRIED_DYNAMIC_CODE: u8 = 1 << 1;
        /// `tried`: the system said that the container is a less privileged one. Missing when this
        /// Windows does not know the question; no wall rests on it.
        pub const SAID_LESS_PRIVILEGED: u8 = 1 << 2;
    }

    /// The bits of [`SandboxReport::Macos`](super::SandboxReport::Macos).
    pub mod macos {
        /// `tried`: a file of the system could not be opened.
        pub const TRIED_SYSTEM_FILE: u8 = 1;
        /// `tried`: a file in the home folder could not be opened.
        pub const TRIED_HOME: u8 = 1 << 1;
        /// `tried`: a connection was refused.
        pub const TRIED_CONNECTION: u8 = 1 << 2;
        /// `tried`: a program could not be started.
        pub const TRIED_PROGRAM: u8 = 1 << 3;
    }
}

/// The state of a worker's namespaces (user, mount, IPC, network, UTS and cgroup, entered by the
/// worker itself; there is no PID namespace).
///
/// `step` names the set-up step that failed by a number the worker and the main process agree on
/// (`asya_connect_worker::namespace_step`), so no text travels; `errno` is the kernel's error
/// number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NamespaceStatus {
    /// The worker's policy did without namespaces.
    NotUsed,
    /// The namespaces could not be entered (user namespaces are not available): no wall.
    NotEntered {
        /// The step that failed.
        step: u8,
        /// The kernel's error number.
        errno: i32,
    },
    /// The namespaces were entered, so the worker has no network, but the empty root could not be
    /// made: the file system is not walled off by them.
    NetworkOnly {
        /// The step that failed.
        step: u8,
        /// The kernel's error number.
        errno: i32,
    },
    /// The whole namespace wall: no network, an empty read-only root holding only the allowed
    /// folders.
    Full,
}

/// Landlock's state in a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LandlockStatus {
    /// Landlock is not enforced (the kernel lacks it, or its ABI is below what Asya Connect
    /// requires).
    NotEnforced,
    /// Enforced at this ABI version.
    Enforced {
        /// The Landlock ABI version in force.
        abi: u8,
    },
}

/// Why a worker stopped, sent in [`FromWorker::Fatal`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FatalReport {
    /// The kind of failure, for the sentence the interface shows.
    pub kind: FatalKind,
    /// Technical detail for Show log. Written by the worker, which may be compromised: shown as
    /// plain text only, and never containing credentials or session content.
    pub detail: BoundedString<MAX_FATAL_DETAIL_BYTES>,
}

/// The kinds of fatal worker failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FatalKind {
    /// The worker could not confine itself.
    SandboxSetup,
    /// The main process sent something the worker cannot accept.
    Protocol,
    /// A bug in the worker (a panic, an impossible state).
    Internal,
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::folder::tests::{arb_answer, arb_request};
    use crate::shm::PixelFormat;

    fn arb_buffer_id() -> impl Strategy<Value = BufferId> {
        (0..MAX_BUFFERS).prop_filter_map("in range", BufferId::new)
    }

    fn arb_rect() -> impl Strategy<Value = DamageRect> {
        (0..MAX_DIMENSION, 0..MAX_DIMENSION)
            .prop_flat_map(|(x, y)| {
                (
                    Just(x),
                    Just(y),
                    1..=MAX_DIMENSION - x,
                    1..=MAX_DIMENSION - y,
                )
            })
            .prop_filter_map("valid", |(x, y, width, height)| {
                DamageRect::new(x, y, width, height)
            })
    }

    fn arb_geometry() -> impl Strategy<Value = BufferGeometry> {
        (1..=MAX_DIMENSION, 1..=MAX_DIMENSION).prop_filter_map("within byte limit", |(w, h)| {
            BufferGeometry::new(w, h, PixelFormat::Xrgb8888).ok()
        })
    }

    fn arb_namespaces() -> impl Strategy<Value = NamespaceStatus> {
        prop_oneof![
            Just(NamespaceStatus::NotUsed),
            (any::<u8>(), any::<i32>())
                .prop_map(|(step, errno)| NamespaceStatus::NotEntered { step, errno }),
            (any::<u8>(), any::<i32>())
                .prop_map(|(step, errno)| NamespaceStatus::NetworkOnly { step, errno }),
            Just(NamespaceStatus::Full),
        ]
    }

    fn arb_report() -> impl Strategy<Value = SandboxReport> {
        let linux = (
            prop_oneof![
                Just(LandlockStatus::NotEnforced),
                any::<u8>().prop_map(|abi| LandlockStatus::Enforced { abi })
            ],
            any::<bool>(),
            arb_namespaces(),
        )
            .prop_map(|(landlock, seccomp, namespaces)| SandboxReport::Linux {
                landlock,
                seccomp,
                namespaces,
            });
        let windows = (
            any::<bool>(),
            any::<u16>(),
            any::<bool>(),
            any::<bool>(),
            any::<u32>(),
            any::<u8>(),
        )
            .prop_map(
                |(container, capabilities, restricted, job, mitigations, tried)| {
                    SandboxReport::Windows {
                        container,
                        capabilities,
                        restricted,
                        job,
                        mitigations,
                        tried,
                    }
                },
            );
        let macos = (any::<bool>(), any::<u8>())
            .prop_map(|(profile, tried)| SandboxReport::Macos { profile, tried });
        prop_oneof![linux, windows, macos]
    }

    fn arb_fatal() -> impl Strategy<Value = FatalReport> {
        (
            prop_oneof![
                Just(FatalKind::SandboxSetup),
                Just(FatalKind::Protocol),
                Just(FatalKind::Internal)
            ],
            ".{0,300}",
        )
            .prop_map(|(kind, text)| FatalReport {
                kind,
                detail: BoundedString::truncating(&text),
            })
    }

    fn arb_to_worker() -> impl Strategy<Value = ToWorker> {
        prop_oneof![
            any::<u32>().prop_map(|version| ToWorker::Hello { version }),
            any::<u64>().prop_map(|nonce| ToWorker::Ping { nonce }),
            Just(ToWorker::Shutdown),
            any::<u32>().prop_map(|id| ToWorker::Stream { id: SocketId(id) }),
            arb_buffer_id().prop_map(|buffer| ToWorker::BufferReleased { buffer }),
            (
                any::<u32>(),
                prop_oneof![
                    Just(StreamEnd::Closed),
                    Just(StreamEnd::Reset),
                    Just(StreamEnd::TimedOut),
                    Just(StreamEnd::Other)
                ]
            )
                .prop_map(|(id, why)| ToWorker::StreamEnded {
                    id: SocketId(id),
                    why
                }),
            (arb_buffer_id(), arb_geometry())
                .prop_map(|(id, geometry)| ToWorker::Buffer { id, geometry }),
            arb_answer().prop_map(ToWorker::FolderAnswer),
        ]
    }

    fn arb_from_worker() -> impl Strategy<Value = FromWorker> {
        prop_oneof![
            any::<u32>().prop_map(|version| FromWorker::HelloAck { version }),
            arb_report().prop_map(|sandbox| FromWorker::Ready { sandbox }),
            any::<u64>().prop_map(|nonce| FromWorker::Pong { nonce }),
            arb_fatal().prop_map(|report| FromWorker::Fatal { report }),
            arb_geometry().prop_map(|geometry| FromWorker::NeedBuffers { geometry }),
            (
                arb_buffer_id(),
                proptest::collection::vec(arb_rect(), 0..=MAX_DAMAGE_RECTS)
            )
                .prop_filter_map("bounded", |(buffer, rects)| {
                    BoundedVec::new(rects)
                        .ok()
                        .map(|rects| FromWorker::Damage { buffer, rects })
                }),
            arb_request().prop_map(FromWorker::FolderRequest),
            any::<u32>().prop_map(|id| FromWorker::Took { id: SocketId(id) }),
        ]
    }

    proptest! {
        #[test]
        fn to_worker_round_trips(message in arb_to_worker()) {
            let bytes = message.encode();
            prop_assert!(bytes.is_ok());
            let bytes = bytes.unwrap_or_default();
            prop_assert!(bytes.len() <= MAX_PACKET_BYTES);
            prop_assert_eq!(ToWorker::decode(&bytes).ok(), Some(message));
        }

        #[test]
        fn from_worker_round_trips(message in arb_from_worker()) {
            let bytes = message.encode();
            prop_assert!(bytes.is_ok());
            let bytes = bytes.unwrap_or_default();
            prop_assert!(bytes.len() <= MAX_PACKET_BYTES);
            prop_assert_eq!(FromWorker::decode(&bytes).ok(), Some(message));
        }

        #[test]
        fn arbitrary_bytes_never_panic_the_decoders(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            // Any outcome but a panic is fine; a success must re-encode to the same message, in
            // no more bytes (postcard also accepts over-long varints, see the module docs).
            if let Ok(message) = ToWorker::decode(&bytes) {
                let encoded = message.encode().unwrap_or_default();
                prop_assert!(encoded.len() <= bytes.len());
                prop_assert_eq!(ToWorker::decode(&encoded).ok(), Some(message));
            }
            if let Ok(message) = FromWorker::decode(&bytes) {
                let encoded = message.encode().unwrap_or_default();
                prop_assert!(encoded.len() <= bytes.len());
                prop_assert_eq!(FromWorker::decode(&encoded).ok(), Some(message));
            }
        }

        #[test]
        fn a_hello_is_readable_whatever_follows(version in any::<u32>(), tail in proptest::collection::vec(any::<u8>(), 0..64)) {
            let mut bytes = ToWorker::Hello { version }.encode().unwrap_or_default();
            bytes.extend_from_slice(&tail);
            prop_assert_eq!(hello_version(&bytes), Some(version));
        }
    }

    #[test]
    fn the_hellos_are_frozen() {
        // Variant 0, then the version as a varint: what every version of Asya Connect can read.
        assert_eq!(
            ToWorker::Hello { version: 1 }.encode().ok(),
            Some(vec![0, 1])
        );
        assert_eq!(
            FromWorker::HelloAck { version: 300 }.encode().ok(),
            Some(vec![0, 0xac, 0x02])
        );
        assert_eq!(hello_version(&[0, 0xac, 0x02]), Some(300));
        assert_eq!(hello_version(&[1, 1]), None);
        assert_eq!(hello_version(&[]), None);
    }

    #[test]
    fn the_largest_messages_fit_a_packet() -> Result<(), Error> {
        let rect = DamageRect {
            x: MAX_DIMENSION - 1,
            y: MAX_DIMENSION - 1,
            width: 1,
            height: 1,
        };
        let damage = FromWorker::Damage {
            buffer: BufferId(MAX_BUFFERS - 1),
            rects: BoundedVec::new(vec![rect; MAX_DAMAGE_RECTS])?,
        };
        let fatal = FromWorker::Fatal {
            report: FatalReport {
                kind: FatalKind::Internal,
                detail: BoundedString::new("\u{10ffff}".repeat(MAX_FATAL_DETAIL_BYTES / 4))?,
            },
        };
        for message in [damage, fatal] {
            let bytes = message.encode()?;
            assert!(
                bytes.len() <= MAX_PACKET_BYTES,
                "{} is {} bytes",
                message.name(),
                bytes.len()
            );
        }
        Ok(())
    }

    #[test]
    fn an_over_long_varint_decodes_to_the_same_value() {
        // The fuzzers' first find: 16383 with a redundant final continuation byte.
        assert_eq!(
            ToWorker::decode(&[0, 0xff, 0xff, 0x00]).ok(),
            Some(ToWorker::Hello { version: 16383 })
        );
        assert_eq!(
            ToWorker::Hello { version: 16383 }.encode().ok(),
            Some(vec![0, 0xff, 0x7f])
        );
    }

    #[test]
    fn damage_rect_construction_and_union() {
        assert!(DamageRect::new(0, 0, 0, 1).is_none());
        assert!(DamageRect::new(0, 0, 1, 0).is_none());
        assert!(DamageRect::new(MAX_DIMENSION, 0, 1, 1).is_none());
        assert!(DamageRect::new(u32::MAX, 0, 2, 1).is_none());
        let a = DamageRect::new(1, 2, 3, 4);
        let b = DamageRect::new(10, 0, 1, 1);
        assert_eq!(
            a.zip(b).map(|(a, b)| a.union(&b)),
            DamageRect::new(1, 0, 10, 6)
        );
        let corner = DamageRect::new(MAX_DIMENSION - 1, MAX_DIMENSION - 1, 1, 1);
        let origin = DamageRect::new(0, 0, 1, 1);
        assert_eq!(
            corner.zip(origin).map(|(a, b)| a.union(&b)),
            DamageRect::new(0, 0, MAX_DIMENSION, MAX_DIMENSION)
        );
    }

    #[test]
    fn trailing_bytes_are_refused() {
        assert!(matches!(
            ToWorker::decode(&[2, 0]),
            Err(Error::TrailingBytes { extra: 1 })
        ));
    }

    #[test]
    fn out_of_range_values_are_refused_while_decoding() {
        // BufferReleased (variant 4) with buffer id 2.
        assert!(ToWorker::decode(&[4, MAX_BUFFERS]).is_err());
        assert!(ToWorker::decode(&[4, MAX_BUFFERS - 1]).is_ok());
        // Damage (variant 5), buffer 0, one rectangle of width 0.
        assert!(FromWorker::decode(&[5, 0, 1, 0, 0, 0, 1]).is_err());
        // Damage with a rectangle reaching past MAX_DIMENSION: x = 16384 (varint 0x80 0x80 0x01).
        assert!(FromWorker::decode(&[5, 0, 1, 0x80, 0x80, 0x01, 0, 1, 1]).is_err());
        assert!(FromWorker::decode(&[5, 0, 1, 0, 0, 1, 1]).is_ok());
        // An unknown variant.
        assert!(ToWorker::decode(&[8]).is_err());
        assert!(FromWorker::decode(&[8]).is_err());
    }

    #[test]
    fn a_fatal_report_keeps_its_number() -> Result<(), Error> {
        // The worker's panic hook has it ready in its encoded form.
        let fatal = FromWorker::Fatal {
            report: FatalReport {
                kind: FatalKind::Internal,
                detail: BoundedString::default(),
            },
        };
        assert_eq!(fatal.encode()?, [3, 2, 0]);
        Ok(())
    }

    #[test]
    fn handle_counts() -> Result<(), Error> {
        let id = SocketId(0);
        assert_eq!(ToWorker::Stream { id }.handle_count(), StreamHandles::COUNT);
        assert_eq!(ToWorker::Shutdown.handle_count(), 0);
        let why = StreamEnd::Reset;
        assert_eq!(ToWorker::StreamEnded { id, why }.handle_count(), 0);
        let buffer = ToWorker::Buffer {
            id: BufferId(0),
            geometry: BufferGeometry::new(1, 1, PixelFormat::Xrgb8888)?,
        };
        assert_eq!(buffer.handle_count(), 1);
        for (result, count) in [(FolderResult::Opened, 1), (FolderResult::Done, 0)] {
            let answer = ToWorker::FolderAnswer(FolderAnswer { id: 1, result });
            assert_eq!(answer.handle_count(), count);
        }
        Ok(())
    }
}
