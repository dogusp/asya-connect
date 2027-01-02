//! The numbers and bytes that several messages use.

use std::ops::RangeInclusive;

use asya_connect_ipc::{BoundedBytes, BoundedString};
use serde::{Deserialize, Serialize};

use crate::codec::require;
use crate::error::WireError;

/// The most questions of a server at once, and so the most answers.
pub const MAX_PROMPTS: usize = 8;

/// The most terminals of one session.
pub const MAX_TERMINALS: u8 = 4;

/// The most tunnels of one session.
pub const MAX_TUNNELS: u16 = 64;

/// One connection of this session. It rises with each reconnect; a message about an older one is
/// dropped.
pub type Attempt = u32;

/// One step of signing in, within an attempt.
pub type Step = u32;

/// A public key or a certificate in the form SSH sends it (RFC 4253 section 6.6). One of no bytes is
/// refused in every message, encoding and decoding.
pub type KeyBlob = BoundedBytes<{ 32 * 1024 }>;

/// The bytes a session's identifier can have: it is the hash of the first key exchange (RFC 4253
/// section 7.2), from SHA-1 to SHA-512. Ours end with SHA-256, SHA-384 or SHA-512; a session that is
/// bound to the user's agent can be another program's.
pub const SESSION_ID: RangeInclusive<usize> = 20..=64;

/// A signature in the form SSH sends it, never of no bytes, as [`KeyBlob`]. ML-DSA-87 with P-384 needs about 4.8 KiB, RSA with 16,384
/// bits 2 KiB.
pub type SignatureBlob = BoundedBytes<{ 8 * 1024 }>;

/// Both begin with the name of their kind (RFC 4253 section 6.6), so none is empty. What else is wrong
/// with one, its parser finds.
pub(crate) fn check_blob<const MAX: usize>(blob: &BoundedBytes<MAX>) -> Result<(), WireError> {
    require(!blob.is_empty(), "a key or a signature of no bytes")
}

/// The name of an algorithm (RFC 4251 section 6).
pub type Algorithm = BoundedString<64>;

/// A path on the server, in the server's bytes: not text, and not in any known encoding.
pub type RemotePath = BoundedBytes<4096>;

/// The name of one thing in a folder of the server, in the server's bytes.
pub type RemoteName = BoundedBytes<1024>;

/// A terminal of the session, below [`MAX_TERMINALS`]. Given by the main process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TerminalId(pub u8);

/// A tunnel of the session, below [`MAX_TUNNELS`]. Given by the main process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TunnelKey(pub u16);

/// A listing, a transfer or a change of files. Given by the main process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JobId(pub u32);

impl TerminalId {
    pub(crate) fn check(self) -> Result<(), WireError> {
        require(self.0 < MAX_TERMINALS, "a terminal's number over the limit")
    }
}

impl TunnelKey {
    pub(crate) fn check(self) -> Result<(), WireError> {
        require(self.0 < MAX_TUNNELS, "a tunnel's number over the limit")
    }
}

/// Refuses what is no algorithm's name: RFC 4251 section 6 wants 1 to 64 printable ASCII characters
/// without a comma or a space.
pub(crate) fn check_algorithm(name: &Algorithm) -> Result<(), WireError> {
    let fits = |byte: u8| byte.is_ascii_graphic() && byte != b',';
    require(
        !name.is_empty() && name.bytes().all(fits),
        "the name of an algorithm",
    )
}

/// Refuses a path that is empty or holds a NUL, which no file system can have.
pub(crate) fn check_path(path: &RemotePath) -> Result<(), WireError> {
    require(
        !path.is_empty() && !path.contains(&0),
        "a path that is empty or holds a NUL",
    )
}

/// Refuses a host or an address that is empty or holds a NUL.
pub(crate) fn check_host(host: &str) -> Result<(), WireError> {
    require(
        !host.is_empty() && !host.contains('\0'),
        "a host that is empty or holds a NUL",
    )
}
