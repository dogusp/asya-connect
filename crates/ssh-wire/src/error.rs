//! Why a message is none. No error says what was in it.

/// Why bytes are not a message, or a message cannot be sent.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    /// The bytes are not an encoded message, or a field is over its bound.
    #[error("malformed message")]
    Decode(#[source] CodecError),

    /// A message could not be encoded.
    #[error("message could not be encoded")]
    Encode(#[source] CodecError),

    /// A message is larger than what one `Protocol` message may hold.
    #[error("a message of {len} bytes, at most {max} are allowed")]
    TooLarge {
        /// Its size.
        len: usize,
        /// [`asya_connect_ipc::MAX_PROTOCOL_BYTES`].
        max: usize,
    },

    /// Bytes that belong to no message follow one.
    #[error("{extra} bytes after the end of the message")]
    TrailingBytes {
        /// How many.
        extra: usize,
    },

    /// A field holds what no message may say.
    #[error("{field} is not allowed")]
    Value {
        /// The field and what is wrong with it, in words of ours.
        field: &'static str,
    },

    /// What came beside a message is not what belongs to it.
    #[error("message {message} came with the wrong thing beside it")]
    Companion {
        /// The message's name.
        message: &'static str,
    },
}

/// What the encoding says went wrong. Opaque, so that it stays an implementation detail; its text
/// names the failure.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CodecError(pub(crate) postcard::Error);
