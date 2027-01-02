//! From a message to bytes and back, the same for both directions.

use asya_connect_ipc::{MAX_PROTOCOL_BYTES, ProtocolBytes};
use postcard::ser_flavors::Size;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{CodecError, WireError};

/// What a message's types cannot say about it.
pub(crate) trait Check {
    /// Refuses a value no message may have.
    fn check(&self) -> Result<(), WireError>;
}

/// `Ok` if `holds`, or the error that names `field`.
pub(crate) fn require(holds: bool, field: &'static str) -> Result<(), WireError> {
    if holds {
        Ok(())
    } else {
        Err(WireError::Value { field })
    }
}

/// How many bytes `value` takes inside a message.
pub(crate) fn encoded_size<T: Serialize>(value: &T) -> Result<usize, WireError> {
    postcard::serialize_with_flavor(value, Size::default())
        .map_err(|error| WireError::Encode(CodecError(error)))
}

pub(crate) fn encode<T: Serialize + Check>(message: &T) -> Result<ProtocolBytes, WireError> {
    message.check()?;
    // Counted first and then written into memory of exactly that size: a buffer that grows leaves
    // copies of what it held behind.
    let len = encoded_size(message)?;
    if len > MAX_PROTOCOL_BYTES {
        return Err(WireError::TooLarge {
            len,
            max: MAX_PROTOCOL_BYTES,
        });
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    postcard::to_slice(message, &mut bytes)
        .map_err(|error| WireError::Encode(CodecError(error)))?;
    ProtocolBytes::new(std::mem::take(&mut *bytes)).map_err(|error| WireError::TooLarge {
        len: error.len,
        max: error.max,
    })
}

pub(crate) fn decode<T>(bytes: &[u8]) -> Result<T, WireError>
where
    T: for<'de> Deserialize<'de> + Check,
{
    // The envelope has the same bound; a caller without one gets no further either.
    if bytes.len() > MAX_PROTOCOL_BYTES {
        return Err(WireError::TooLarge {
            len: bytes.len(),
            max: MAX_PROTOCOL_BYTES,
        });
    }
    let (message, rest) = postcard::take_from_bytes::<T>(bytes)
        .map_err(|error| WireError::Decode(CodecError(error)))?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes { extra: rest.len() });
    }
    message.check()?;
    Ok(message)
}
