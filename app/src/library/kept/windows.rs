//! Windows: a path is 16-bit units, which need not be valid text. Each is kept as two bytes, the
//! lower one first.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

pub(super) fn to_bytes(path: &OsStr) -> Vec<u8> {
    path.encode_wide().flat_map(u16::to_le_bytes).collect()
}

/// `None` for half a unit.
pub(super) fn from_bytes(bytes: Vec<u8>) -> Option<OsString> {
    let (units, rest) = bytes.as_chunks::<2>();
    let units: Vec<u16> = units.iter().copied().map(u16::from_le_bytes).collect();
    rest.is_empty().then(|| OsString::from_wide(&units))
}
