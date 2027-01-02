//! Linux: browsers write `user.xdg.origin.url`, which says where a file is from and warns nobody. It
//! would put a server's address on the disk for nothing in return, so there is no mark here. What
//! protects is that no file arrives executable.

use std::fs::File;

use super::Marked;
use crate::error::FsError;

#[allow(
    clippy::unnecessary_wraps,
    reason = "the same function can fail on the other systems"
)]
pub(super) fn mark(_file: &File) -> Result<Marked, FsError> {
    Ok(Marked::NotOffered)
}
