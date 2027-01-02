//! What the fuzz targets in `fuzz/` need to reach the readers behind an encryption. Only with the
//! feature `fuzzing`, which the product never enables.

pub use asya_connect_model::{
    Connection, ConnectionIndex, CredentialName, SourceConnections, SourceId,
};

use crate::mremoteng::{DEFAULT_PASSWORD, NOT_PROTECTED, encrypt};

/// A whole mRemoteNG file with full-file encryption around `nodes`, as mRemoteNG writes one under
/// its built-in password: what the reader sees inside is exactly `nodes`.
#[must_use]
pub fn mremoteng_full_file(nodes: &str) -> Option<String> {
    let protected = encrypt(NOT_PROTECTED, DEFAULT_PASSWORD, 1000, 1)?;
    let body = encrypt(nodes, DEFAULT_PASSWORD, 1000, 2)?;
    Some(format!(
        "<mrng:Connections xmlns:mrng=\"http://mremoteng.org\" EncryptionEngine=\"AES\" \
         BlockCipherMode=\"GCM\" KdfIterations=\"1000\" FullFileEncryption=\"true\" \
         Protected=\"{protected}\" ConfVersion=\"2.7\">{body}</mrng:Connections>"
    ))
}
