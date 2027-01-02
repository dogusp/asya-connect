//! Typed errors. None of them carries a key, a host name from a file, or server text beyond
//! algorithm names, and those pass through [`algorithm_name`] first, so they are safe to log
//! and to show. A path, which can hold the user's name, is in the value and in neither the message nor
//! the [`Debug`](std::fmt::Debug) form: the interface shows it beside the message.

use std::fmt;
use std::io;
use std::path::PathBuf;

use asya_connect_fs::{FsError, Unsafe};

use crate::store::NotUpdated;

/// A key or certificate could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The blob is larger than [`crate::MAX_KEY_BLOB`].
    #[error("the key is {len} bytes, more than the {max} allowed")]
    TooLarge {
        /// Its length (approximate when it came as Base64).
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The SSH encoding is malformed.
    #[error("the key is malformed")]
    Malformed(#[source] ssh_key::Error),
    /// A `.pub`-style line does not have a type and a Base64 field.
    #[error("the key line does not have a type and a key")]
    NotOneLine,
    /// The Base64 field is not valid Base64.
    #[error("the key is not valid Base64")]
    BadBase64,
    /// The type named on the line is not the type encoded in the key.
    #[error("the line says {named} but the key is {encoded}")]
    TypeMismatch {
        /// The type the line names.
        named: String,
        /// The type inside the key.
        encoded: String,
    },
    /// A certificate was given where a plain key was expected.
    #[error("a certificate was given where a plain key was expected")]
    UnexpectedCertificate,
    /// A key type OpenSSH 10.6 does not use for host keys (DSA, which OpenSSH 10 removed, or a
    /// type unknown to us).
    #[error("the key type {0} is not supported")]
    UnsupportedType(String),
    /// An RSA key shorter than 1,024 or longer than 16,384 bits, which OpenSSH 10.6 refuses to
    /// read (`sshkey_check_rsa_length`, `SSHBUF_MAX_BIGNUM`).
    #[error("the RSA key has {bits} bits, outside the 1024 to 16384 OpenSSH reads")]
    RsaKeyLength {
        /// The size of its modulus.
        bits: u64,
    },
    /// The certificate's CA key is not a usable plain key.
    #[error("the certificate authority's key is not supported")]
    BadCertificateAuthority,
    /// More than 256 principals (OpenSSH's `SSHKEY_CERT_MAX_PRINCIPALS`).
    #[error("the certificate lists too many names")]
    TooManyPrincipals,
    /// The certificate's key id or one of its names has a NUL character before its end, which
    /// OpenSSH refuses (`sshbuf_get_cstring`): a C program would read a shorter text than the
    /// CA signed.
    #[error("the certificate has a name with a NUL character in it")]
    NulInCertificate,
    /// The CA signature does not verify over the certificate.
    #[error("the certificate's signature is not valid")]
    BadCertificateSignature,
}

/// The system's error, for a [`KnownHostsError`]'s source. A path is not part of it.
pub(crate) fn source_of(error: FsError) -> io::Error {
    match error {
        FsError::Unsafe(found) => io::Error::new(io::ErrorKind::PermissionDenied, found.why),
        error => error.into(),
    }
}

/// A known_hosts file could not be read or written.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum KnownHostsError {
    /// Reading a file failed (a missing file is not an error: it has no entries).
    #[error("could not read a known hosts file")]
    Read {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: io::Error,
    },
    /// A file is larger than [`crate::MAX_FILE_SIZE`].
    #[error("a known hosts file is larger than {max} bytes")]
    FileTooLarge {
        /// The file.
        path: PathBuf,
        /// The limit.
        max: u64,
    },
    /// Writing Asya Connect's own file failed; the previous file is unchanged.
    #[error("could not save the known hosts")]
    Write {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: io::Error,
    },
    /// The folder of Asya Connect's own file, or one above it, belongs to another user or can be
    /// changed by others: they could put a file with keys of theirs in its place, and a false
    /// server would be known. The file is neither read nor written then, and nothing is decided.
    /// (OpenSSH's server ignores such files, `StrictModes`; its client does not look.) Which folder it
    /// is, is in the value; the message names both ways out.
    #[error(
        "the known hosts are not used, as somebody else could change them: their folder, or one \
         above it, {}; let only yourself change that folder, or keep the file in another one",
        .0.why
    )]
    UnsafeFolder(Unsafe),
    /// Asya Connect's own file belongs to another user or can be changed by others: a key in it may be
    /// theirs, and one that changed may have been taken out. It is neither read nor written, and
    /// nothing is decided. One that others can only read is used: known hosts are no secret.
    #[error(
        "the known hosts are not used, as somebody else could have changed them: the file {}; look \
         through it, then let only yourself change it",
        .0.why
    )]
    UnsafeFile(Unsafe),
    /// The disk of Asya Connect's own file does not keep who may open a file (FAT and exFAT; on macOS
    /// also a disk set to ignore ownership), so everybody could change it. It is neither read nor
    /// written.
    #[error(
        "the known hosts are not used: their disk does not keep who may change a file; keep them \
         on another disk"
    )]
    NoPrivateDisk {
        /// The file.
        path: PathBuf,
    },
    /// The system's answer to replacing Asya Connect's own file was lost, as when a server goes away:
    /// it is the version before or the new one, whole in both cases, and which one could not be seen.
    /// Checking the host again, when the disk answers, shows it; trying again is safe.
    #[error(
        "it could not be seen whether the known hosts were saved: the disk or its server did not \
         answer"
    )]
    SaveUnknown {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: io::Error,
    },
    /// Asya Connect's own file has lines that cannot be read, one of which may be about this host
    /// ([`crate::Verdict::OwnFileDamaged`]). Nothing was written. [`crate::KnownHosts::repair`] moves
    /// those lines away.
    #[error(
        "the known hosts have damaged lines, one of which may be about this host; its key is not \
         saved"
    )]
    OwnFileDamaged,
    /// The damaged lines are not those the user was shown any more. Nothing was written; show them
    /// again.
    #[error("the damaged lines of the known hosts changed in the meantime; look at them again")]
    DamageChangedMeanwhile,
    /// A host name or alias is empty, longer than 1,024 bytes, or holds whitespace, control
    /// characters or brackets.
    #[error("the host name is not valid")]
    InvalidHostName,
    /// The host name cannot be written to a known_hosts file: it is empty, too long, or holds
    /// a character OpenSSH refuses to record (`@?*#[]|'"\`, spaces, commas, control
    /// characters). The key can still be trusted for this connection only.
    #[error("this host name cannot be saved in known hosts")]
    UnsavableHostName,
    /// A key could not be encoded for writing.
    #[error("the key could not be written")]
    Key(#[from] KeyError),
    /// Other writers of Asya Connect's known_hosts (threads of this process or other Asya Connect
    /// processes) kept this one waiting for more than ten seconds. Nothing was written; trying
    /// again is safe.
    #[error("the known hosts file is busy; try again")]
    Busy,
    /// "Trust" was asked for a host whose saved key is now a different one (another Asya Connect
    /// window, or the user, saved it in between). Nothing was written; the host-key-changed
    /// screen and [`crate::KnownHosts::replace`] decide that case.
    #[error("another key was saved for this host in the meantime")]
    KeyChangedMeanwhile,
    /// "Trust" was asked for a key that is revoked for this host. Nothing was written.
    #[error("this key is revoked for this host")]
    KeyRevoked,
    /// A key that the server announced can no longer be added: a condition under which it was remembered
    /// does not hold any more. Nothing was saved.
    #[error("the new key cannot be added any more: {0}")]
    NotAdded(NotUpdated),
    /// A `RevokedHostKeys` file is set but cannot be read or is not a valid key revocation
    /// list or key list. Like OpenSSH, no host key is accepted then.
    #[error("a revoked keys file cannot be used: {reason}")]
    RevokedKeysFile {
        /// The file.
        path: PathBuf,
        /// Why (a fixed description, never file contents).
        reason: String,
    },
}

impl fmt::Debug for KnownHostsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut with = |name: &str, field: &str, value: &dyn fmt::Debug| {
            f.debug_struct(name)
                .field(field, value)
                .finish_non_exhaustive()
        };
        match self {
            Self::Read { source, .. } => with("Read", "source", source),
            Self::FileTooLarge { max, .. } => with("FileTooLarge", "max", max),
            Self::Write { source, .. } => with("Write", "source", source),
            Self::UnsafeFolder(found) => with("UnsafeFolder", "why", &found.why),
            Self::UnsafeFile(found) => with("UnsafeFile", "why", &found.why),
            Self::SaveUnknown { source, .. } => with("SaveUnknown", "source", source),
            Self::Key(error) => with("Key", "error", error),
            Self::RevokedKeysFile { reason, .. } => with("RevokedKeysFile", "reason", reason),
            Self::NotAdded(why) => with("NotAdded", "why", why),
            Self::NoPrivateDisk { .. } => f.write_str("NoPrivateDisk"),
            Self::OwnFileDamaged => f.write_str("OwnFileDamaged"),
            Self::DamageChangedMeanwhile => f.write_str("DamageChangedMeanwhile"),
            Self::InvalidHostName => f.write_str("InvalidHostName"),
            Self::UnsavableHostName => f.write_str("UnsavableHostName"),
            Self::Busy => f.write_str("Busy"),
            Self::KeyChangedMeanwhile => f.write_str("KeyChangedMeanwhile"),
            Self::KeyRevoked => f.write_str("KeyRevoked"),
        }
    }
}

/// A server- or file-chosen algorithm name made safe to show: kept when it is 1 to 64
/// characters of `A-Z a-z 0-9 @ . _ + -` (every name OpenSSH defines), else `unknown`.
#[must_use]
pub fn algorithm_name(name: &str) -> String {
    let safe = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'+' | b'-'));
    if safe {
        name.to_owned()
    } else {
        "unknown".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_fs::UnsafeWhy;

    use super::*;

    #[test]
    fn no_error_says_where_the_file_is() {
        let path = || PathBuf::from("home/somebody/known_hosts");
        let found = || Unsafe {
            path: path(),
            why: UnsafeWhy::OthersMayWrite,
        };
        let source = || source_of(FsError::Unsafe(found()));
        for error in [
            KnownHostsError::Read {
                path: path(),
                source: source(),
            },
            KnownHostsError::FileTooLarge {
                path: path(),
                max: 1,
            },
            KnownHostsError::Write {
                path: path(),
                source: source(),
            },
            KnownHostsError::UnsafeFolder(found()),
            KnownHostsError::UnsafeFile(found()),
            KnownHostsError::NoPrivateDisk { path: path() },
            KnownHostsError::SaveUnknown {
                path: path(),
                source: source(),
            },
            KnownHostsError::RevokedKeysFile {
                path: path(),
                reason: "damaged".to_owned(),
            },
        ] {
            let source = std::error::Error::source(&error).map(ToString::to_string);
            let text = format!("{error} {error:?} {source:?}");
            assert!(!text.contains("somebody"), "{text}");
        }
    }

    #[test]
    fn algorithm_names_are_escaped() {
        assert_eq!(algorithm_name("ssh-ed25519"), "ssh-ed25519");
        assert_eq!(
            algorithm_name("sk-ecdsa-sha2-nistp256@openssh.com"),
            "sk-ecdsa-sha2-nistp256@openssh.com"
        );
        for bad in ["", "a b", "a\u{1b}[2J", "\u{202e}x", "a/b", &"a".repeat(65)] {
            assert_eq!(algorithm_name(bad), "unknown", "{bad:?}");
        }
    }
}
