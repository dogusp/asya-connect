//! What is known of a private key before it is saved: the one place where the vault's editor looks into one.
//!
//! So far only the first line is looked at, which tells a key from what people choose by mistake. The reader
//! of `asya-connect-credentials` (`key.rs` there) knows more. Once it gives that out, it is asked here and
//! nowhere else: [`look`] then fills [`KeyFacts::text`], and [`secret_of`](super::credentials) asks it
//! whether the passphrase opens the key before the two are saved, and refuses with
//! [`Problem::wrong_passphrase`].

use crate::view::vault::Problem;

/// What the editor shows of a key that waits to be saved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct KeyFacts {
    /// Its kind and its fingerprint, "ED25519 SHA256:…"; empty while nobody can read them.
    pub(super) text: String,
}

/// Looks at `key`, as it was in the file or on the clipboard.
///
/// # Errors
/// It is no private key in a form that Asya Connect reads.
pub(super) fn look(key: &[u8]) -> Result<KeyFacts, Problem> {
    if is_private_key(key) {
        Ok(KeyFacts::default())
    } else {
        Err(Problem::not_a_private_key())
    }
}

/// Whether there is a private key in `text`, by its first line, in one of the forms that Asya Connect reads.
fn is_private_key(text: &[u8]) -> bool {
    text.trim_ascii_start().starts_with(b"PuTTY-User-Key-File-")
        || text
            .split(|byte| *byte == b'\n')
            .map(<[u8]>::trim_ascii)
            .any(|line| line.starts_with(b"-----BEGIN ") && line.ends_with(b"PRIVATE KEY-----"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_private_key_is_told_from_what_people_choose_by_mistake() {
        for key in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nmade up\n-----END OPENSSH PRIVATE KEY-----\n",
            "Bag Attributes\r\n-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nmade up\r\n",
            "-----BEGIN RSA PRIVATE KEY-----\nmade up",
            "PuTTY-User-Key-File-3: ssh-ed25519\n",
        ] {
            assert!(look(key.as_bytes()).is_ok(), "{key}");
        }
        for other in [
            "",
            "ssh-ed25519 AAAAmadeup operator@example.com\n",
            "-----BEGIN CERTIFICATE-----\nmade up\n",
            "---- BEGIN SSH2 PUBLIC KEY ----\n",
            "-----BEGIN PUBLIC KEY-----\n",
            "the words PRIVATE KEY----- in a letter\n",
        ] {
            let refused = look(other.as_bytes()).err().map(|problem| problem.kind);
            assert_eq!(refused, Some("notAPrivateKey"), "{other}");
        }
    }
}
