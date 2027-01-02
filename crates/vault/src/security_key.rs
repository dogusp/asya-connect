//! What a security key has to do with the vault (docs/VAULT-FORMAT.md, "The security key slots").
//!
//! This crate never talks to a security key: it says what to ask one for ([`SecurityKeySlot`]) and
//! takes its answer ([`SecurityKeySecret`]). Asking is `asya-connect-fido`'s job.
//!
//! The answer is a 32-byte value that only that key gives, only for the slot's salt, and only after
//! the key's PIN. An HPKE key pair (RFC 9180) is derived from it, and the vault key is sealed to
//! the public half, so a new vault key can be sealed for every security key while none of them is
//! plugged in. The public half is kept inside the encrypted contents.

use std::fmt;

use crate::contents::MAX_NAME_CHARS;
use crate::error::VaultError;
use crate::secret::{KEY_LEN, Key32};
use crate::text::{self, Rule};

/// The relying party id every security key is asked with: the application's id. It is part of the
/// format, as a key answers differently for another one.
///
/// No web page can ask a key with it: a browser accepts only the page's own domain.
pub const SECURITY_KEY_RP_ID: &str = "io.github.dogusp.AsyaConnect";
/// The most security keys a vault takes.
pub const MAX_SECURITY_KEYS: usize = 8;
/// The longest name of a security key, in characters (Unicode scalar values).
pub const MAX_SECURITY_KEY_NAME_CHARS: usize = 64;
/// The longest credential id, in bytes (CTAP 2.2, and what WebAuthn allows).
pub const MAX_CREDENTIAL_ID_BYTES: usize = 1023;
/// The length of a slot's salt in bytes.
pub const SECURITY_KEY_SALT_LEN: usize = 32;
/// The length of a slot's id in bytes.
const ID_LEN: usize = 16;

const _: () = assert!(MAX_SECURITY_KEY_NAME_CHARS <= MAX_NAME_CHARS);

/// The identity of a security key's slot: 16 random bytes, kept when it is renamed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecurityKeyId([u8; ID_LEN]);

impl SecurityKeyId {
    pub(crate) fn random() -> Result<Self, VaultError> {
        crate::crypto::random().map(Self)
    }

    /// The id from its bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The id's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }
}

impl fmt::Display for SecurityKeyId {
    /// 32 lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for SecurityKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecurityKeyId({self})")
    }
}

/// One security key that opens the vault, as the vault file tells anybody who reads it: nothing here
/// is secret. It is all that is needed to ask the key.
#[derive(Clone, PartialEq, Eq)]
pub struct SecurityKeySlot {
    pub(crate) id: SecurityKeyId,
    pub(crate) name: String,
    pub(crate) salt: [u8; SECURITY_KEY_SALT_LEN],
    pub(crate) credential_id: Vec<u8>,
}

impl SecurityKeySlot {
    /// The slot's id, to open the vault with.
    #[must_use]
    pub const fn id(&self) -> SecurityKeyId {
        self.id
    }

    /// The name the user gave the key. Until the vault is open nobody vouches for it: whoever can
    /// write the vault file can change it (the vault then refuses to open). It is always one line of
    /// plain text.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The input of the key's `prf`, not secret: what the key is asked about.
    #[must_use]
    pub const fn salt(&self) -> &[u8; SECURITY_KEY_SALT_LEN] {
        &self.salt
    }

    /// The credential the key made for this vault.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }
}

impl fmt::Debug for SecurityKeySlot {
    /// The id only: the name is the user's, the credential tells one key from another.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityKeySlot")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// A security key to add ([`crate::Vault::add_security_key`]): what it made, and its answer.
#[derive(Debug)]
pub struct NewSecurityKey<'a> {
    /// The name the user gives it: 1 to [`MAX_SECURITY_KEY_NAME_CHARS`] characters, unlike the
    /// names of the vault's other keys.
    pub name: &'a str,
    /// The random salt it was asked with.
    pub salt: [u8; SECURITY_KEY_SALT_LEN],
    /// The credential it made, 1 to [`MAX_CREDENTIAL_ID_BYTES`] bytes.
    pub credential_id: &'a [u8],
    /// Its answer.
    pub secret: &'a SecurityKeySecret,
}

/// A security key's answer for a slot's salt: what opens the vault in place of the password. Wiped
/// when dropped, never printed.
pub struct SecurityKeySecret(Key32);

impl SecurityKeySecret {
    /// The length of the answer in bytes.
    pub const LEN: usize = KEY_LEN;

    /// Copies the answer. The caller wipes its own copy.
    #[must_use]
    pub fn copy_from(bytes: &[u8; KEY_LEN]) -> Self {
        let mut key = Key32::zeroed();
        key.expose_mut().copy_from_slice(bytes);
        Self(key)
    }

    pub(crate) fn key(&self) -> &Key32 {
        &self.0
    }
}

impl fmt::Debug for SecurityKeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Whether `name` is a security key's name under `rule`: 1 to [`MAX_SECURITY_KEY_NAME_CHARS`]
/// characters of one plain line, no white space at either end.
pub(crate) fn is_name(name: &str, rule: Rule) -> bool {
    let chars = name.chars().count();
    (1..=MAX_SECURITY_KEY_NAME_CHARS).contains(&chars)
        && name.trim() == name
        && text::first_problem(name, false, rule).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for good in [
            "Blue key",
            "k",
            "\u{15f}irket anahtar\u{131}",
            &"x".repeat(64),
        ] {
            assert!(is_name(good, Rule::Write), "{good}");
            assert!(is_name(good, Rule::Read), "{good}");
        }
        for bad in [
            "",
            " ",
            " a",
            "a ",
            "a\nb",
            "a\u{202e}b",
            "a\u{7}",
            &"x".repeat(65),
        ] {
            assert!(!is_name(bad, Rule::Write), "{bad:?}");
            assert!(!is_name(bad, Rule::Read), "{bad:?}");
        }
        // Which characters draw nothing follows the writer's Unicode version: see `text`.
        assert!(!is_name("a\u{200B}b", Rule::Write));
        assert!(is_name("a\u{200B}b", Rule::Read));
    }

    #[test]
    fn nothing_private_is_printed() {
        let secret = SecurityKeySecret::copy_from(&[0x41; 32]);
        assert_eq!(format!("{secret:?}"), "[redacted]");
        let slot = SecurityKeySlot {
            id: SecurityKeyId::from_bytes([0xab; 16]),
            name: "Blue key".into(),
            salt: [1; 32],
            credential_id: vec![2; 64],
        };
        let printed = format!("{slot:?}");
        assert!(printed.contains(&"ab".repeat(16)), "{printed}");
        assert!(!printed.contains("Blue"), "{printed}");
        assert!(!printed.contains("2, 2"), "{printed}");
        let new = NewSecurityKey {
            name: "k",
            salt: [0; 32],
            credential_id: b"c",
            secret: &secret,
        };
        assert!(format!("{new:?}").contains("[redacted]"));
    }
}
