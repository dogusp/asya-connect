//! Credentials found in an imported file. They never become part of a connection or a source:
//! each is a [`FoundSecret`] that wipes itself when dropped and prints as `[REDACTED]`, which the
//! interface offers to keep in the user's vault (ARCHITECTURE 3.3). While a file is read they are
//! gathered in a [`SecretPool`], each once.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

use asya_connect_model::{CredentialName, KeyPath, UserName};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::limits::{MAX_SECRET_BYTES, MAX_SECRETS, MAX_SECRETS_BYTES};
use crate::report::CredentialProblem;

/// What a found secret is, in the vault's terms (docs/VAULT-FORMAT.md 4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretKind {
    /// A password (a vault `password` entry), with the user it signs in as when the file names
    /// one.
    Password {
        /// The user.
        user: Option<UserName>,
    },
    /// The passphrase of a private key kept in a file (a vault `key_passphrase` entry).
    KeyPassphrase {
        /// The key file, as the connection names it.
        key_file: KeyPath,
    },
}

/// A password or passphrase found in an imported file.
pub struct FoundSecret {
    /// What it is.
    pub kind: SecretKind,
    /// The secret itself: 1 to [`MAX_SECRET_BYTES`] bytes of text.
    pub value: SecretString,
    /// A credential name to offer for it: the name of the connection (or the file's own
    /// credential entry) it came from, unique within the import.
    pub suggested_name: CredentialName,
}

impl std::fmt::Debug for FoundSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FoundSecret")
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .field("suggested_name", &self.suggested_name)
            .finish()
    }
}

/// A secret read from a file, before it is checked: owned, wiped when dropped.
pub(crate) struct RawSecret(Zeroizing<String>);

impl std::fmt::Debug for RawSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RawSecret([REDACTED])")
    }
}

impl RawSecret {
    /// Takes `text`.
    pub(crate) fn new(text: &str) -> Self {
        Self(Zeroizing::new(text.to_owned()))
    }

    /// Takes decrypted bytes, if they are UTF-8 text.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        std::str::from_utf8(bytes).ok().map(Self::new)
    }

    /// The text.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the vault can keep it: 1 to [`MAX_SECRET_BYTES`] bytes.
    pub(crate) fn is_usable(&self) -> bool {
        (1..=MAX_SECRET_BYTES).contains(&self.0.len())
    }

    /// As a [`SecretString`]; the copy is exact in size, so nothing is left behind by a
    /// reallocation, and this one is wiped when dropped.
    pub(crate) fn to_secret(&self) -> SecretString {
        SecretString::from(Box::<str>::from(self.0.as_str()))
    }
}

/// A secret in the pool.
pub(crate) struct Pooled {
    pub(crate) kind: SecretKind,
    pub(crate) value: SecretString,
    /// The name the file has for it, if it has one of its own (a credential entry, the folder
    /// it is inherited from).
    pub(crate) suggested: Option<String>,
}

/// The found secrets of one import, each once: the same kind with the same value is one
/// credential. Finding one again looks only at those with the same hash, under a key drawn for
/// this pool, so a file cannot make every lookup go through all of them.
#[derive(Default)]
pub(crate) struct SecretPool {
    secrets: Vec<Pooled>,
    by_hash: HashMap<u64, Vec<usize>>,
    hasher: RandomState,
    bytes: usize,
    /// How many values were compared.
    #[cfg(test)]
    comparisons: usize,
}

impl SecretPool {
    /// The index of the secret, added if it is new and there is room.
    pub(crate) fn add(
        &mut self,
        kind: SecretKind,
        value: &RawSecret,
        suggested: Option<&str>,
    ) -> Result<usize, CredentialProblem> {
        let mut hasher = self.hasher.build_hasher();
        kind.hash(&mut hasher);
        value.as_str().hash(&mut hasher);
        let same_hash = self.by_hash.entry(hasher.finish()).or_default();
        for &at in same_hash.iter() {
            #[cfg(test)]
            {
                self.comparisons += 1;
            }
            if self.secrets.get(at).is_some_and(|known| {
                known.kind == kind && known.value.expose_secret() == value.as_str()
            }) {
                return Ok(at);
            }
        }
        let bytes = self.bytes.saturating_add(value.as_str().len());
        if self.secrets.len() >= MAX_SECRETS || bytes > MAX_SECRETS_BYTES {
            return Err(CredentialProblem::TooMany);
        }
        let at = self.secrets.len();
        self.secrets.push(Pooled {
            kind,
            value: value.to_secret(),
            suggested: suggested.map(str::to_owned),
        });
        same_hash.push(at);
        self.bytes = bytes;
        Ok(at)
    }

    /// The secrets, by index, to be taken one by one.
    pub(crate) fn into_secrets(self) -> Vec<Option<Pooled>> {
        self.secrets.into_iter().map(Some).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_found_secret_does_not_print() {
        let secret = FoundSecret {
            kind: SecretKind::Password { user: None },
            value: RawSecret::new("hunter2").to_secret(),
            suggested_name: CredentialName::new("web").unwrap(),
        };
        let shown = format!("{secret:?}");
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("REDACTED"));
    }

    #[test]
    fn usable_secrets_fit_the_vault() {
        assert!(!RawSecret::new("").is_usable());
        assert!(RawSecret::new("x").is_usable());
        assert!(RawSecret::new(&"x".repeat(MAX_SECRET_BYTES)).is_usable());
        assert!(!RawSecret::new(&"x".repeat(MAX_SECRET_BYTES + 1)).is_usable());
        assert!(RawSecret::from_bytes(&[0xff, 0xfe]).is_none());
    }

    fn password(user: Option<&str>) -> SecretKind {
        SecretKind::Password {
            user: user.map(|u| UserName::new(u).unwrap()),
        }
    }

    #[test]
    fn a_secret_is_kept_once_per_kind_and_value() {
        let mut pool = SecretPool::default();
        let value = RawSecret::new("hunter2");
        let first = pool.add(password(Some("alice")), &value, Some("office"));
        assert_eq!(first, Ok(0));
        assert_eq!(pool.add(password(Some("alice")), &value, None), Ok(0));
        assert_eq!(pool.add(password(Some("bob")), &value, None), Ok(1));
        assert_eq!(
            pool.add(password(Some("alice")), &RawSecret::new("other"), None),
            Ok(2)
        );
        let secrets = pool.into_secrets();
        assert_eq!(
            secrets[0].as_ref().unwrap().suggested.as_deref(),
            Some("office")
        );
        assert_eq!(secrets.len(), 3);
    }

    #[test]
    fn many_different_secrets_of_one_length_are_not_compared_with_each_other() {
        let mut pool = SecretPool::default();
        for n in 0..MAX_SECRETS {
            let value = RawSecret::new(&format!("{n:08}"));
            assert_eq!(pool.add(password(None), &value, None), Ok(n));
        }
        // Two values of one 64-bit hash are possible, not likely; a scan would be 50 million.
        assert!(pool.comparisons < 10, "{} comparisons", pool.comparisons);
        assert_eq!(
            pool.add(password(None), &RawSecret::new("one more"), None),
            Err(CredentialProblem::TooMany)
        );
        assert_eq!(
            pool.add(password(None), &RawSecret::new("00000007"), None),
            Ok(7),
            "a full pool still knows what it has"
        );
    }

    #[test]
    fn the_secrets_together_are_bounded() {
        let mut pool = SecretPool::default();
        let mut kept = 0;
        for n in 0..(MAX_SECRETS_BYTES / MAX_SECRET_BYTES + 2) {
            let value = RawSecret::new(&format!("{n:0width$}", width = MAX_SECRET_BYTES));
            kept += usize::from(pool.add(password(None), &value, None).is_ok());
        }
        assert_eq!(kept, MAX_SECRETS_BYTES / MAX_SECRET_BYTES);
    }
}
