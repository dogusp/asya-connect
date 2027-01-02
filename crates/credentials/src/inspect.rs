//! What a private key is, before it is saved: for the editor of the user's own vault, which shows its kind
//! and its fingerprint and says at once when a passphrase doesn't open it.
//!
//! The same reader as for signing in, so that what is accepted here works there. Nothing secret comes out:
//! the key that was opened is dropped, and wiped, before the answer is given.

use std::sync::Arc;

use asya_connect_hostkeys::PublicKey;
use asya_connect_vault::SecretBytes;
use tokio::task::spawn_blocking;

use crate::key::{self, KeyProblem};
use crate::signing::HeldKey;

/// What is known of a private key. None of it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyFacts {
    /// Its public key, for its kind and fingerprint. `None` for a file that says it only once it is open
    /// (an encrypted `PRIVATE KEY` of OpenSSL).
    pub public: Option<PublicKey>,
    /// Whether it needs a passphrase.
    pub has_passphrase: bool,
}

/// Why nothing is known of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InspectError {
    /// What is wrong with the key, or that the passphrase doesn't open it.
    #[error(transparent)]
    Key(#[from] KeyProblem),
    /// The program is ending.
    #[error("it was interrupted")]
    Interrupted,
}

/// Looks at `key`, as it was in a file or on the clipboard. With a `passphrase` a key that has one is opened
/// too, which takes as long and as much memory as its maker wanted: one key at a time in the whole program,
/// on a thread of its own, and who stops waiting for its turn leaves the queue. A key that has none is not
/// asked about it.
///
/// # Errors
/// [`KeyProblem`]: it is none that Asya Connect signs in with, or [`KeyProblem::WrongPassphrase`].
pub async fn inspect_key(
    key: Arc<SecretBytes>,
    passphrase: Option<Arc<SecretBytes>>,
) -> Result<KeyFacts, InspectError> {
    // Also without a passphrase the numbers of an RSA key are looked over, which takes a moment.
    let read = spawn_blocking(move || key::read(key.expose_secret()))
        .await
        .map_err(|_| InspectError::Interrupted)??;
    let key = HeldKey::new(read, Vec::new());
    let has_passphrase = key.is_locked();
    if let Some(passphrase) = passphrase.filter(|_| has_passphrase) {
        key.unlock(&passphrase)
            .await
            .ok_or(InspectError::Interrupted)??;
    }
    Ok(KeyFacts {
        public: key.public(),
        has_passphrase,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::tests::{PASSPHRASE, encrypted, encrypted_pkcs8, encrypted_public};
    use crate::key::vectors::vector;

    async fn look(key: &[u8], passphrase: Option<&[u8]>) -> Result<KeyFacts, InspectError> {
        let secret = |bytes: &[u8]| Arc::new(SecretBytes::copy_from(bytes));
        inspect_key(secret(key), passphrase.map(secret)).await
    }

    fn public(line: &[u8]) -> PublicKey {
        PublicKey::from_openssh(std::str::from_utf8(line).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn a_key_says_what_it_is() {
        let plain = look(vector("ssh-key/id_ed25519"), None).await.unwrap();
        let expected = public(vector("ssh-key/id_ed25519.pub"));
        assert_eq!(plain.public, Some(expected));
        assert!(!plain.has_passphrase);
        // A passphrase for a key that has none opens nothing and is no error.
        let again = look(vector("ssh-key/id_ed25519"), Some(b"made up")).await;
        assert_eq!(again, Ok(plain));

        let locked = look(encrypted(), None).await.unwrap();
        assert_eq!(locked.public, Some(public(encrypted_public())));
        assert!(locked.has_passphrase);
    }

    #[tokio::test]
    async fn only_the_right_passphrase_opens_it() {
        let wrong = Err(InspectError::Key(KeyProblem::WrongPassphrase));
        for key in [encrypted(), encrypted_pkcs8()] {
            assert_eq!(look(key, Some(b"hunter43")).await, wrong);
            assert_eq!(look(key, Some(b"")).await, wrong);
            let opened = look(key, Some(PASSPHRASE)).await.unwrap();
            assert!(opened.has_passphrase && opened.public.is_some());
        }
        // It says which one it is only then.
        let locked = look(encrypted_pkcs8(), None).await.unwrap();
        assert_eq!(locked.public, None);
    }

    #[tokio::test]
    async fn what_is_no_key_is_named() {
        for (text, problem) in [
            (&b"made up"[..], KeyProblem::NotAKey),
            (encrypted_public(), KeyProblem::IsPublic),
            (vector("ssh-key/id_dsa_1024"), KeyProblem::TooWeak),
        ] {
            let refused = look(text, Some(PASSPHRASE)).await;
            assert_eq!(refused, Err(InspectError::Key(problem)));
        }
    }

    /// What the interface logs or shows of it has nothing of the key.
    #[tokio::test]
    async fn the_facts_hold_no_secret() {
        let facts = look(encrypted(), Some(PASSPHRASE)).await.unwrap();
        let shown = format!("{facts:?}");
        assert!(!shown.contains("hunter42") && !shown.contains("PRIVATE"));
    }
}
