//! Windows: generic credentials of Credential Manager, kept for this user on this computer
//! (`CRED_PERSIST_LOCAL_MACHINE`, so they do not roam to other computers of a domain).
//!
//! What it cannot do:
//!
//! - **It does not keep a secret from other programs of the user**: every one of them can read every
//!   generic credential, without a question. It keeps them from other users and from whoever has only
//!   the disk.
//! - It has one secret under a key, never several, and is never locked, so nothing is ever asked.
//! - A secret has at most [`MAX_SECRET_BYTES`], in two entries ([`super::parts`]). While the second of
//!   two is replaced the old secret is gone already; a crash right then leaves none.
//! - Windows copies what is written and read through its own processes; those copies are not ours to
//!   wipe. The buffer that comes back is wiped.

use std::io;
use std::sync::Arc;

use blake2::{Blake2b256, Digest};
use windows_sys::Win32::Foundation::{
    ERROR_NO_SUCH_LOGON_SESSION, ERROR_NOT_SUPPORTED, ERROR_SERVICE_DISABLED,
};
use windows_sys::Win32::Security::Credentials::{CRED_MAX_STRING_LENGTH, CRED_MAX_USERNAME_LENGTH};
use zeroize::Zeroizing;

use super::blocking::{Blocking, Found, Slots};
use super::{Prompting, SecretKey, SecretStoreError, StoredSecrets, parts};
use crate::context::Context;
use crate::raw;

pub(super) const MAX_SECRET_BYTES: usize = parts::MAX_SECRET_BYTES;

pub(super) const UNAVAILABLE: &str = "Windows keeps no credentials in this session (Credential \
     Manager): an administrator switched it off, or this is not an ordinary sign-in";

#[derive(Debug)]
pub(super) struct Store(Blocking<Credentials>);

#[derive(Debug)]
struct Credentials {
    suffix: Arc<str>,
}

impl Store {
    pub(super) async fn open(context: &Context) -> Result<Self, SecretStoreError> {
        Ok(Self(Blocking::new(Credentials {
            suffix: Arc::clone(&context.suffix),
        })))
    }

    pub(super) async fn store(
        &self,
        key: &SecretKey,
        label: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError> {
        self.0.store(key, label, secret).await
    }

    pub(super) async fn unlock_default(&self) -> Result<(), SecretStoreError> {
        self.0.unlock_default().await
    }

    pub(super) async fn load(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        self.0.load(key, prompting).await
    }

    pub(super) async fn load_all(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<StoredSecrets, SecretStoreError> {
        self.0.load_all(key, prompting).await
    }

    pub(super) async fn delete(
        &self,
        key: &SecretKey,
        which: impl Fn(Result<&[u8], &SecretStoreError>) -> bool + Send + Sync,
        prompting: Prompting,
    ) -> Result<bool, SecretStoreError> {
        self.0.delete(key, which, prompting).await
    }
}

/// The names of the two entries: `AsyaConnect:VaultToken:<hex>`, and with `:2` behind it. The number
/// is the BLAKE2b-256 of what tells the secret from others; Windows allows many names, but not every
/// character that an address may have.
fn targets(suffix: &str, key: &SecretKey) -> (String, String) {
    let mut hasher = Blake2b256::new();
    for (_, value) in key.attributes() {
        // With its length, so that no two keys give the same bytes.
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    }
    let number: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let kind = key.schema().rsplit('.').next().unwrap_or_default();
    let first = format!("AsyaConnect{suffix}:{kind}:{number}");
    let second = format!("{first}:2");
    (first, second)
}

/// The text, cut to fewer than `limit` units of UTF-16.
fn cut(text: &str, limit: u32) -> String {
    let mut left = limit as usize;
    text.chars()
        .take_while(|c| {
            let fits = left > c.len_utf16();
            left = left.saturating_sub(c.len_utf16());
            fits
        })
        .collect()
}

impl Slots for Credentials {
    /// There is one under a key.
    type Entry = ();

    fn read(
        &self,
        key: &SecretKey,
        _prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        let (first, second) = targets(&self.suffix, key);
        let Some(first) = raw::read_credential(&first).map_err(sort)? else {
            return Ok(None);
        };
        let damaged = |_| SecretStoreError::Damaged;
        let second = if parts::needs_second(&first).map_err(damaged)? {
            raw::read_credential(&second).map_err(sort)?
        } else {
            None
        };
        let second = second.as_ref().map(|part| part.as_slice());
        parts::join(&first, second).map(Some).map_err(damaged)
    }

    fn read_all(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Found<()>, SecretStoreError> {
        match self.read(key, prompting) {
            Ok(secret) => Ok(secret.map(|secret| ((), Ok(secret))).into_iter().collect()),
            Err(error) if error.is_about_item() => Ok(vec![((), Err(error))]),
            Err(error) => Err(error),
        }
    }

    fn write(&self, key: &SecretKey, label: &str, secret: &[u8]) -> Result<(), SecretStoreError> {
        let (first, second) = targets(&self.suffix, key);
        let parts = parts::split(secret).ok_or(SecretStoreError::TooLarge)?;
        // Whose it is, for the user who looks at it in Credential Manager.
        let names: Vec<&str> = key.attributes().iter().map(|(_, v)| v.as_str()).collect();
        let comment = asya_connect_model::sanitize_line(&names.join(" "));
        let comment = cut(&comment, CRED_MAX_STRING_LENGTH);
        let label = cut(label, CRED_MAX_USERNAME_LENGTH);
        if let Some(part) = &parts.second {
            raw::write_credential(&second, &label, &comment, part).map_err(sort)?;
        }
        if let Err(error) = raw::write_credential(&first, &label, &comment, &parts.first) {
            if parts.second.is_some() {
                // It belongs to no first part now. That it stays when this fails too changes nothing
                // about the answer; the next store or deletion takes it away.
                let _ = raw::delete_credential(&second);
            }
            return Err(sort(error));
        }
        if parts.second.is_none() {
            // What an older, longer secret left.
            raw::delete_credential(&second).map_err(|error| SecretStoreError::OldRemains {
                source: error.into(),
            })?;
        }
        Ok(())
    }

    fn remove(
        &self,
        key: &SecretKey,
        _chosen: Vec<()>,
        _prompting: Prompting,
    ) -> Result<bool, SecretStoreError> {
        let (first, second) = targets(&self.suffix, key);
        // The first goes first: without it the second is worth nothing. Both are tried.
        let removed = raw::delete_credential(&first);
        let rest = raw::delete_credential(&second);
        let removed = removed.map_err(sort)?;
        rest.map_err(sort)?;
        Ok(removed)
    }

    fn unlock(&self) -> Result<(), SecretStoreError> {
        Ok(())
    }
}

fn sort(error: io::Error) -> SecretStoreError {
    match error.raw_os_error().map(i32::cast_unsigned) {
        Some(ERROR_NO_SUCH_LOGON_SESSION | ERROR_NOT_SUPPORTED | ERROR_SERVICE_DISABLED) => {
            SecretStoreError::Unavailable
        }
        _ => SecretStoreError::failed(error),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use tokio::time::timeout;

    use super::super::SecretStore;
    use super::*;
    use crate::PlatformContext;

    #[test]
    fn an_entry_is_named_after_its_kind_and_a_number() {
        let key = SecretKey::vault_token("https://vault.example:8200", Some("team"));
        let (first, second) = targets("", &key);
        let number = first
            .strip_prefix("AsyaConnect:VaultToken:")
            .unwrap_or_default();
        assert_eq!(number.len(), 64);
        assert!(number.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(second, format!("{first}:2"));
        // The same bytes, divided in another way, are another secret.
        let other = SecretKey::vault_token("https://vault.example:8200t", Some("eam"));
        assert_ne!(targets("", &other).0, first);
        assert!(targets("-test", &key).0.starts_with("AsyaConnect-test:"));
    }

    #[test]
    fn texts_are_cut_to_what_windows_takes() {
        assert_eq!(cut("abc", 10), "abc");
        assert_eq!(cut("abcdef", 4), "abc");
        // A letter outside the first plane takes two units and is never cut in half.
        assert_eq!(cut("ab\u{1f600}c", 4), "ab");
    }

    /// In the user's Credential Manager, under a name of this run's own, and taken away again.
    #[tokio::test]
    async fn nothing_of_a_long_secret_stays_behind() -> Result<(), Box<dyn std::error::Error>> {
        let suffix = format!("-test{}", std::process::id());
        let key = SecretKey::vault_token("https://vault.example:8200", None);
        let (first, second) = targets(&suffix, &key);
        let credentials = Credentials {
            suffix: suffix.into(),
        };
        let store = Blocking::new(credentials);
        let long = vec![b'x'; parts::MAX_SECRET_BYTES];

        store.store(&key, "Vault", &long).await?;
        assert!(raw::read_credential(&second)?.is_some());
        store.store(&key, "Vault", b"short").await?;
        assert!(raw::read_credential(&second)?.is_none());

        // The first part went in another way, for example in Credential Manager itself.
        store.store(&key, "Vault", &long).await?;
        assert!(raw::delete_credential(&first)?);
        assert!(!store.delete(&key, |_| true, Prompting::Never).await?);
        assert!(raw::read_credential(&second)?.is_none());
        Ok(())
    }

    /// Opened as the application opens them, once per use.
    #[tokio::test]
    async fn two_stores_of_the_process_never_meet() -> Result<(), Box<dyn std::error::Error>> {
        let name = format!("turns{}", std::process::id());
        let context = PlatformContext::separate(Path::new(""), &name).await?;
        let (late, next) = (
            SecretStore::open(&context).await?,
            SecretStore::open(&context).await?,
        );
        let key = SecretKey::vault_token("https://vault.example:8200", None);
        // As a call that nobody waits for any more.
        let still_at_it = late.0.0.occupy().await;
        let waited = timeout(
            Duration::from_millis(200),
            next.delete(&key, |_| true, Prompting::Never),
        );
        assert!(waited.await.is_err(), "it did not wait for the other store");
        drop(still_at_it);
        assert!(!next.delete(&key, |_| true, Prompting::Never).await?);
        Ok(())
    }
}
