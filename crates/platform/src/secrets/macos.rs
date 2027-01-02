//! macOS: generic passwords in the user's default keychain, which is the login keychain unless they
//! chose another.
//!
//! It is the file-based keychain and not the newer one of iOS: that one is only for programs signed
//! with a paid certificate of Apple's (`errSecMissingEntitlement` otherwise), and Asya Connect has an
//! ad-hoc signature (docs/PORT.md 5.5).
//!
//! What it cannot do:
//!
//! - **The system asks again after every update**: the keychain remembers the program by its
//!   signature, and an ad-hoc one is of that one build. Until the user allows it again a read in the
//!   background is [`SecretStoreError::Locked`].
//! - It has one secret under a key. Only the default keychain is read: after the user made another one
//!   the default, what is in the old one is not found and not deleted.
//! - A question that the user leaves open longer than five minutes cannot be taken back: we stop
//!   waiting, and a later answer still counts.
//! - Whether questions may be asked is one setting of the whole process. Nothing else in the main
//!   process uses the keychain, and calls here come one after the other.
//! - What the system's own libraries copy of a secret is freed, and not wiped.

use std::path::PathBuf;

use core_foundation::data::CFData;
use security_framework::base::Error;
use security_framework::item::{
    ItemAddOptions, ItemAddValue, ItemClass, ItemSearchOptions, Location,
};
use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};
use zeroize::Zeroizing;

use super::blocking::{Blocking, Slots};
use super::{Prompting, SecretKey, SecretStoreError, StoredSecrets};
use crate::context::Context;

pub(super) const MAX_SECRET_BYTES: usize = 64 * 1024;

pub(super) const UNAVAILABLE: &str = "the keychain does not answer in this session; sign in to this Mac and start Asya Connect again";

/// `SecBase.h`. The names are Apple's, without their prefix.
mod code {
    pub(super) const USER_CANCELED: i32 = -128;
    pub(super) const NOT_AVAILABLE: i32 = -25291;
    pub(super) const AUTH_FAILED: i32 = -25293;
    pub(super) const NO_SUCH_KEYCHAIN: i32 = -25294;
    pub(super) const ITEM_NOT_FOUND: i32 = -25300;
    pub(super) const NO_DEFAULT_KEYCHAIN: i32 = -25307;
    pub(super) const INTERACTION_NOT_ALLOWED: i32 = -25308;
    pub(super) const INTERACTION_REQUIRED: i32 = -25315;
}

#[derive(Debug)]
pub(super) struct Store(Blocking<Keychain>);

#[derive(Debug)]
struct Keychain {
    /// A keychain of its own, for tests; otherwise the user's default.
    file: Option<PathBuf>,
    suffix: String,
}

impl Store {
    pub(super) async fn open(context: &Context) -> Result<Self, SecretStoreError> {
        Ok(Self(Blocking::new(Keychain {
            file: None,
            suffix: context.suffix.to_string(),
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

/// The account of an entry: the names of the key with a space between them. A space inside one is
/// written as in an address, so that no two keys have the same account.
fn account(key: &SecretKey) -> String {
    let names: Vec<String> = key
        .attributes()
        .iter()
        .map(|(_, name)| name.replace('%', "%25").replace(' ', "%20"))
        .collect();
    names.join(" ").trim_end_matches(' ').to_owned()
}

/// Keeps the system from asking the user anything, until the answer is dropped; `None` when it may.
///
/// **Rests on M5**: that a read which would ask then fails at once with
/// `errSecInteractionNotAllowed`, also when the question is whether this program may read and not
/// only when the keychain is locked. If it does not, background reads have to go.
fn m5_without_questions(
    prompting: Prompting,
) -> Result<Option<KeychainUserInteractionLock>, SecretStoreError> {
    match prompting {
        Prompting::Allowed => Ok(None),
        Prompting::Never => SecKeychain::disable_user_interaction()
            .map(Some)
            .map_err(sort),
    }
}

impl Keychain {
    fn open(&self) -> Result<SecKeychain, SecretStoreError> {
        match &self.file {
            None => SecKeychain::default(),
            Some(file) => SecKeychain::open(file),
        }
        .map_err(sort)
    }

    fn service(&self, key: &SecretKey) -> String {
        format!("{}{}", key.schema(), self.suffix)
    }
}

impl Slots for Keychain {
    fn read(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        let _quiet = m5_without_questions(prompting)?;
        match self
            .open()?
            .find_generic_password(&self.service(key), &account(key))
        {
            Ok((secret, _item)) if secret.len() > MAX_SECRET_BYTES => {
                Err(SecretStoreError::TooLarge)
            }
            Ok((secret, _item)) => Ok(Some(Zeroizing::new(secret.to_vec()))),
            Err(error) if error.code() == code::ITEM_NOT_FOUND => Ok(None),
            Err(error) => Err(sort(error)),
        }
    }

    fn write(&self, key: &SecretKey, label: &str, secret: &[u8]) -> Result<(), SecretStoreError> {
        let keychain = self.open()?;
        let (service, account) = (self.service(key), account(key));
        // Changing an entry keeps what the user allowed for it; deleting it and adding another would
        // lose that, and the secret too if the adding failed.
        match keychain.find_generic_password(&service, &account) {
            Ok((old, mut item)) => {
                drop(old);
                item.set_password(secret).map_err(sort)
            }
            Err(error) if error.code() == code::ITEM_NOT_FOUND => {
                let mut options = ItemAddOptions::new(ItemAddValue::Data {
                    class: ItemClass::generic_password(),
                    data: CFData::from_buffer(secret),
                });
                options
                    .set_service(&service)
                    .set_account_name(&account)
                    .set_label(label)
                    .set_location(Location::FileKeychain(keychain));
                options.add().map_err(sort)
            }
            Err(error) => Err(sort(error)),
        }
    }

    fn remove(&self, key: &SecretKey, prompting: Prompting) -> Result<bool, SecretStoreError> {
        let _quiet = m5_without_questions(prompting)?;
        let keychain = self.open()?;
        let mut search = ItemSearchOptions::new();
        search
            .keychains(&[keychain])
            .class(ItemClass::generic_password())
            .service(&self.service(key))
            .account(&account(key));
        match search.delete() {
            Ok(()) => Ok(true),
            Err(error) if error.code() == code::ITEM_NOT_FOUND => Ok(false),
            Err(error) => Err(sort(error)),
        }
    }

    fn unlock(&self) -> Result<(), SecretStoreError> {
        // Without a password the system asks for it; an unlocked keychain is left as it is.
        self.open()?.unlock(None).map_err(sort)
    }
}

fn sort(error: Error) -> SecretStoreError {
    match error.code() {
        code::USER_CANCELED | code::AUTH_FAILED => SecretStoreError::Dismissed,
        code::INTERACTION_NOT_ALLOWED | code::INTERACTION_REQUIRED => SecretStoreError::Locked,
        code::NO_DEFAULT_KEYCHAIN | code::NO_SUCH_KEYCHAIN => SecretStoreError::NoDefaultKeyring,
        code::NOT_AVAILABLE => SecretStoreError::Unavailable,
        _ => SecretStoreError::failed(error),
    }
}

#[cfg(test)]
mod tests {
    use security_framework::os::macos::keychain::CreateOptions;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const PASSWORD: &str = "made up for a test";

    /// A keychain of its own in a folder of its own: never the user's.
    fn keychain() -> Result<(tempfile::TempDir, Store), Box<dyn std::error::Error>> {
        let folder = tempfile::tempdir()?;
        let file = folder.path().join("test.keychain");
        CreateOptions::new().password(PASSWORD).create(&file)?;
        let store = Store(Blocking::new(Keychain {
            file: Some(file),
            suffix: "-test".to_owned(),
        }));
        Ok((folder, store))
    }

    #[test]
    fn accounts_never_meet() {
        let account = |server, namespace| account(&SecretKey::vault_token(server, namespace));
        assert_eq!(account("https://v.example", None), "https://v.example");
        assert_eq!(
            account("https://v.example", Some("a")),
            "https://v.example a"
        );
        assert_ne!(account("a b", None), account("a", Some("b")));
        assert_ne!(account("a%20b", None), account("a b", None));
    }

    #[test]
    fn apples_codes_become_our_words() {
        let sorted = |code| sort(Error::from_code(code));
        assert!(matches!(sorted(-25308), SecretStoreError::Locked));
        assert!(matches!(sorted(-128), SecretStoreError::Dismissed));
        assert!(matches!(sorted(-25307), SecretStoreError::NoDefaultKeyring));
        assert!(matches!(sorted(-34018), SecretStoreError::Failed { .. }));
    }

    #[tokio::test]
    async fn a_secret_lives_in_a_keychain_of_its_own() -> TestResult {
        let (_folder, store) = keychain()?;
        let key = SecretKey::vault_token("https://vault.example:8200", Some("team"));
        assert!(store.load(&key, Prompting::Never).await?.is_none());
        store.store(&key, "Vault", b"one").await?;
        store.store(&key, "Vault", b"two").await?;
        let read = store.load(&key, Prompting::Never).await?;
        assert_eq!(read.as_deref().map(Vec::as_slice), Some(b"two".as_slice()));
        assert!(
            !store
                .delete(&key, |s| s.is_ok_and(|s| s == b"one"), Prompting::Never)
                .await?
        );
        assert!(store.delete(&key, |_| true, Prompting::Never).await?);
        assert!(store.load(&key, Prompting::Never).await?.is_none());
        assert!(!store.delete(&key, |_| true, Prompting::Never).await?);
        Ok(())
    }
}
