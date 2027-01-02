//! macOS: generic passwords in the user's default keychain, which is the login keychain unless they
//! chose another.
//!
//! It is the file-based keychain and not the newer one of iOS: that one is only for programs signed
//! with a paid certificate of Apple's (`errSecMissingEntitlement` otherwise), and Asya Connect has an
//! ad-hoc signature (docs/PORT.md 5.5).
//!
//! **An entry that is found is never changed.** Each has a list of the programs that may read it
//! without a question, and whoever made the entry made the list: another program could prepare one
//! under our name that everybody may read, and wait for the secret. So every secret goes into an entry
//! of its own, whose list names only this program, and only then the older ones are removed. An entry
//! is found by its service, which says what the secret is for; its account is a number, and the highest
//! one counts. So a crash in between leaves the old secret or the new one, never none.
//!
//! What it cannot do:
//!
//! - **The system asks again after every update**: the keychain remembers the program by its
//!   signature, and an ad-hoc one is of that one build. Until the user allows it again a read in the
//!   background is [`SecretStoreError::Locked`].
//! - What the user allowed other programs for an entry, or for an older Asya Connect, is gone when the
//!   secret is replaced.
//! - Another program can still add an entry that we then read. It gains a secret of its own making and
//!   none of ours.
//! - It has one secret under a key. Only the default keychain is read: after the user made another one
//!   the default, what is in the old one is not found and not deleted.
//! - A question that the user leaves open longer than five minutes cannot be taken back: we stop
//!   waiting, and a later answer still counts.
//! - Whether questions may be asked is one setting of the whole process. Nothing else in the main
//!   process uses the keychain, and the calls of all stores here come one after the other.
//! - What the system's own libraries copy of a secret is freed, and not wiped.

use std::path::PathBuf;
use std::sync::{Arc, LazyLock};

use core_foundation::data::CFData;
use security_framework::base::Error;
use security_framework::item::{
    ItemAddOptions, ItemAddValue, ItemClass, ItemSearchOptions, Limit, Location,
};
use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::blocking::{Blocking, Slots};
use super::{Prompting, SecretKey, SecretStoreError, StoredSecrets};
use crate::context::Context;

pub(super) const MAX_SECRET_BYTES: usize = 64 * 1024;

pub(super) const UNAVAILABLE: &str = "the keychain does not answer in this session; sign in to this Mac and start Asya Connect again";

/// `kSecAttrAccount`, the key of the account among the attributes of an entry.
const ACCOUNT: &str = "acct";

/// How many entries under one service are removed at once. There is one, or two after a crash.
const MAX_ENTRIES: usize = 256;

/// `SecBase.h`. The names are Apple's, without their prefix.
mod code {
    pub(super) const USER_CANCELED: i32 = -128;
    pub(super) const NOT_AVAILABLE: i32 = -25291;
    pub(super) const AUTH_FAILED: i32 = -25293;
    pub(super) const NO_SUCH_KEYCHAIN: i32 = -25294;
    pub(super) const DUPLICATE_ITEM: i32 = -25299;
    pub(super) const ITEM_NOT_FOUND: i32 = -25300;
    pub(super) const NO_DEFAULT_KEYCHAIN: i32 = -25307;
    pub(super) const INTERACTION_NOT_ALLOWED: i32 = -25308;
    pub(super) const INTERACTION_REQUIRED: i32 = -25315;
}

/// One turn for all stores of this process, as [`m5_without_questions`] is a setting of the process: a
/// store beside another would switch questions off under it, or on.
static TURNS: LazyLock<Arc<Mutex<()>>> = LazyLock::new(Arc::default);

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
        let keychain = Keychain {
            file: None,
            suffix: context.suffix.to_string(),
        };
        Ok(Self(Blocking::new(keychain, Arc::clone(&TURNS))))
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

/// What the secret is for, as the service of its entries: the kind, and the names of the key with a
/// space between them. A space inside one is written as in an address, so that no two keys have the
/// same service.
fn service(key: &SecretKey, suffix: &str) -> String {
    let mut service = format!("{}{suffix}", key.schema());
    for (_, name) in key.attributes() {
        service.push(' ');
        service.push_str(&name.replace('%', "%25").replace(' ', "%20"));
    }
    service
}

/// The account of an entry: its number.
fn account(number: u64) -> String {
    format!("{number:020}")
}

/// The number of an entry, if it has the form that [`account`] gives it.
fn number(name: &str) -> Option<u64> {
    let number = name.parse().ok()?;
    (account(number) == name).then_some(number)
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

    /// The accounts of all entries under `service`, whoever made them. Only names are read, for which
    /// the system asks nothing.
    fn accounts(keychain: &SecKeychain, service: &str) -> Result<Vec<String>, SecretStoreError> {
        let mut search = ItemSearchOptions::new();
        search
            .keychains(std::slice::from_ref(keychain))
            .class(ItemClass::generic_password())
            .service(service)
            .load_attributes(true)
            .limit(Limit::All);
        match search.search() {
            Ok(found) => Ok(found
                .iter()
                .filter_map(|entry| entry.simplify_dict()?.remove(ACCOUNT))
                .collect()),
            Err(error) if error.code() == code::ITEM_NOT_FOUND => Ok(Vec::new()),
            Err(error) => Err(sort(error)),
        }
    }

    /// Removes the entries under `service`: those with `account`, or all. Whether there was one.
    fn clear(keychain: &SecKeychain, service: &str, account: Option<&str>) -> Result<bool, Error> {
        let mut search = ItemSearchOptions::new();
        search
            .keychains(std::slice::from_ref(keychain))
            .class(ItemClass::generic_password())
            .service(service);
        if let Some(account) = account {
            search.account(account);
        }
        let mut any = false;
        // One call may take one entry or all of them, so it is called until there is none.
        for _ in 0..MAX_ENTRIES {
            match search.delete() {
                Ok(()) => any = true,
                Err(error) if error.code() == code::ITEM_NOT_FOUND => return Ok(any),
                Err(error) => return Err(error),
            }
        }
        Err(Error::from_code(code::DUPLICATE_ITEM))
    }
}

impl Slots for Keychain {
    fn read(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        let _quiet = m5_without_questions(prompting)?;
        let (keychain, service) = (self.open()?, service(key, &self.suffix));
        let accounts = Self::accounts(&keychain, &service)?;
        let Some(latest) = accounts.iter().filter_map(|name| number(name)).max() else {
            return Ok(None);
        };
        match keychain.find_generic_password(&service, &account(latest)) {
            Ok((secret, _item)) if secret.len() > MAX_SECRET_BYTES => {
                Err(SecretStoreError::TooLarge)
            }
            Ok((secret, _item)) => Ok(Some(Zeroizing::new(secret.to_vec()))),
            Err(error) if error.code() == code::ITEM_NOT_FOUND => Ok(None),
            Err(error) => Err(sort(error)),
        }
    }

    fn write(&self, key: &SecretKey, label: &str, secret: &[u8]) -> Result<(), SecretStoreError> {
        let (keychain, service) = (self.open()?, service(key, &self.suffix));
        let older = Self::accounts(&keychain, &service)?;
        let latest = older.iter().filter_map(|name| number(name)).max();
        // No count of ours gets there: another program made that entry. Deleting under this key
        // clears it away.
        let next = latest
            .unwrap_or_default()
            .checked_add(1)
            .ok_or(SecretStoreError::Damaged)?;
        let mut options = ItemAddOptions::new(ItemAddValue::Data {
            class: ItemClass::generic_password(),
            data: CFData::from_buffer(secret),
        });
        options
            .set_service(&service)
            .set_account_name(account(next))
            .set_label(label)
            .set_location(Location::FileKeychain(keychain.clone()));
        // Adds or fails: if somebody has this very number by now, that entry stays as it is and the
        // secret does not go into it.
        options.add().map_err(sort)?;
        for account in &older {
            Self::clear(&keychain, &service, Some(account)).map_err(|error| {
                SecretStoreError::OldRemains {
                    source: error.into(),
                }
            })?;
        }
        Ok(())
    }

    fn remove(&self, key: &SecretKey, prompting: Prompting) -> Result<bool, SecretStoreError> {
        let _quiet = m5_without_questions(prompting)?;
        Self::clear(&self.open()?, &service(key, &self.suffix), None).map_err(sort)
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
    use std::path::Path;
    use std::process::Command;

    use security_framework::os::macos::keychain::CreateOptions;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const PASSWORD: &str = "made up for a test";

    /// A keychain of its own in a folder of its own: never the user's.
    fn keychain() -> Result<(tempfile::TempDir, Store), Box<dyn std::error::Error>> {
        let folder = tempfile::tempdir()?;
        let file = folder.path().join("test.keychain");
        CreateOptions::new().password(PASSWORD).create(&file)?;
        let keychain = Keychain {
            file: Some(file),
            suffix: "-test".to_owned(),
        };
        Ok((folder, Store(Blocking::new(keychain, Arc::clone(&TURNS)))))
    }

    /// Runs the system's own `security` on the test's keychain; what it printed.
    fn security(arguments: &[&str], file: &Path) -> Result<String, Box<dyn std::error::Error>> {
        let output = Command::new("/usr/bin/security")
            .args(arguments)
            .arg(file)
            .output()?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into());
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// For each entry, whether every program may read it without a question: the list that stands
    /// behind the right to decrypt has no end (`<null>`) instead of names.
    fn open_to_all(file: &Path) -> Result<Vec<bool>, Box<dyn std::error::Error>> {
        // With `-a` the lists, and never the secrets (`-d`).
        let text = security(&["dump-keychain", "-a"], file)?;
        let mut decrypting = false;
        Ok(text
            .lines()
            .filter_map(|line| {
                let line = line.trim_start();
                if line.starts_with("authorizations") {
                    decrypting = line.contains("decrypt");
                }
                (decrypting && line.starts_with("applications")).then(|| line.contains("<null>"))
            })
            .collect())
    }

    #[test]
    fn services_never_meet() {
        let service = |server, namespace| service(&SecretKey::vault_token(server, namespace), "-t");
        let kind = "io.github.dogusp.AsyaConnect.VaultToken-t";
        assert_eq!(
            service("https://v.example", Some("a")),
            format!("{kind} https://v.example a")
        );
        assert_ne!(service("a b", None), service("a", Some("b")));
        assert_ne!(service("a%20b", None), service("a b", None));
        assert_ne!(service("a", None), service("a", Some("a")));
    }

    #[test]
    fn only_numbers_of_our_form_count() {
        for n in [0, 1, u64::MAX] {
            assert_eq!(number(&account(n)), Some(n));
        }
        for other in [
            "",
            "1",
            "+0000000000000000001",
            "99999999999999999999",
            "me",
        ] {
            assert_eq!(number(other), None, "{other:?}");
        }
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

    #[tokio::test]
    async fn a_secret_never_goes_into_an_entry_that_others_may_read() -> TestResult {
        let (folder, store) = keychain()?;
        let file = folder.path().join("test.keychain");
        let key = SecretKey::vault_token("https://vault.example:8200", None);
        let service = service(&key, "-test");
        // Another program was there first, with the number we would take, one far above it, and a name
        // of its own; `-A` lets every program read them.
        for account in [account(1), account(7), "somebody".to_owned()] {
            let add = [
                "add-generic-password",
                "-A",
                "-s",
                &service,
                "-a",
                &account,
                "-w",
                "bait",
            ];
            security(&add, &file)?;
        }
        assert_eq!(open_to_all(&file)?, [true; 3]);

        store.store(&key, "Vault", b"made-up secret").await?;
        // Theirs are gone, and ours is another one, for this program alone.
        assert_eq!(open_to_all(&file)?, [false]);
        let accounts = Keychain::accounts(&SecKeychain::open(&file)?, &service)?;
        assert_eq!(accounts, [account(8)]);
        let read = store.load(&key, Prompting::Never).await?;
        assert_eq!(
            read.as_deref().map(Vec::as_slice),
            Some(b"made-up secret".as_slice())
        );
        Ok(())
    }

    #[tokio::test]
    async fn after_a_crash_between_the_two_steps_the_newer_secret_counts() -> TestResult {
        let (folder, store) = keychain()?;
        let file = folder.path().join("test.keychain");
        let key = SecretKey::vault_token("https://vault.example:8200", None);
        store.store(&key, "Vault", b"old").await?;
        let mut newer = ItemAddOptions::new(ItemAddValue::Data {
            class: ItemClass::generic_password(),
            data: CFData::from_buffer(b"new"),
        });
        newer
            .set_service(service(&key, "-test"))
            .set_account_name(account(2))
            .set_location(Location::FileKeychain(SecKeychain::open(&file)?));
        newer.add()?;
        let read = store.load(&key, Prompting::Never).await?;
        assert_eq!(read.as_deref().map(Vec::as_slice), Some(b"new".as_slice()));
        // Deleting leaves neither.
        assert!(store.delete(&key, |_| true, Prompting::Never).await?);
        assert!(store.load(&key, Prompting::Never).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn a_number_that_cannot_grow_is_damage_and_can_be_deleted() -> TestResult {
        let (folder, store) = keychain()?;
        let file = folder.path().join("test.keychain");
        let key = SecretKey::vault_token("https://vault.example:8200", None);
        let (service, last) = (service(&key, "-test"), account(u64::MAX));
        let add = [
            "add-generic-password",
            "-A",
            "-s",
            &service,
            "-a",
            &last,
            "-w",
            "bait",
        ];
        security(&add, &file)?;
        let stored = store.store(&key, "Vault", b"x").await;
        assert!(matches!(stored, Err(SecretStoreError::Damaged)));
        // Straight at the keychain: reading it first would ask the user, as the entry is not ours.
        let keychain = Keychain {
            file: Some(file),
            suffix: "-test".to_owned(),
        };
        assert!(keychain.remove(&key, Prompting::Never)?);
        store.store(&key, "Vault", b"x").await?;
        Ok(())
    }
}
