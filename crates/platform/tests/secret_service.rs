//! The Secret Service client against a fake Secret Service on a private bus: storing, reading,
//! replacing and deleting a token; locked keyrings, prompts accepted, dismissed and never
//! answered; work in the background, which never shows one; a keyring without a default
//! collection; no keyring at all; answers the specification does not allow; and what a program
//! that watches the bus sees of a token, in an encrypted session and in a `plain` one.

#![cfg(target_os = "linux")]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aes::Aes128;
use asya_connect_platform::secret_service::{
    Prompting, SERVICE_NAME, SecretKey, SecretService, SecretServiceError, VAULT_TOKEN_SCHEMA,
};
use asya_connect_platform::{BusAddress, SessionBus};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use common::{PrivateBus, TestResult};
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Odd, U1024};
use futures_util::StreamExt as _;
use hkdf::Hkdf;
use sha2::Sha256;
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

const COLLECTION_PATH: &str = "/org/freedesktop/secrets/collection/login";

const DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// The service's side of the key agreement, as a service would write it: its public number and
/// the session's AES key. Its private number is the first from 1000 on whose shared number starts
/// with a zero byte, or with another, as asked.
fn agree(client: &[u8], zero_first: bool) -> (Vec<u8>, [u8; 16]) {
    let prime = Odd::<U1024>::from_be_hex(concat!(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    ));
    let params = FixedMontyParams::new_vartime(prime);
    let (generator, client) = (
        FixedMontyForm::new(&U1024::from_u8(2), &params),
        FixedMontyForm::new(&U1024::from_be_slice(client), &params),
    );
    let start = U1024::from_u32(1000);
    let (mut public, mut shared) = (generator.pow_vartime(&start), client.pow_vartime(&start));
    loop {
        let secret = shared.retrieve().to_be_bytes();
        if (secret.as_slice()[0] == 0) == zero_first {
            let mut key = [0u8; 16];
            Hkdf::<Sha256>::new(None, secret.as_slice())
                .expand(&[], &mut key)
                .unwrap_or_default();
            return (public.retrieve().to_be_bytes().as_slice().to_vec(), key);
        }
        public = &public * &generator;
        shared = &shared * &client;
    }
}

fn encrypt(key: &[u8; 16], vector: &[u8; 16], plain: &[u8]) -> Option<Vec<u8>> {
    let mut buffer = plain.to_vec();
    buffer.resize((plain.len() / 16 + 1) * 16, 0);
    let cipher = cbc::Encryptor::<Aes128>::new_from_slices(key, vector).ok()?;
    cipher
        .encrypt_padded::<Pkcs7>(&mut buffer, plain.len())
        .ok()?;
    Some(buffer)
}

fn decrypt(key: &[u8; 16], vector: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let mut buffer = value.to_vec();
    let cipher = cbc::Decryptor::<Aes128>::new_from_slices(key, vector).ok()?;
    let plain = cipher.decrypt_padded::<Pkcs7>(&mut buffer).ok()?;
    Some(plain.to_vec())
}

/// What a service answers to the encrypted algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encryption {
    Supported,
    /// `NotSupported`: an old or a small service.
    NotSupported,
    /// Another error.
    Fails,
    /// A public number that gives the key away.
    WeakNumber,
    /// Its number as text.
    NotANumber,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptAnswer {
    Accept,
    Dismiss,
    Never,
}

#[derive(Debug, Clone)]
struct Item {
    path: String,
    label: String,
    attributes: HashMap<String, String>,
    secret: Vec<u8>,
    content_type: String,
}

#[derive(Debug)]
struct State {
    items: Vec<Item>,
    next: u32,
    locked: bool,
    default_alias: bool,
    prompt: PromptAnswer,
    prompts_shown: u32,
    prompts_dismissed: u32,
    unlocks: u32,
    /// Items ask before they are deleted.
    ask_to_delete: bool,
    /// Items locked on their own, as KeePassXC or a second keyring has them, by path.
    locked_items: Vec<String>,
    /// `GetSecret` says the item is locked although the search did not.
    locked_on_read: bool,
    encryption: Encryption,
    /// How many of the next key agreements give a shared number that starts with a zero byte.
    zero_first: u32,
    /// The client's public numbers.
    client_numbers: Vec<Vec<u8>>,
    /// The key of each session, by its path; `None` for a `plain` one.
    sessions: HashMap<String, Option<[u8; 16]>>,
    closed: Vec<String>,
    /// The items answered for a session that is not the caller's, by path.
    foreign_items: Vec<String>,
    /// Each ciphertext read back is one byte short.
    damage: bool,
    algorithms: Vec<String>,
    /// The session the fake names in its secrets; empty: the caller's.
    answer_session: Option<String>,
    /// Bytes added to every secret read back.
    pad_secret: usize,
}

type Shared = Arc<Mutex<State>>;

fn lock(state: &Shared) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn path(text: &str) -> zbus::fdo::Result<OwnedObjectPath> {
    OwnedObjectPath::try_from(text.to_owned()).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
}

fn locked_error() -> zbus::fdo::Error {
    zbus::fdo::Error::AccessDenied("org.freedesktop.Secret.Error.IsLocked".to_owned())
}

impl State {
    fn is_locked(&self, item: &str) -> bool {
        self.locked || self.locked_items.iter().any(|locked| locked == item)
    }
}

/// The Secret Service's own errors, by their names on the bus.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.Secret.Error")]
enum SecretError {
    #[zbus(error)]
    ZBus(zbus::Error),
    IsLocked(String),
}

impl From<zbus::fdo::Error> for SecretError {
    fn from(error: zbus::fdo::Error) -> Self {
        Self::ZBus(error.into())
    }
}

struct FakeService(Shared);

#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl FakeService {
    async fn open_session(
        &self,
        algorithm: &str,
        input: OwnedVariant,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> zbus::fdo::Result<(OwnedVariant, OwnedObjectPath)> {
        let (session, output) = {
            let mut state = lock(&self.0);
            state.algorithms.push(algorithm.to_owned());
            state.next += 1;
            let session = format!("/org/freedesktop/secrets/session/s{}", state.next);
            let (output, key) = match (algorithm, state.encryption) {
                ("plain", _) => (Variant::from(""), None),
                (DH, Encryption::NotSupported) => {
                    return Err(zbus::fdo::Error::NotSupported(algorithm.to_owned()));
                }
                (DH, Encryption::Fails) => {
                    return Err(zbus::fdo::Error::Failed("no crypto today".to_owned()));
                }
                (DH, Encryption::WeakNumber) => (Variant::from(vec![1u8]), None),
                (DH, Encryption::NotANumber) => (Variant::from("number"), None),
                (DH, Encryption::Supported) => {
                    let number = Vec::<u8>::try_from(input)
                        .ok()
                        .filter(|number| number.len() == 128)
                        .ok_or_else(|| zbus::fdo::Error::InvalidArgs("128 bytes".to_owned()))?;
                    let zero_first = state.zero_first > 0;
                    state.zero_first = state.zero_first.saturating_sub(1);
                    let (public, key) = agree(&number, zero_first);
                    state.client_numbers.push(number);
                    (Variant::from(public), Some(key))
                }
                _ => return Err(zbus::fdo::Error::NotSupported(algorithm.to_owned())),
            };
            state.sessions.insert(session.clone(), key);
            let output = OwnedVariant::try_from(output)
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            (session, output)
        };
        server
            .at(
                session.as_str(),
                FakeSession(Arc::clone(&self.0), session.clone()),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok((output, path(&session)?))
    }

    fn search_items(
        &self,
        attributes: HashMap<String, String>,
    ) -> zbus::fdo::Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
        let state = lock(&self.0);
        let (locked, unlocked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = state
            .items
            .iter()
            .filter(|item| {
                attributes
                    .iter()
                    .all(|(name, value)| item.attributes.get(name) == Some(value))
            })
            .filter_map(|item| path(&item.path).ok())
            .partition(|item| state.is_locked(item.as_str()));
        Ok((unlocked, locked))
    }

    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> zbus::fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        let number = {
            let mut state = lock(&self.0);
            state.unlocks += 1;
            if !objects
                .iter()
                .any(|object| state.is_locked(object.as_str()))
            {
                return Ok((objects, path("/")?));
            }
            state.next += 1;
            state.next
        };
        let prompt = format!("/org/freedesktop/secrets/prompt/p{number}");
        server
            .at(
                prompt.as_str(),
                FakePrompt(Arc::clone(&self.0), prompt.clone()),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok((Vec::new(), path(&prompt)?))
    }

    fn read_alias(&self, name: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        let state = lock(&self.0);
        if name == "default" && state.default_alias {
            path(COLLECTION_PATH)
        } else {
            path("/")
        }
    }
}

struct FakeSession(Shared, String);

#[zbus::interface(name = "org.freedesktop.Secret.Session")]
impl FakeSession {
    fn close(&self) {
        lock(&self.0).closed.push(self.1.clone());
    }
}

struct FakePrompt(Shared, String);

#[zbus::interface(name = "org.freedesktop.Secret.Prompt")]
impl FakePrompt {
    fn prompt(&self, _window_id: &str, #[zbus(connection)] connection: &zbus::Connection) {
        let answer = {
            let mut state = lock(&self.0);
            state.prompts_shown += 1;
            state.prompt
        };
        if answer == PromptAnswer::Never {
            return;
        }
        let state = Arc::clone(&self.0);
        let connection = connection.clone();
        let prompt = self.1.clone();
        tokio::spawn(async move {
            // After the method's reply, as a real prompt answers after the user did.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let dismissed = answer == PromptAnswer::Dismiss;
            if !dismissed {
                let mut state = lock(&state);
                state.locked = false;
                state.locked_items.clear();
            }
            let _ = connection
                .emit_signal(
                    None::<&str>,
                    prompt.as_str(),
                    "org.freedesktop.Secret.Prompt",
                    "Completed",
                    &(dismissed, Variant::from("")),
                )
                .await;
        });
    }

    fn dismiss(&self) {
        lock(&self.0).prompts_dismissed += 1;
    }
}

struct FakeCollection(Shared);

type WireSecret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

#[zbus::interface(name = "org.freedesktop.Secret.Collection")]
impl FakeCollection {
    async fn create_item(
        &self,
        properties: HashMap<String, OwnedVariant>,
        secret: WireSecret,
        replace: bool,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> zbus::fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        let label = properties
            .get("org.freedesktop.Secret.Item.Label")
            .and_then(|v| String::try_from(v.clone()).ok())
            .unwrap_or_default();
        let attributes = properties
            .get("org.freedesktop.Secret.Item.Attributes")
            .and_then(|v| HashMap::<String, String>::try_from(v.clone()).ok())
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs("attributes".to_owned()))?;
        let item_path = {
            let mut state = lock(&self.0);
            if state.locked {
                return Err(locked_error());
            }
            let session = state.sessions.get(secret.0.as_str()).copied();
            let value = match session {
                Some(None) => secret.2,
                Some(Some(key)) => decrypt(&key, &secret.1, &secret.2)
                    .ok_or_else(|| zbus::fdo::Error::InvalidArgs("the secret".to_owned()))?,
                None => return Err(zbus::fdo::Error::InvalidArgs("the session".to_owned())),
            };
            if replace {
                // In this collection only, as real keyrings do.
                state.items.retain(|item| {
                    item.attributes != attributes || !item.path.starts_with(COLLECTION_PATH)
                });
            }
            state.next += 1;
            let item_path = format!("{COLLECTION_PATH}/i{}", state.next);
            state.items.push(Item {
                path: item_path.clone(),
                label,
                attributes,
                secret: value,
                content_type: secret.3,
            });
            item_path
        };
        server
            .at(
                item_path.as_str(),
                FakeItem(Arc::clone(&self.0), item_path.clone()),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok((path(&item_path)?, path("/")?))
    }
}

struct FakeItem(Shared, String);

#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl FakeItem {
    fn get_secret(&self, session: OwnedObjectPath) -> Result<WireSecret, SecretError> {
        let state = lock(&self.0);
        if state.is_locked(&self.1) || state.locked_on_read {
            return Err(SecretError::IsLocked(self.1.clone()));
        }
        let item = state
            .items
            .iter()
            .find(|item| item.path == self.1)
            .ok_or_else(|| zbus::fdo::Error::UnknownObject(self.1.clone()))?;
        let mut secret = item.secret.clone();
        secret.extend(std::iter::repeat_n(b'x', state.pad_secret));
        let key = state.sessions.get(session.as_str()).copied().flatten();
        let (parameters, secret) = match key {
            None => (Vec::new(), secret),
            Some(key) => {
                let vector = [9u8; 16];
                let mut value = encrypt(&key, &vector, &secret)
                    .ok_or_else(|| zbus::fdo::Error::Failed("encryption".to_owned()))?;
                if state.damage {
                    value.pop();
                }
                (vector.to_vec(), value)
            }
        };
        let session = match &state.answer_session {
            Some(other) => path(other)?,
            None if state.foreign_items.contains(&self.1) => path("/other/session")?,
            None => session,
        };
        Ok((session, parameters, secret, item.content_type.clone()))
    }

    async fn delete(
        &self,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let prompt = {
            let mut state = lock(&self.0);
            if state.is_locked(&self.1) {
                return Err(locked_error());
            }
            if !state.ask_to_delete {
                state.items.retain(|item| item.path != self.1);
                return path("/");
            }
            state.next += 1;
            format!("/org/freedesktop/secrets/prompt/p{}", state.next)
        };
        server
            .at(
                prompt.as_str(),
                FakePrompt(Arc::clone(&self.0), prompt.clone()),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        path(&prompt)
    }
}

/// A fake Secret Service on its own connection to `bus`.
async fn fake_service(
    bus: &PrivateBus,
) -> Result<(zbus::Connection, Shared), Box<dyn std::error::Error>> {
    let state = Arc::new(Mutex::new(State {
        items: Vec::new(),
        next: 0,
        locked: false,
        default_alias: true,
        prompt: PromptAnswer::Accept,
        prompts_shown: 0,
        prompts_dismissed: 0,
        unlocks: 0,
        ask_to_delete: false,
        locked_items: Vec::new(),
        locked_on_read: false,
        encryption: Encryption::Supported,
        zero_first: 0,
        client_numbers: Vec::new(),
        sessions: HashMap::new(),
        closed: Vec::new(),
        foreign_items: Vec::new(),
        damage: false,
        algorithms: Vec::new(),
        answer_session: None,
        pad_secret: 0,
    }));
    let connection = zbus::connection::Builder::address(bus.address())
        .serve_at("/org/freedesktop/secrets", FakeService(Arc::clone(&state)))
        .serve_at(COLLECTION_PATH, FakeCollection(Arc::clone(&state)))
        .name(SERVICE_NAME)
        .build()
        .await?;
    Ok((connection, state))
}

async fn client_bus(bus: &PrivateBus) -> Result<SessionBus, Box<dyn std::error::Error>> {
    Ok(SessionBus::connect(&BusAddress::Address(bus.address().to_owned())).await?)
}

fn key() -> SecretKey {
    SecretKey::vault_token("https://vault.example:8200", Some("team"))
}

#[tokio::test]
async fn a_token_is_stored_read_replaced_and_deleted() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;

    assert!(secrets.load(&key(), Prompting::Allowed).await?.is_none());
    secrets.store(&key(), "Vault token", b"hvs.first").await?;
    assert_eq!(
        secrets
            .load(&key(), Prompting::Allowed)
            .await?
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"hvs.first"[..])
    );
    {
        let state = lock(&state);
        assert_eq!(state.algorithms, [DH]);
        // Always 128 bytes, and the same number whether it is read signed or unsigned.
        assert!(
            state
                .client_numbers
                .iter()
                .all(|number| number.len() == 128 && number[0] < 0x80)
        );
        assert_eq!(state.items.len(), 1);
        let item = &state.items[0];
        assert_eq!(item.label, "Vault token");
        assert_eq!(item.content_type, "text/plain");
        let mut attributes: Vec<(&str, &str)> = item
            .attributes
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        attributes.sort_unstable();
        assert_eq!(
            attributes,
            [
                ("namespace", "team"),
                ("server", "https://vault.example:8200"),
                ("xdg:schema", VAULT_TOKEN_SCHEMA),
            ]
        );
    }

    // The same key replaces; another key is another item.
    secrets.store(&key(), "Vault token", b"hvs.second").await?;
    let other = SecretKey::vault_token("https://vault.example:8200", None);
    secrets.store(&other, "Vault token", b"hvs.root").await?;
    assert_eq!(lock(&state).items.len(), 2);
    assert_eq!(
        secrets
            .load(&key(), Prompting::Allowed)
            .await?
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"hvs.second"[..])
    );

    assert!(secrets.delete(&key(), |_| true, Prompting::Allowed).await?);
    assert!(!secrets.delete(&key(), |_| true, Prompting::Allowed).await?);
    assert!(secrets.load(&key(), Prompting::Allowed).await?.is_none());
    assert_eq!(
        secrets
            .load(&other, Prompting::Allowed)
            .await?
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"hvs.root"[..])
    );
    Ok(())
}

#[tokio::test]
async fn a_locked_keyring_is_unlocked_through_its_prompt() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    lock(&state).locked = true;
    secrets.store(&key(), "Vault token", b"hvs.token").await?;
    assert_eq!(lock(&state).prompts_shown, 1);

    // Locked again: reading prompts again, and a dismissed prompt is the user's no.
    {
        let mut state = lock(&state);
        state.locked = true;
        state.prompt = PromptAnswer::Dismiss;
    }
    assert!(matches!(
        secrets.load(&key(), Prompting::Allowed).await,
        Err(SecretServiceError::Dismissed)
    ));
    assert!(matches!(
        secrets.delete(&key(), |_| true, Prompting::Allowed).await,
        Err(SecretServiceError::Dismissed)
    ));
    assert!(matches!(
        secrets.store(&key(), "Vault token", b"x").await,
        Err(SecretServiceError::Dismissed)
    ));
    lock(&state).prompt = PromptAnswer::Accept;
    assert_eq!(
        secrets
            .load(&key(), Prompting::Allowed)
            .await?
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"hvs.token"[..])
    );
    Ok(())
}

#[tokio::test]
async fn a_prompt_nobody_answers_times_out() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open_with_prompt_timeout(
        &client_bus(&bus).await?,
        Duration::from_millis(300),
    )
    .await?;
    {
        let mut state = lock(&state);
        state.locked = true;
        state.prompt = PromptAnswer::Never;
    }
    assert!(matches!(
        secrets.store(&key(), "Vault token", b"x").await,
        Err(SecretServiceError::TimedOut)
    ));
    Ok(())
}

#[tokio::test]
async fn a_keyring_without_a_default_collection_is_named() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    lock(&state).default_alias = false;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    assert!(matches!(
        secrets.store(&key(), "Vault token", b"x").await,
        Err(SecretServiceError::NoDefaultCollection)
    ));
    Ok(())
}

#[tokio::test]
async fn without_a_keyring_the_error_says_so() -> TestResult {
    let bus = PrivateBus::start()?;
    let error = SecretService::open(&client_bus(&bus).await?).await.err();
    assert!(
        matches!(error, Some(SecretServiceError::Unavailable)),
        "{error:?}"
    );
    Ok(())
}

#[tokio::test]
async fn answers_the_specification_does_not_allow_are_refused() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    secrets.store(&key(), "Vault token", b"hvs.token").await?;

    // A secret larger than any token, and one in another session's name.
    lock(&state).pad_secret = asya_connect_platform::secret_service::MAX_SECRET_BYTES;
    assert!(matches!(
        secrets.load(&key(), Prompting::Allowed).await,
        Err(SecretServiceError::TooLarge)
    ));
    {
        let mut state = lock(&state);
        state.pad_secret = 0;
        state.answer_session = Some("/org/freedesktop/secrets/session/other".to_owned());
    }
    assert!(matches!(
        secrets.load(&key(), Prompting::Allowed).await,
        Err(SecretServiceError::InvalidAnswer)
    ));
    // A ciphertext that was cut.
    {
        let mut state = lock(&state);
        state.answer_session = None;
        state.damage = true;
    }
    assert!(matches!(
        secrets.load(&key(), Prompting::Allowed).await,
        Err(SecretServiceError::InvalidAnswer)
    ));
    // Errors never carry the secret.
    let text = format!(
        "{:?} {}",
        secrets.load(&key(), Prompting::Allowed).await.err(),
        SecretServiceError::InvalidAnswer
    );
    assert!(!text.contains("hvs.token"));
    Ok(())
}

/// A token stored and read back in a session of its own.
async fn round_trip(bus: &SessionBus, token: &[u8]) -> Result<bool, Box<dyn std::error::Error>> {
    let secrets = SecretService::open(bus).await?;
    secrets.store(&key(), "Vault token", token).await?;
    let read = secrets.load(&key(), Prompting::Allowed).await?;
    assert_eq!(read.as_deref().map(Vec::as_slice), Some(token));
    Ok(secrets.is_encrypted())
}

#[tokio::test]
async fn only_a_service_that_does_not_support_encryption_gets_a_plain_session() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let client = client_bus(&bus).await?;
    assert!(round_trip(&client, b"hvs.token").await?);

    lock(&state).encryption = Encryption::NotSupported;
    lock(&state).algorithms.clear();
    assert!(!round_trip(&client, b"hvs.token").await?);
    assert_eq!(lock(&state).algorithms, [DH, "plain"]);

    // Anything else is an error, never a reason to go on without encryption.
    for broken in [
        Encryption::Fails,
        Encryption::WeakNumber,
        Encryption::NotANumber,
    ] {
        {
            let mut state = lock(&state);
            state.encryption = broken;
            state.algorithms.clear();
        }
        let error = SecretService::open(&client).await.err();
        match broken {
            Encryption::Fails => assert!(
                matches!(error, Some(SecretServiceError::Failed { .. })),
                "{error:?}"
            ),
            _ => assert!(
                matches!(error, Some(SecretServiceError::InvalidAnswer)),
                "{broken:?}: {error:?}"
            ),
        }
        assert_eq!(lock(&state).algorithms, [DH], "{broken:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_key_that_services_derive_differently_is_not_used() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let client = client_bus(&bus).await?;
    // The first agreement gives a shared number that starts with a zero byte: another session is
    // opened, with new numbers, and the first is closed.
    lock(&state).zero_first = 1;
    assert!(round_trip(&client, b"hvs.token").await?);
    {
        let state = lock(&state);
        assert_eq!(state.algorithms, [DH, DH]);
        assert_ne!(state.client_numbers[0], state.client_numbers[1]);
    }
    let first = "/org/freedesktop/secrets/session/s1".to_owned();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !lock(&state).closed.contains(&first) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;

    // A service that never gives another is not asked for ever.
    {
        let mut state = lock(&state);
        state.zero_first = u32::MAX;
        state.algorithms.clear();
    }
    assert!(matches!(
        SecretService::open(&client).await,
        Err(SecretServiceError::InvalidAnswer)
    ));
    assert_eq!(lock(&state).algorithms.len(), 4);
    Ok(())
}

/// Every message on the bus until the one named `Done`, as a program that watches it sees them.
async fn watch(
    bus: &PrivateBus,
) -> Result<tokio::task::JoinHandle<Vec<Vec<u8>>>, Box<dyn std::error::Error>> {
    let connection = zbus::connection::Builder::address(bus.address())
        .build()
        .await?;
    zbus::fdo::MonitoringProxy::new(&connection)
        .await?
        .become_monitor(&[], 0)
        .await?;
    let mut messages = zbus::MessageStream::from(&connection);
    Ok(tokio::spawn(async move {
        let mut seen = Vec::new();
        while let Some(Ok(message)) = messages.next().await {
            let done = message
                .header()
                .member()
                .is_some_and(|member| member.as_str() == "Done");
            seen.push(message.data().bytes().to_vec());
            if done {
                break;
            }
        }
        seen
    }))
}

#[tokio::test]
async fn a_program_that_watches_the_bus_does_not_see_the_token() -> TestResult {
    const TOKEN: &[u8] = b"hvs.a-token-nobody-else-may-read";
    for (encryption, visible) in [
        (Encryption::Supported, false),
        // What the encrypted session is for, and that this test would notice.
        (Encryption::NotSupported, true),
    ] {
        let bus = PrivateBus::start()?;
        let (service, state) = fake_service(&bus).await?;
        lock(&state).encryption = encryption;
        let watching = watch(&bus).await?;
        assert_eq!(round_trip(&client_bus(&bus).await?, TOKEN).await?, !visible);
        service
            .emit_signal(None::<&str>, "/test", "test.Watch", "Done", &())
            .await?;
        let seen = tokio::time::timeout(Duration::from_secs(10), watching).await??;
        let holds = |text: &[u8]| {
            seen.iter()
                .filter(|message| message.windows(text.len()).any(|part| part == text))
                .count()
        };
        assert!(holds(b"CreateItem") > 0, "the watcher saw the calls");
        assert_eq!(holds(TOKEN) > 0, visible, "{encryption:?}");
    }
    Ok(())
}

#[tokio::test]
async fn work_in_the_background_never_shows_a_prompt() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    // Nothing stored is no reason to ask, locked or not.
    lock(&state).locked = true;
    assert!(secrets.load(&key(), Prompting::Never).await?.is_none());
    assert!(!secrets.delete(&key(), |_| true, Prompting::Never).await?);
    lock(&state).locked = false;
    secrets.store(&key(), "Vault token", b"hvs.token").await?;
    assert_eq!(
        secrets
            .load(&key(), Prompting::Never)
            .await?
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"hvs.token"[..])
    );

    {
        let mut state = lock(&state);
        state.locked = true;
        state.unlocks = 0;
    }
    assert!(matches!(
        secrets.load(&key(), Prompting::Never).await,
        Err(SecretServiceError::Locked)
    ));
    assert!(matches!(
        secrets.delete(&key(), |_| true, Prompting::Never).await,
        Err(SecretServiceError::Locked)
    ));
    {
        let mut state = lock(&state);
        assert_eq!((state.unlocks, state.prompts_shown), (0, 0));
        assert_eq!(state.items.len(), 1);
        // Locked between the search and the read.
        state.locked = false;
        state.locked_on_read = true;
    }
    assert!(matches!(
        secrets.load(&key(), Prompting::Never).await,
        Err(SecretServiceError::Locked)
    ));

    // A service that asks before it deletes: its prompt is withdrawn, not shown.
    {
        let mut state = lock(&state);
        state.locked_on_read = false;
        state.ask_to_delete = true;
    }
    assert!(matches!(
        secrets.delete(&key(), |_| true, Prompting::Never).await,
        Err(SecretServiceError::Locked)
    ));
    let state = lock(&state);
    assert_eq!((state.prompts_shown, state.prompts_dismissed), (0, 1));
    assert_eq!(state.items.len(), 1);
    Ok(())
}

/// Puts a copy of the one item, with another secret, into a second keyring, as the default one
/// was before the user chose another. Its path.
async fn add_old_copy(
    service: &zbus::Connection,
    state: &Shared,
    secret: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    let path = "/org/freedesktop/secrets/collection/old/i1".to_owned();
    {
        let mut state = lock(state);
        let attributes = state.items[0].attributes.clone();
        // Before the other, so that a search finds it first.
        state.items.insert(
            0,
            Item {
                path: path.clone(),
                label: "Vault token".to_owned(),
                attributes,
                secret: secret.to_vec(),
                content_type: "text/plain".to_owned(),
            },
        );
    }
    service
        .object_server()
        .at(path.as_str(), FakeItem(Arc::clone(state), path.clone()))
        .await?;
    Ok(path)
}

/// The secrets kept, in the service's order.
fn stored(state: &Shared) -> Vec<Vec<u8>> {
    let state = lock(state);
    state.items.iter().map(|item| item.secret.clone()).collect()
}

#[tokio::test]
async fn copies_in_other_keyrings_are_read_last_and_go_with_the_next_store() -> TestResult {
    let bus = PrivateBus::start()?;
    let (service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    secrets.store(&key(), "Vault token", b"hvs.now").await?;
    let old = add_old_copy(&service, &state, b"hvs.old").await?;

    // The default keyring's first, whatever the service found first.
    let read = secrets.load(&key(), Prompting::Never).await?;
    assert_eq!(read.as_deref().map(Vec::as_slice), Some(&b"hvs.now"[..]));
    // Also when that one is locked and the old copy is not: an old token is not the answer.
    let current = lock(&state).items[1].path.clone();
    lock(&state).locked_items = vec![current];
    assert!(matches!(
        secrets.load(&key(), Prompting::Never).await,
        Err(SecretServiceError::Locked)
    ));
    lock(&state).locked_items.clear();
    let all = secrets.load_all(&key(), Prompting::Never).await?;
    assert_eq!(
        (all.secrets.len(), all.unreadable.len(), all.locked),
        (2, 0, 0)
    );
    assert!(!format!("{all:?}").contains("hvs"));

    // A locked copy is left alone by a store, without a prompt.
    lock(&state).locked_items = vec![old];
    secrets.store(&key(), "Vault token", b"hvs.next").await?;
    assert_eq!(stored(&state), [b"hvs.old".to_vec(), b"hvs.next".to_vec()]);
    assert_eq!(lock(&state).prompts_shown, 0);
    // One that is not locked goes.
    lock(&state).locked_items.clear();
    secrets.store(&key(), "Vault token", b"hvs.last").await?;
    assert_eq!(stored(&state), [b"hvs.last".to_vec()]);
    Ok(())
}

/// Two keyrings, whichever the service finds first.
#[tokio::test]
async fn all_are_read_in_the_order_in_which_one_is_chosen() -> TestResult {
    let bus = PrivateBus::start()?;
    let (service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    secrets.store(&key(), "Vault token", b"hvs.now").await?;
    let old = add_old_copy(&service, &state, b"hvs.old").await?;
    for _ in 0..2 {
        let one = secrets.load(&key(), Prompting::Never).await?;
        assert_eq!(one.as_deref().map(Vec::as_slice), Some(&b"hvs.now"[..]));
        let all = secrets.load_all(&key(), Prompting::Never).await?;
        let all: Vec<&[u8]> = all.secrets.iter().map(|one| one.as_slice()).collect();
        assert_eq!(all, [b"hvs.now".as_slice(), b"hvs.old"]);
        lock(&state).items.reverse();
    }
    // The one that had to be unlocked first is still the one that counts.
    for _ in 0..2 {
        {
            let mut state = lock(&state);
            let now = state.items.iter().find(|item| item.path != old);
            let now = now.map(|item| item.path.clone());
            state.locked_items = now.into_iter().collect();
            state.items.reverse();
        }
        let all = secrets.load_all(&key(), Prompting::Allowed).await?;
        let all: Vec<&[u8]> = all.secrets.iter().map(|one| one.as_slice()).collect();
        assert_eq!(all, [b"hvs.now".as_slice(), b"hvs.old"]);
    }
    // Without a default keyring none of them counts more, and all are still found.
    lock(&state).default_alias = false;
    assert!(matches!(
        secrets.load(&key(), Prompting::Never).await,
        Err(SecretServiceError::NoDefaultCollection)
    ));
    let all = secrets.load_all(&key(), Prompting::Never).await?;
    assert_eq!(all.secrets.len(), 2);
    Ok(())
}

#[tokio::test]
async fn a_locked_copy_keeps_neither_the_others_from_being_read_nor_from_being_deleted()
-> TestResult {
    let bus = PrivateBus::start()?;
    let (service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    secrets.store(&key(), "Vault token", b"hvs.now").await?;
    let old = add_old_copy(&service, &state, b"hvs.old").await?;
    {
        let mut state = lock(&state);
        state.locked_items = vec![old];
        state.prompt = PromptAnswer::Dismiss;
        state.unlocks = 0;
    }
    let all = secrets.load_all(&key(), Prompting::Never).await?;
    assert_eq!((all.secrets.len(), all.locked), (1, 1));
    assert_eq!(lock(&state).unlocks, 0);
    // The user has forgotten the old keyring's password and dismisses its prompt.
    let all = secrets.load_all(&key(), Prompting::Allowed).await?;
    assert_eq!((all.secrets.len(), all.locked), (1, 1));
    assert_eq!(lock(&state).prompts_shown, 1);

    assert!(matches!(
        secrets.delete(&key(), |_| true, Prompting::Never).await,
        Err(SecretServiceError::Locked)
    ));
    assert_eq!(stored(&state), [b"hvs.old".to_vec()]);
    // Nothing but a locked one: the dismissed prompt is the answer.
    assert!(matches!(
        secrets.load_all(&key(), Prompting::Allowed).await,
        Err(SecretServiceError::Dismissed)
    ));
    lock(&state).prompt = PromptAnswer::Accept;
    let all = secrets.load_all(&key(), Prompting::Allowed).await?;
    assert_eq!((all.secrets.len(), all.locked), (1, 0));
    assert!(secrets.delete(&key(), |_| true, Prompting::Allowed).await?);
    assert!(stored(&state).is_empty());

    // One too large to be a token is counted, not read, and can be deleted.
    secrets.store(&key(), "Vault token", b"x").await?;
    lock(&state).pad_secret = asya_connect_platform::secret_service::MAX_SECRET_BYTES;
    let all = secrets.load_all(&key(), Prompting::Never).await?;
    assert_eq!((all.secrets.len(), all.unreadable.len()), (0, 1));
    assert!(secrets.delete(&key(), |_| true, Prompting::Never).await?);
    Ok(())
}

#[tokio::test]
async fn a_prompt_nobody_waits_for_any_more_is_withdrawn() -> TestResult {
    let bus = PrivateBus::start()?;
    let (_service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    {
        let mut state = lock(&state);
        state.locked = true;
        state.prompt = PromptAnswer::Never;
    }
    let wait = async |what: fn(&State) -> bool| {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !what(&lock(&state)) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    };
    // The sign-in that stores is cancelled while the user looks at the prompt.
    let key = key();
    tokio::select! {
        stored = secrets.store(&key, "Vault token", b"hvs.token") => {
            return Err(format!("the prompt was never answered: {stored:?}").into());
        }
        shown = wait(|state| state.prompts_shown == 1) => shown?,
    }
    wait(|state| state.prompts_dismissed == 1).await?;
    assert!(stored(&state).is_empty());
    Ok(())
}

#[tokio::test]
async fn only_the_default_keyring_is_unlocked_to_store() -> TestResult {
    let bus = PrivateBus::start()?;
    let (service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    secrets.store(&key(), "Vault token", b"hvs.now").await?;
    let old = add_old_copy(&service, &state, b"hvs.old").await?;
    {
        // All there is is a copy in the keyring that was the default one, and is locked.
        let mut state = lock(&state);
        state.items.truncate(1);
        state.locked_items = vec![old];
        state.prompt = PromptAnswer::Dismiss;
    }
    secrets.unlock_default().await?;
    assert_eq!(lock(&state).prompts_shown, 0);
    secrets.store(&key(), "Vault token", b"hvs.new").await?;
    assert_eq!(lock(&state).prompts_shown, 0);
    assert_eq!(stored(&state), [b"hvs.old".to_vec(), b"hvs.new".to_vec()]);

    lock(&state).locked = true;
    assert!(matches!(
        secrets.unlock_default().await,
        Err(SecretServiceError::Dismissed)
    ));
    lock(&state).default_alias = false;
    assert!(matches!(
        secrets.unlock_default().await,
        Err(SecretServiceError::NoDefaultCollection)
    ));
    Ok(())
}

#[tokio::test]
async fn only_what_was_chosen_is_deleted() -> TestResult {
    let bus = PrivateBus::start()?;
    let (service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    secrets.store(&key(), "Vault token", b"hvs.now").await?;
    add_old_copy(&service, &state, b"hvs.old").await?;
    let old = |item: Result<&[u8], &SecretServiceError>| item.is_ok_and(|text| text == b"hvs.old");

    // Locked after the search found them open: counted as locked, and not deleted unread.
    lock(&state).locked_on_read = true;
    let all = secrets.load_all(&key(), Prompting::Allowed).await?;
    assert_eq!((all.secrets.len(), all.locked), (0, 2));
    assert!(matches!(
        secrets.delete(&key(), |_| true, Prompting::Never).await,
        Err(SecretServiceError::Locked)
    ));
    assert_eq!(stored(&state).len(), 2);
    lock(&state).locked_on_read = false;

    assert!(secrets.delete(&key(), old, Prompting::Never).await?);
    assert_eq!(stored(&state), [b"hvs.now".to_vec()]);
    assert!(!secrets.delete(&key(), old, Prompting::Never).await?);
    assert_eq!(stored(&state).len(), 1);
    Ok(())
}

#[tokio::test]
async fn an_item_answered_wrongly_does_not_keep_the_others() -> TestResult {
    let bus = PrivateBus::start()?;
    let (service, state) = fake_service(&bus).await?;
    let secrets = SecretService::open(&client_bus(&bus).await?).await?;
    secrets.store(&key(), "Vault token", b"hvs.now").await?;
    let old = add_old_copy(&service, &state, b"hvs.old").await?;
    lock(&state).foreign_items = vec![old];
    let all = secrets.load_all(&key(), Prompting::Never).await?;
    assert_eq!((all.secrets.len(), all.locked), (1, 0));
    assert!(matches!(
        all.unreadable[..],
        [SecretServiceError::InvalidAnswer]
    ));
    // Deleted only when it is chosen, and the others either way.
    assert!(matches!(
        secrets
            .delete(&key(), |item| item.is_ok(), Prompting::Never)
            .await,
        Err(SecretServiceError::InvalidAnswer)
    ));
    assert_eq!(stored(&state), [b"hvs.old".to_vec()]);
    assert!(
        secrets
            .delete(&key(), |item| item.is_err(), Prompting::Never)
            .await?
    );
    assert!(stored(&state).is_empty());
    Ok(())
}
