//! The freedesktop Secret Service (`org.freedesktop.secrets`, Secret Service API 0.2): where
//! Asya Connect keeps what must outlive the process and is not in its own vault, such as a Vault or
//! OpenBao token (ARCHITECTURE sections 4.5 and 6). GNOME Keyring, KWallet (5.97 and later),
//! KeePassXC and `oo7-daemon` serve it on the session bus.
//!
//! The smallest client the specification allows, written on zbus (the session bus connection
//! the crate already has), not a keyring library: `oo7`, the maintained Rust client, brings its
//! own Diffie-Hellman and AES stacks and a file-keyring path for Flatpak that the main process
//! does not need (decision 2026-12-22, ARCHITECTURE section 6).
//!
//! - **Session**: `dh-ietf1024-sha256-aes128-cbc-pkcs7`, a key of its own for each session, so
//!   that a secret crosses the bus encrypted; `plain` only when the service answers
//!   that it does not support it (`org.freedesktop.DBus.Error.NotSupported`), as libsecret does.
//!   Any other failure is an error, never a reason to send the secret in the clear. This keeps a
//!   token from whoever records the bus: a program that may watch the bus is not one that may
//!   read the keyring, which can be locked or ask before it answers a program.
//! - **Items** are found by attributes only ([`SecretKey`]): `xdg:schema` names the kind of
//!   secret (as libsecret does, so a keyring manager groups them), then the kind's own
//!   attributes. Attributes are stored unencrypted by every service: they hold names, never
//!   secrets. Labels are shown to the user in keyring managers.
//! - **Writes** go to the `default` collection (`ReadAlias("default")`), replacing an item with
//!   the same attributes (`CreateItem(replace = true)`). A locked collection or item is
//!   unlocked first; when the service needs the user's word it returns a prompt, which is shown
//!   (`Prompt("")`) and waited for (`Completed`), for at most [`PROMPT_TIMEOUT`].
//! - **Reads and deletes** search the attributes in every collection. After the user chose
//!   another default collection, the same attributes may be in several: a read prefers the default
//!   one, and a write deletes the others that are not locked.
//! - **Prompts** are for what the user just asked for. Work in the background passes
//!   [`Prompting::Never`]: a locked item is then [`SecretServiceError::Locked`], nothing is asked
//!   to be unlocked and no prompt is shown.
//! - **Bounds and text**: a secret read back is at most [`MAX_SECRET_BYTES`]; errors keep D-Bus's
//!   text only escaped and cut ([`DbusFailure`]); nothing here logs a secret or an attribute
//!   value.
//!
//! What it cannot do: wipe the bytes zbus serialised into a message buffer, or the reply buffer
//! a secret was read from; they are freed when the message is dropped, right after the call, and
//! in an encrypted session hold only the ciphertext. The secret itself is handed in and out only as wiped memory ([`Zeroizing`]).

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use futures_util::StreamExt as _;
use zbus::proxy::CacheProperties;
use zbus::{OwnedObjectPath, OwnedVariant, Variant};
use zeroize::Zeroizing;

use crate::bus::{DbusFailure, SessionBus};

mod transfer;

use transfer::{Exchange, SessionKey, TransferError};

/// The bus name of the Secret Service.
pub const SERVICE_NAME: &str = "org.freedesktop.secrets";
/// Its object path.
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";
/// The path the specification uses for "none" (no prompt, no collection).
const NONE: &str = "/";

/// How long a call to the service may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a prompt may wait for the user (unlocking a keyring, approving an access).
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);
/// The largest secret read back, in bytes.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
/// The most items a search may find before it is refused.
const MAX_ITEMS: usize = 256;
/// How many encrypted sessions are opened for one whose key every service derives alike
/// ([`Exchange::finish`] refuses one in 256).
const MAX_EXCHANGES: usize = 4;

/// The `xdg:schema` of a Vault or OpenBao token.
pub const VAULT_TOKEN_SCHEMA: &str = "io.github.dogusp.AsyaConnect.VaultToken";

/// Whether the keyring may ask the user something, such as its password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompting {
    /// The user is waiting for this: a prompt is shown and waited for.
    Allowed,
    /// Work in the background: no prompt is shown, and what would need one is
    /// [`SecretServiceError::Locked`].
    Never,
}

/// Which stored secret: its schema and attributes.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    schema: &'static str,
    attributes: Vec<(&'static str, String)>,
}

impl SecretKey {
    /// The token of a Vault or OpenBao server, for one namespace. Attributes (stored
    /// unencrypted, as every attribute is): `xdg:schema` [`VAULT_TOKEN_SCHEMA`], `server` the
    /// server's address as `VAULT_ADDR` writes it, `namespace` the namespace or empty.
    #[must_use]
    pub fn vault_token(server: &str, namespace: Option<&str>) -> Self {
        Self {
            schema: VAULT_TOKEN_SCHEMA,
            attributes: vec![
                ("server", server.to_owned()),
                ("namespace", namespace.unwrap_or_default().to_owned()),
            ],
        }
    }

    /// The attributes as the service gets them, the schema first.
    fn to_map(&self) -> HashMap<&str, &str> {
        let mut map = HashMap::with_capacity(self.attributes.len() + 1);
        map.insert("xdg:schema", self.schema);
        for (name, value) in &self.attributes {
            map.insert(*name, value.as_str());
        }
        map
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The schema only: attribute values name servers, which logs do not need.
        f.debug_struct("SecretKey")
            .field("schema", &self.schema)
            .finish_non_exhaustive()
    }
}

/// Every secret found under one key ([`SecretService::load_all`]).
#[derive(Default)]
pub struct StoredSecrets {
    /// Those that could be read.
    pub secrets: Vec<Zeroizing<Vec<u8>>>,
    /// Why each of those that could not be read could not: [`SecretServiceError::TooLarge`] or
    /// [`SecretServiceError::InvalidAnswer`].
    pub unreadable: Vec<SecretServiceError>,
    /// How many are locked.
    pub locked: usize,
}

impl fmt::Debug for StoredSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSecrets")
            .field("secrets", &self.secrets.len())
            .field("unreadable", &self.unreadable)
            .field("locked", &self.locked)
            .finish()
    }
}

/// Whether a failure to read an item is about that item alone, not about the service.
fn is_about_item(error: &SecretServiceError) -> bool {
    matches!(
        error,
        SecretServiceError::TooLarge | SecretServiceError::InvalidAnswer
    )
}

/// Why the Secret Service could not do what was asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretServiceError {
    /// No program serves the Secret Service on this session bus.
    #[error(
        "no keyring answers on this desktop (the Secret Service): install or start GNOME Keyring, \
         KWallet or KeePassXC with its Secret Service integration"
    )]
    Unavailable,
    /// The service has no default collection to store into.
    #[error("the keyring has no default collection: create or choose one in the keyring manager")]
    NoDefaultCollection,
    /// The keyring is locked, or asks before it gives the secret, and no prompt was allowed
    /// ([`Prompting::Never`]); or it was locked just before the secret was read.
    #[error("the keyring is locked")]
    Locked,
    /// The user dismissed the keyring's prompt.
    #[error("the keyring was not unlocked")]
    Dismissed,
    /// The keyring did not answer, or the prompt was not answered, in time.
    #[error("the keyring did not answer in time")]
    TimedOut,
    /// The service answered something the specification does not allow.
    #[error("the keyring answered something unexpected")]
    InvalidAnswer,
    /// The secret read back is larger than [`MAX_SECRET_BYTES`].
    #[error("the stored secret is larger than Asya Connect accepts")]
    TooLarge,
    /// The kernel's random number generator could not be read.
    #[error("this computer's random number generator could not be read")]
    RandomUnavailable,
    /// The service refused the call.
    #[error("the keyring refused the request: {source}")]
    Failed {
        /// What D-Bus said, escaped and cut.
        #[source]
        source: DbusFailure,
    },
}

impl SecretServiceError {
    fn from_zbus(error: zbus::Error) -> Self {
        match error_name(&error).as_deref() {
            Some(
                "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner",
            ) => Self::Unavailable,
            Some("org.freedesktop.Secret.Error.NoSuchObject") => Self::NoDefaultCollection,
            Some("org.freedesktop.Secret.Error.IsLocked") => Self::Locked,
            _ => Self::Failed {
                source: DbusFailure::zbus(error),
            },
        }
    }
}

/// The D-Bus name of an error another program answered with.
fn error_name(error: &zbus::Error) -> Option<String> {
    match error {
        zbus::Error::MethodError(name, _, _) => Some(name.as_str().to_owned()),
        zbus::Error::FDO(fdo) => Some(zbus::DBusError::name(&**fdo).as_str().to_owned()),
        _ => None,
    }
}

impl From<TransferError> for SecretServiceError {
    fn from(error: TransferError) -> Self {
        match error {
            TransferError::Random => Self::RandomUnavailable,
            TransferError::Invalid => Self::InvalidAnswer,
        }
    }
}

/// An open session with the Secret Service.
pub struct SecretService {
    connection: zbus::Connection,
    session: OwnedObjectPath,
    /// The key secrets cross the bus under; `None` in a `plain` session.
    key: Option<SessionKey>,
    prompt_timeout: Duration,
}

impl fmt::Debug for SecretService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretService")
            .field("session", &self.session.as_str())
            .field("encrypted", &self.is_encrypted())
            .finish_non_exhaustive()
    }
}

/// A call with [`CALL_TIMEOUT`].
async fn timed<T>(call: impl Future<Output = zbus::Result<T>>) -> Result<T, SecretServiceError> {
    match tokio::time::timeout(CALL_TIMEOUT, call).await {
        Ok(result) => result.map_err(SecretServiceError::from_zbus),
        Err(_) => Err(SecretServiceError::TimedOut),
    }
}

/// As [`timed`]; `None` when the service answered that it does not support what was asked.
async fn supported<T>(
    call: impl Future<Output = zbus::Result<T>>,
) -> Result<Option<T>, SecretServiceError> {
    match tokio::time::timeout(CALL_TIMEOUT, call).await {
        Ok(Ok(reply)) => Ok(Some(reply)),
        Ok(Err(error))
            if error_name(&error).as_deref() == Some("org.freedesktop.DBus.Error.NotSupported") =>
        {
            Ok(None)
        }
        Ok(Err(error)) => Err(SecretServiceError::from_zbus(error)),
        Err(_) => Err(SecretServiceError::TimedOut),
    }
}

/// Reads a reply's body as `T`, or the answer is invalid.
fn body<T>(reply: &zbus::message::Message) -> Result<T, SecretServiceError>
where
    T: for<'d> serde::Deserialize<'d> + zbus::zvariant::Type,
{
    reply
        .body()
        .deserialize::<T>()
        .map_err(|_| SecretServiceError::InvalidAnswer)
}

/// The `(oayays)` secret structure: session, parameters, value, content type.
type WireSecret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

impl SecretService {
    /// Opens a session with the service on `bus`: an encrypted one, or a `plain` one when the
    /// service says that it does not support the other.
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::Unavailable`] when no program serves it; others as their names say.
    pub async fn open(bus: &SessionBus) -> Result<Self, SecretServiceError> {
        Self::open_with_prompt_timeout(bus, PROMPT_TIMEOUT).await
    }

    /// As [`open`](Self::open), waiting at most `prompt_timeout` for a prompt.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub async fn open_with_prompt_timeout(
        bus: &SessionBus,
        prompt_timeout: Duration,
    ) -> Result<Self, SecretServiceError> {
        let connection = bus.connection().clone();
        let service = proxy(&connection, SERVICE_PATH, SERVICE).await?;
        for _ in 0..MAX_EXCHANGES {
            let exchange = Exchange::new()?;
            let input = (
                transfer::ALGORITHM,
                Variant::from(exchange.public().as_slice()),
            );
            let Some(reply) = supported(service.call_method("OpenSession", &input)).await? else {
                let input = ("plain", Variant::from(""));
                let reply = timed(service.call_method("OpenSession", &input)).await?;
                let (_, session) = Self::opened(&connection, &reply, prompt_timeout)?;
                return Ok(session);
            };
            // Dropping `session`, here or on an error, closes it.
            let (output, mut session) = Self::opened(&connection, &reply, prompt_timeout)?;
            let output =
                Vec::<u8>::try_from(output).map_err(|_| SecretServiceError::InvalidAnswer)?;
            if let Some(key) = exchange.finish(&output)? {
                session.key = Some(key);
                return Ok(session);
            }
        }
        // One chance in 2^32 with a service that draws its numbers at random.
        Err(SecretServiceError::InvalidAnswer)
    }

    /// The session an `OpenSession` reply names, without its key, and the service's output.
    fn opened(
        connection: &zbus::Connection,
        reply: &zbus::message::Message,
        prompt_timeout: Duration,
    ) -> Result<(OwnedVariant, Self), SecretServiceError> {
        let (output, session): (OwnedVariant, OwnedObjectPath) = body(reply)?;
        if session.as_str() == NONE {
            return Err(SecretServiceError::InvalidAnswer);
        }
        let session = Self {
            connection: connection.clone(),
            session,
            key: None,
            prompt_timeout,
        };
        Ok((output, session))
    }

    /// Whether secrets cross the bus encrypted in this session. False only with a service that
    /// does not support it.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.key.is_some()
    }

    /// Stores `secret` under `key` in the default collection, replacing what was stored under
    /// the same key there, and deletes what other collections that are not locked hold under it;
    /// `label` is what keyring managers show. The user is waiting for it: a locked keyring shows
    /// its prompt.
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::NoDefaultCollection`], [`SecretServiceError::Dismissed`] when the
    /// user did not unlock the keyring; others as their names say.
    pub async fn store(
        &self,
        key: &SecretKey,
        label: &str,
        secret: &[u8],
    ) -> Result<(), SecretServiceError> {
        let collection = self.unlocked_default().await?;
        let collection = proxy(&self.connection, collection.as_str(), COLLECTION).await?;
        let mut properties: HashMap<&str, Variant<'_>> = HashMap::new();
        properties.insert("org.freedesktop.Secret.Item.Label", Variant::from(label));
        properties.insert(
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(key.to_map()),
        );
        let sealed = self.key.as_ref().map(|key| key.seal(secret)).transpose()?;
        let (parameters, value): (&[u8], &[u8]) = match &sealed {
            Some(sealed) => (&sealed.parameters, &sealed.value),
            None => (&[], secret),
        };
        let wire = (self.session.as_ref(), parameters, value, "text/plain");
        let reply = timed(collection.call_method("CreateItem", &(properties, wire, true))).await?;
        let (item, prompt): (OwnedObjectPath, OwnedObjectPath) = body(&reply)?;
        let result = self.prompt(&prompt, Prompting::Allowed).await?;
        // Created behind a prompt, the item is named by the prompt's result.
        let created = if item.as_str() == NONE {
            result.and_then(|result| OwnedObjectPath::try_from(result).ok())
        } else {
            Some(item)
        };
        if let Some(created) = created {
            self.remove_others(key, &created).await;
        }
        Ok(())
    }

    /// Unlocks the default collection, where [`store`](Self::store) writes, and no other. The user
    /// is waiting for it: a locked one shows its prompt.
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::NoDefaultCollection`], [`SecretServiceError::Dismissed`] when the
    /// user did not unlock it; others as their names say.
    pub async fn unlock_default(&self) -> Result<(), SecretServiceError> {
        self.unlocked_default().await.map(|_| ())
    }

    /// The path of the default collection, unlocked.
    async fn unlocked_default(&self) -> Result<OwnedObjectPath, SecretServiceError> {
        let collection = self.default_collection().await?;
        if collection.as_str() == NONE {
            return Err(SecretServiceError::NoDefaultCollection);
        }
        self.unlock(std::slice::from_ref(&collection), Prompting::Allowed)
            .await?;
        Ok(collection)
    }

    /// The secret stored under `key`, if any. When several are, as after the user chose another
    /// default collection, the one in the default collection, where [`store`](Self::store) writes;
    /// after that one that is not locked before one that is.
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::Dismissed`] when the user did not unlock it,
    /// [`SecretServiceError::Locked`] when it is locked and `prompting` is
    /// [`Prompting::Never`], [`SecretServiceError::TooLarge`]; others as their names say.
    pub async fn load(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretServiceError> {
        let (unlocked, locked) = self.search(key).await?;
        let mut items: Vec<(OwnedObjectPath, bool)> = unlocked
            .into_iter()
            .map(|item| (item, false))
            .chain(locked.into_iter().map(|item| (item, true)))
            .collect();
        if items.len() > 1 {
            let inside = format!("{}/", self.default_collection().await?.as_str());
            items.sort_by_key(|(item, locked)| (!item.as_str().starts_with(&inside), *locked));
        }
        let Some((item, locked)) = items.into_iter().next() else {
            return Ok(None);
        };
        if locked {
            self.unlock(std::slice::from_ref(&item), prompting).await?;
        }
        self.read(&item).await.map(Some)
    }

    /// Every secret stored under `key`, in every collection. A locked one is unlocked when
    /// prompts are allowed; one that stays locked, because they are not or because the user
    /// dismissed the prompt, is only counted, and so is one that was locked again before it was
    /// read. One that cannot be read does not keep the others.
    ///
    /// # Errors
    ///
    /// [`SecretServiceError::Dismissed`] when the user dismissed the prompt and nothing could be
    /// read without it; others as their names say.
    pub async fn load_all(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<StoredSecrets, SecretServiceError> {
        let (mut items, mut locked) = self.search(key).await?;
        if !locked.is_empty() && prompting == Prompting::Allowed {
            match self.unlock(&locked, prompting).await {
                Ok(()) => items.append(&mut locked),
                Err(SecretServiceError::Dismissed) => {
                    (items, locked) = self.search(key).await?;
                    if items.is_empty() && !locked.is_empty() {
                        return Err(SecretServiceError::Dismissed);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        let mut stored = StoredSecrets {
            locked: locked.len(),
            ..StoredSecrets::default()
        };
        for item in &items {
            match self.read(item).await {
                Ok(secret) => stored.secrets.push(secret),
                Err(error) if is_about_item(&error) => stored.unreadable.push(error),
                Err(SecretServiceError::Locked) => stored.locked += 1,
                Err(error) => return Err(error),
            }
        }
        Ok(stored)
    }

    /// The secret of `item`, which is not locked.
    async fn read(&self, item: &OwnedObjectPath) -> Result<Zeroizing<Vec<u8>>, SecretServiceError> {
        let item = proxy(&self.connection, item.as_str(), ITEM).await?;
        let reply = timed(item.call_method("GetSecret", &(self.session.as_ref(),))).await?;
        let (session, parameters, value, _content_type): WireSecret = body(&reply)?;
        let value = Zeroizing::new(value);
        if session != self.session {
            return Err(SecretServiceError::InvalidAnswer);
        }
        // Checked before anything is decrypted: a ciphertext is at most one block longer.
        let padding = if self.is_encrypted() {
            transfer::BLOCK
        } else {
            0
        };
        if value.len() > MAX_SECRET_BYTES + padding {
            return Err(SecretServiceError::TooLarge);
        }
        let value = match &self.key {
            Some(key) => key.open(&parameters, value)?,
            None => value,
        };
        if value.len() > MAX_SECRET_BYTES {
            return Err(SecretServiceError::TooLarge);
        }
        Ok(value)
    }

    /// Deletes the secrets stored under `key` that `which` chooses; whether there was one. Each is
    /// read right before, and `which` gets what it holds, or why that could not be read
    /// ([`SecretServiceError::TooLarge`], [`SecretServiceError::InvalidAnswer`]): so nothing is
    /// deleted that the caller has not accounted for, such as one that was locked when it looked,
    /// or that another program has stored since. Those that are not locked go first, and one that
    /// cannot be deleted does not keep the others.
    ///
    /// # Errors
    ///
    /// The first failure, after everything else was tried: [`SecretServiceError::Dismissed`] when
    /// the user did not unlock a locked one; [`SecretServiceError::Locked`] when one is locked,
    /// or the service asks before it deletes, and `prompting` is [`Prompting::Never`]; why one
    /// could not be read that `which` did not choose; others as their names say.
    pub async fn delete(
        &self,
        key: &SecretKey,
        which: impl Fn(Result<&[u8], &SecretServiceError>) -> bool + Send + Sync,
        prompting: Prompting,
    ) -> Result<bool, SecretServiceError> {
        let (mut items, locked) = self.search(key).await?;
        let mut deleted = false;
        let mut failure = None;
        for unlocking in [false, true] {
            if unlocking {
                if locked.is_empty() {
                    break;
                }
                if let Err(error) = self.unlock(&locked, prompting).await {
                    failure.get_or_insert(error);
                    break;
                }
                items.clone_from(&locked);
            }
            for item in &items {
                match self.remove_if(item, &which, prompting).await {
                    Ok(removed) => deleted |= removed,
                    Err(error) => {
                        failure.get_or_insert(error);
                    }
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(deleted),
        }
    }

    /// Deletes one item if `which` chooses what it holds; whether it did.
    async fn remove_if(
        &self,
        item: &OwnedObjectPath,
        which: &(impl Fn(Result<&[u8], &SecretServiceError>) -> bool + Send + Sync),
        prompting: Prompting,
    ) -> Result<bool, SecretServiceError> {
        match self.read(item).await {
            Ok(secret) => {
                if !which(Ok(&secret)) {
                    return Ok(false);
                }
            }
            Err(error) => {
                if !is_about_item(&error) || !which(Err(&error)) {
                    return Err(error);
                }
            }
        }
        self.remove(item, prompting).await?;
        Ok(true)
    }

    /// Deletes one item.
    async fn remove(
        &self,
        item: &OwnedObjectPath,
        prompting: Prompting,
    ) -> Result<(), SecretServiceError> {
        let proxy = proxy(&self.connection, item.as_str(), ITEM).await?;
        let reply = timed(proxy.call_method("Delete", &())).await?;
        let prompt: OwnedObjectPath = body(&reply)?;
        self.prompt(&prompt, prompting).await?;
        Ok(())
    }

    /// Deletes what is stored under `key` besides `created`, which was stored just now: copies in
    /// other collections, left from when one of them was the default. Best effort and without
    /// prompts, as the user asked for the new one to be stored, not for this; `load` prefers the
    /// new one to what stays.
    async fn remove_others(&self, key: &SecretKey, created: &OwnedObjectPath) {
        let Ok((items, _locked)) = self.search(key).await else {
            return;
        };
        // Only when the service names the new item the same way here; otherwise it could be
        // taken for one of the others.
        if !items.contains(created) {
            return;
        }
        for item in items.iter().filter(|item| *item != created) {
            let _ = self.remove(item, Prompting::Never).await;
        }
    }

    /// The path of the default collection; `/` when there is none.
    async fn default_collection(&self) -> Result<OwnedObjectPath, SecretServiceError> {
        let service = proxy(&self.connection, SERVICE_PATH, SERVICE).await?;
        let reply = timed(service.call_method("ReadAlias", &("default",))).await?;
        body(&reply)
    }

    /// The items stored under `key`: the unlocked ones and the locked ones.
    async fn search(
        &self,
        key: &SecretKey,
    ) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), SecretServiceError> {
        let service = proxy(&self.connection, SERVICE_PATH, SERVICE).await?;
        let reply = timed(service.call_method("SearchItems", &(key.to_map(),))).await?;
        let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = body(&reply)?;
        if unlocked.len().saturating_add(locked.len()) > MAX_ITEMS {
            return Err(SecretServiceError::InvalidAnswer);
        }
        Ok((unlocked, locked))
    }

    /// Unlocks `objects`, prompting the user if the service asks to. Without prompting the
    /// service is not even asked: whatever it would do for it, the user did not ask for.
    async fn unlock(
        &self,
        objects: &[OwnedObjectPath],
        prompting: Prompting,
    ) -> Result<(), SecretServiceError> {
        if prompting == Prompting::Never {
            return Err(SecretServiceError::Locked);
        }
        let service = proxy(&self.connection, SERVICE_PATH, SERVICE).await?;
        let paths: Vec<&OwnedObjectPath> = objects.iter().collect();
        let reply = timed(service.call_method("Unlock", &(paths,))).await?;
        let (_unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = body(&reply)?;
        self.prompt(&prompt, prompting).await?;
        Ok(())
    }

    /// Shows a prompt the service returned and waits for its `Completed` signal, whose result it
    /// returns; nothing to do for the path `/`. Without prompting it is withdrawn instead, never
    /// shown.
    async fn prompt(
        &self,
        prompt: &OwnedObjectPath,
        prompting: Prompting,
    ) -> Result<Option<OwnedVariant>, SecretServiceError> {
        if prompt.as_str() == NONE {
            return Ok(None);
        }
        let proxy = proxy(&self.connection, prompt.as_str(), PROMPT).await?;
        if prompting == Prompting::Never {
            let _ = tokio::time::timeout(CALL_TIMEOUT, proxy.call_method("Dismiss", &())).await;
            return Err(SecretServiceError::Locked);
        }
        // Subscribed before the prompt is shown, so its answer cannot be missed.
        let mut completed = timed(proxy.receive_signal("Completed")).await?;
        let mut shown = Shown {
            proxy: proxy.clone(),
            over: false,
        };
        timed(proxy.call_method("Prompt", &("",))).await?;
        let signal = match tokio::time::timeout(self.prompt_timeout, completed.next()).await {
            Ok(Some(signal)) => signal,
            Ok(None) => return Err(SecretServiceError::InvalidAnswer),
            Err(_) => {
                // Withdraw the prompt the user did not answer.
                let _ = tokio::time::timeout(CALL_TIMEOUT, proxy.call_method("Dismiss", &())).await;
                shown.over = true;
                return Err(SecretServiceError::TimedOut);
            }
        };
        shown.over = true;
        let (dismissed, result): (bool, OwnedVariant) = body(&signal)?;
        if dismissed {
            Err(SecretServiceError::Dismissed)
        } else {
            Ok(Some(result))
        }
    }
}

/// A prompt on the user's screen. One that nobody waits for any more (the caller was cancelled)
/// is withdrawn: answered later, it would store or delete something that the caller has given up.
struct Shown {
    proxy: zbus::Proxy<'static>,
    /// It was answered or withdrawn.
    over: bool,
}

impl Drop for Shown {
    fn drop(&mut self) {
        if self.over {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let proxy = self.proxy.clone();
            handle.spawn(async move {
                let _ = tokio::time::timeout(CALL_TIMEOUT, proxy.call_method("Dismiss", &())).await;
            });
        }
    }
}

impl Drop for SecretService {
    fn drop(&mut self) {
        // Closing the session is a courtesy (the service closes it when the connection goes);
        // a drop cannot wait for it, so it is sent without a reply on the runtime, if any.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let connection = self.connection.clone();
            let session = self.session.clone();
            handle.spawn(async move {
                if let Ok(proxy) = proxy(
                    &connection,
                    session.as_str(),
                    "org.freedesktop.Secret.Session",
                )
                .await
                {
                    let _ =
                        tokio::time::timeout(CALL_TIMEOUT, proxy.call_method("Close", &())).await;
                }
            });
        }
    }
}

/// A proxy without the property cache.
async fn proxy(
    connection: &zbus::Connection,
    path: &str,
    interface: &'static str,
) -> Result<zbus::Proxy<'static>, SecretServiceError> {
    let path = zbus::ObjectPath::try_from(path.to_owned())
        .map_err(|_| SecretServiceError::InvalidAnswer)?;
    timed(
        zbus::proxy::Builder::<zbus::Proxy<'static>>::new(connection)
            .destination(SERVICE_NAME)
            .path(path)
            .interface(interface)
            .cache_properties(CacheProperties::No)
            .build(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vault_token_key_names_its_schema_and_server() {
        let key = SecretKey::vault_token("https://vault.example:8200", Some("team"));
        let map = key.to_map();
        assert_eq!(map.get("xdg:schema"), Some(&VAULT_TOKEN_SCHEMA));
        assert_eq!(map.get("server"), Some(&"https://vault.example:8200"));
        assert_eq!(map.get("namespace"), Some(&"team"));
        let root = SecretKey::vault_token("https://vault.example:8200", None);
        assert_eq!(root.to_map().get("namespace"), Some(&""));
        assert_ne!(key, root);
        // The server's address stays out of logs.
        assert!(!format!("{key:?}").contains("vault.example"));
    }
}
