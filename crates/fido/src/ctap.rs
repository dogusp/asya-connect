//! The messages of CTAP2 (CTAP 2.1, section 6) that this crate uses: requests written, answers read.
//!
//! An answer is a status byte and a CBOR map. Unknown keys of a map are passed over, as the specification
//! asks; what is missing or of another kind is an error.

use sha2::{Digest, Sha256};

use crate::cbor::{self, Map, Value, Writer};
use crate::error::FidoError;
use crate::pin::{Agreement, PinHash, Protocol, Token};
use crate::request::{self, Application, CLIENT_DATA, USER_NAME};

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const GET_INFO: u8 = 0x04;
const CLIENT_PIN: u8 = 0x06;
const SELECTION: u8 = 0x0b;

/// The status bytes that mean something to us (CTAP 2.1, section 8.2).
pub(crate) mod status {
    pub(crate) const OK: u8 = 0x00;
    pub(crate) const CHANNEL_BUSY: u8 = 0x06;
    pub(crate) const LIMIT_EXCEEDED: u8 = 0x15;
    pub(crate) const UNSUPPORTED_EXTENSION: u8 = 0x16;
    pub(crate) const INVALID_CREDENTIAL: u8 = 0x22;
    pub(crate) const UNSUPPORTED_ALGORITHM: u8 = 0x26;
    pub(crate) const OPERATION_DENIED: u8 = 0x27;
    pub(crate) const KEY_STORE_FULL: u8 = 0x28;
    pub(crate) const KEEPALIVE_CANCEL: u8 = 0x2d;
    pub(crate) const NO_CREDENTIALS: u8 = 0x2e;
    pub(crate) const USER_ACTION_TIMEOUT: u8 = 0x2f;
    pub(crate) const PIN_INVALID: u8 = 0x31;
    pub(crate) const PIN_BLOCKED: u8 = 0x32;
    pub(crate) const PIN_AUTH_INVALID: u8 = 0x33;
    pub(crate) const PIN_AUTH_BLOCKED: u8 = 0x34;
    pub(crate) const PIN_NOT_SET: u8 = 0x35;
    pub(crate) const PIN_POLICY_VIOLATION: u8 = 0x37;
    pub(crate) const REQUEST_TOO_LARGE: u8 = 0x39;
    pub(crate) const ACTION_TIMEOUT: u8 = 0x3a;
}

/// The error a status stands for, where the request gives it no meaning of its own.
pub(crate) fn error_of(code: u8) -> FidoError {
    match code {
        status::CHANNEL_BUSY => FidoError::InUse,
        status::OPERATION_DENIED => FidoError::Refused,
        status::KEY_STORE_FULL => FidoError::Full,
        status::KEEPALIVE_CANCEL => FidoError::Cancelled,
        status::USER_ACTION_TIMEOUT | status::ACTION_TIMEOUT => FidoError::NotTouched,
        status::PIN_BLOCKED => FidoError::Locked,
        status::PIN_AUTH_BLOCKED => FidoError::TakeOut,
        status::PIN_NOT_SET => FidoError::NoPin,
        status::PIN_POLICY_VIOLATION => FidoError::PinMustChange,
        status::UNSUPPORTED_EXTENSION | status::UNSUPPORTED_ALGORITHM => FidoError::NotCapable,
        _ => FidoError::Misbehaves("its status"),
    }
}

/// The status and what follows it.
pub(crate) fn split(answer: &[u8]) -> Result<(u8, &[u8]), FidoError> {
    let (code, body) = answer
        .split_first()
        .ok_or(FidoError::Misbehaves("an empty answer"))?;
    Ok((*code, body))
}

/// The map of an answer that must be a good one.
fn body<'a>(answer: &'a [u8], what: &'static str) -> Result<Map<'a>, FidoError> {
    match split(answer)? {
        (status::OK, body) => match cbor::read(body) {
            Ok(Value::Map(map)) => Ok(map),
            _ => Err(FidoError::Misbehaves(what)),
        },
        (code, _) => Err(error_of(code)),
    }
}

/// A request without parameters, or with the map `writer` holds.
fn message(command: u8, writer: Writer) -> Vec<u8> {
    let mut message = vec![command];
    message.extend(writer.finish());
    message
}

/// What a key says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Info {
    /// Whether it has what a secret needs: CTAP2, `hmac-secret`, `credProtect`, and a PIN that may be used.
    pub(crate) capable: bool,
    pub(crate) pin_set: bool,
    /// Whether it gives tokens with permissions (CTAP 2.1), rather than the older kind.
    pub(crate) permissions: bool,
    /// Whether it has the command to be chosen by a touch (CTAP 2.1).
    pub(crate) selection: bool,
    /// The protocol to use, and `None` when it names only ones we don't know.
    pub(crate) protocol: Option<Protocol>,
    pub(crate) min_pin_chars: usize,
    pub(crate) pin_must_change: bool,
    /// The longest request it takes.
    pub(crate) max_message: usize,
    /// The longest credential id it takes, when it says so.
    pub(crate) max_credential_id: Option<usize>,
}

pub(crate) fn get_info() -> Vec<u8> {
    vec![GET_INFO]
}

impl Info {
    pub(crate) fn read(answer: &[u8]) -> Result<Self, FidoError> {
        let wrong = FidoError::Misbehaves("what it says about itself");
        let map = body(answer, "what it says about itself")?;
        let names = |key| -> Vec<&str> {
            map.number(key)
                .and_then(Value::array)
                .unwrap_or_default()
                .iter()
                .filter_map(Value::text)
                .collect()
        };
        let number = |key| {
            map.number(key)
                .and_then(Value::unsigned)
                .and_then(|n| usize::try_from(n).ok())
        };
        let versions = names(1);
        if versions.is_empty() {
            return Err(wrong);
        }
        let extensions = names(2);
        let options = map.number(4).and_then(Value::map);
        let option = |name| options.and_then(|map| map.name(name)).and_then(Value::bool);
        let newer = versions
            .iter()
            .any(|v| matches!(*v, "FIDO_2_1" | "FIDO_2_2"));
        // The key's own order is its preference; without a list there is only the first (CTAP 2.0).
        let protocol = match map.number(6).and_then(Value::array) {
            None => Some(Protocol::One),
            Some(list) => list.iter().find_map(|n| match n.unsigned() {
                Some(1) => Some(Protocol::One),
                Some(2) => Some(Protocol::Two),
                _ => None,
            }),
        };
        // `clientPin` is absent on a key that can't have a PIN, false on one that has none yet.
        let pin = option("clientPin");
        let capable = versions
            .iter()
            .any(|version| version.starts_with("FIDO_2_"))
            && extensions.contains(&"hmac-secret")
            && extensions.contains(&"credProtect")
            && pin.is_some()
            && option("noMcGaPermissionsWithClientPin") != Some(true)
            && protocol.is_some();
        Ok(Self {
            capable,
            pin_set: pin == Some(true),
            permissions: option("pinUvAuthToken") == Some(true),
            selection: newer,
            protocol,
            min_pin_chars: number(0x0d).unwrap_or(4).clamp(4, 63),
            pin_must_change: map.number(0x0c).and_then(Value::bool) == Some(true),
            max_message: number(5).unwrap_or(1024).max(1024),
            max_credential_id: number(8),
        })
    }
}

/// Asks for a touch and nothing else.
pub(crate) fn selection() -> Vec<u8> {
    vec![SELECTION]
}

/// The same for a key without that command: a request with an empty authentication, which a key answers
/// with an error after a touch (CTAP 2.1, section 6.1.2, step 1; the same in CTAP 2.0).
pub(crate) fn touch_only(protocol: Protocol) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.map(6);
    writer.unsigned(1).bytes(&[0; 32]);
    write_application(
        &mut writer,
        &Application {
            id: "touch.invalid",
            name: "touch",
        },
    );
    write_user(&mut writer, &[1]);
    write_algorithms(&mut writer);
    writer.unsigned(8).bytes(&[]);
    writer.unsigned(9).unsigned(protocol.number());
    message(MAKE_CREDENTIAL, writer)
}

/// Whether an answer to [`selection`] or [`touch_only`] means a touch.
pub(crate) fn is_touch(code: u8) -> bool {
    matches!(
        code,
        status::OK | status::PIN_INVALID | status::PIN_AUTH_INVALID | status::PIN_NOT_SET
    )
}

pub(crate) fn get_pin_retries(protocol: Protocol) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.map(2);
    writer.unsigned(1).unsigned(protocol.number());
    writer.unsigned(2).unsigned(1);
    message(CLIENT_PIN, writer)
}

/// How often a PIN may still be tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Retries {
    pub(crate) left: u32,
    /// The key takes no PIN before it was taken out and put in again.
    pub(crate) take_out: bool,
}

impl Retries {
    pub(crate) fn read(answer: &[u8]) -> Result<Self, FidoError> {
        let wrong = "how many tries it has left";
        let map = body(answer, wrong)?;
        let left = map
            .number(3)
            .and_then(Value::unsigned)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n <= 255)
            .ok_or(FidoError::Misbehaves(wrong))?;
        Ok(Self {
            left,
            take_out: map.number(4).and_then(Value::bool) == Some(true),
        })
    }
}

pub(crate) fn get_key_agreement(protocol: Protocol) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.map(2);
    writer.unsigned(1).unsigned(protocol.number());
    writer.unsigned(2).unsigned(2);
    message(CLIENT_PIN, writer)
}

pub(crate) fn read_key_agreement(
    protocol: Protocol,
    answer: &[u8],
) -> Result<Agreement, FidoError> {
    let what = "its key agreement key";
    let map = body(answer, what)?;
    let key = map
        .number(1)
        .and_then(Value::map)
        .ok_or(FidoError::Misbehaves(what))?;
    Agreement::with(protocol, key)
}

/// What a token is wanted for (CTAP 2.1, section 6.5.5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Permission {
    MakeCredential,
    GetAssertion,
}

/// Asks for a token for the PIN: with the one permission it is for and for this application only, when the
/// key can do that.
pub(crate) fn get_token(
    agreement: &Agreement,
    pin: &PinHash,
    permission: Option<Permission>,
    application: &Application<'_>,
) -> Result<Vec<u8>, FidoError> {
    let mut writer = Writer::default();
    writer.map(if permission.is_some() { 6 } else { 4 });
    writer.unsigned(1).unsigned(agreement.protocol().number());
    writer
        .unsigned(2)
        .unsigned(if permission.is_some() { 9 } else { 5 });
    writer.unsigned(3);
    agreement.write_point(&mut writer);
    writer.unsigned(6).bytes(&agreement.seal_pin(pin)?);
    if let Some(permission) = permission {
        writer.unsigned(9).unsigned(match permission {
            Permission::MakeCredential => 1,
            Permission::GetAssertion => 2,
        });
        writer.unsigned(10).text(application.id);
    }
    Ok(message(CLIENT_PIN, writer))
}

pub(crate) fn read_token(agreement: &Agreement, answer: &[u8]) -> Result<Token, FidoError> {
    let what = "its token";
    let map = body(answer, what)?;
    let sealed = map
        .number(2)
        .and_then(Value::bytes)
        .ok_or(FidoError::Misbehaves(what))?;
    agreement.open_token(sealed)
}

fn client_data_hash() -> [u8; 32] {
    Sha256::digest(CLIENT_DATA).into()
}

/// The parameter 2 of makeCredential.
fn write_application(writer: &mut Writer, application: &Application<'_>) {
    writer.unsigned(2).map(2);
    writer.text("id").text(application.id);
    writer.text("name").text(application.name);
}

/// The parameter 3 of makeCredential.
fn write_user(writer: &mut Writer, id: &[u8]) {
    writer.unsigned(3).map(3);
    writer.text("id").bytes(id);
    writer.text("name").text(USER_NAME);
    writer.text("displayName").text(USER_NAME);
}

/// The parameter 4 of makeCredential: ECDSA with P-256, which every key has. Nothing is ever signed that
/// matters.
fn write_algorithms(writer: &mut Writer) {
    writer.unsigned(4).array(1).map(2);
    writer.text("alg").negative(6);
    writer.text("type").text("public-key");
}

/// Makes a credential that is not stored on the key, gives secrets, and shows itself only to a user the key
/// has verified.
pub(crate) fn make_credential(
    application: &Application<'_>,
    token: &Token,
) -> Result<Vec<u8>, FidoError> {
    let hash = client_data_hash();
    let mut writer = Writer::default();
    writer.map(7);
    writer.unsigned(1).bytes(&hash);
    write_application(&mut writer, application);
    write_user(&mut writer, &request::random::<32>()?);
    write_algorithms(&mut writer);
    writer.unsigned(6).map(2);
    writer.text("credProtect").unsigned(3);
    writer.text("hmac-secret").bool(true);
    writer.unsigned(8).bytes(&token.authenticate(&hash)?);
    writer.unsigned(9).unsigned(token.protocol().number());
    Ok(message(MAKE_CREDENTIAL, writer))
}

/// The id of a new credential, after checking that it is one of the kind asked for.
pub(crate) fn read_credential(
    answer: &[u8],
    application: &Application<'_>,
) -> Result<Vec<u8>, FidoError> {
    let what = "its new credential";
    let map = body(answer, what)?;
    let data = map
        .number(2)
        .and_then(Value::bytes)
        .ok_or(FidoError::Misbehaves(what))?;
    let data = AuthenticatorData::read(data, application)?;
    let id = data.credential_id.ok_or(FidoError::Misbehaves(what))?;
    let extensions = data.extensions.unwrap_or_default();
    // A key that leaves one of them out made a credential that would give no secret, or would give itself
    // away without the PIN.
    if extensions.name("hmac-secret").and_then(Value::bool) != Some(true)
        || extensions.name("credProtect").and_then(Value::unsigned) != Some(3)
    {
        return Err(FidoError::NotCapable);
    }
    Ok(id.to_vec())
}

/// Asks, without a touch, whether the key holds a credential.
pub(crate) fn probe(
    application: &Application<'_>,
    credential_id: &[u8],
    token: &Token,
) -> Result<Vec<u8>, FidoError> {
    let hash = client_data_hash();
    let mut writer = Writer::default();
    writer.map(6);
    write_assertion(&mut writer, application, &hash, credential_id);
    writer.unsigned(5).map(1).text("up").bool(false);
    writer.unsigned(6).bytes(&token.authenticate(&hash)?);
    writer.unsigned(7).unsigned(token.protocol().number());
    Ok(message(GET_ASSERTION, writer))
}

/// Whether the answer to [`probe`] means that the key holds the credential.
pub(crate) fn read_probe(answer: &[u8]) -> Result<bool, FidoError> {
    match split(answer)?.0 {
        status::OK => Ok(true),
        status::NO_CREDENTIALS
        | status::INVALID_CREDENTIAL
        | status::LIMIT_EXCEEDED
        | status::REQUEST_TOO_LARGE => Ok(false),
        code => Err(error_of(code)),
    }
}

/// Asks for a credential's secret for `salt`.
pub(crate) fn get_secret(
    application: &Application<'_>,
    credential_id: &[u8],
    salt: &[u8; 32],
    agreement: &Agreement,
    token: &Token,
) -> Result<Vec<u8>, FidoError> {
    let hash = client_data_hash();
    let sealed = agreement.encrypt(salt)?;
    let mut writer = Writer::default();
    writer.map(6);
    write_assertion(&mut writer, application, &hash, credential_id);
    writer.unsigned(4).map(1).text("hmac-secret");
    // The protocol's number is left out for the first, which older keys know no other than.
    let two = agreement.protocol() == Protocol::Two;
    writer.map(if two { 4 } else { 3 });
    writer.unsigned(1);
    agreement.write_point(&mut writer);
    writer.unsigned(2).bytes(&sealed);
    writer.unsigned(3).bytes(&agreement.authenticate(&sealed)?);
    if two {
        writer.unsigned(4).unsigned(2);
    }
    writer.unsigned(6).bytes(&token.authenticate(&hash)?);
    writer.unsigned(7).unsigned(token.protocol().number());
    Ok(message(GET_ASSERTION, writer))
}

/// The parameters 1 to 3 of getAssertion.
fn write_assertion(
    writer: &mut Writer,
    application: &Application<'_>,
    hash: &[u8; 32],
    credential_id: &[u8],
) {
    writer.unsigned(1).text(application.id);
    writer.unsigned(2).bytes(hash);
    writer.unsigned(3).array(1).map(2);
    writer.text("id").bytes(credential_id);
    writer.text("type").text("public-key");
}

/// The secret in the answer to [`get_secret`].
pub(crate) fn read_secret(
    answer: &[u8],
    application: &Application<'_>,
    credential_id: &[u8],
    agreement: &Agreement,
) -> Result<crate::secret::KeySecret, FidoError> {
    let what = "its secret";
    let wrong = FidoError::Misbehaves(what);
    let map = match split(answer)?.0 {
        status::NO_CREDENTIALS | status::INVALID_CREDENTIAL => return Err(FidoError::NotThisKey),
        _ => body(answer, what)?,
    };
    // A key may leave out which credential it used when only one was named.
    if let Some(used) = map.number(1) {
        let id = used.map().and_then(|map| map.name("id"));
        if id.and_then(Value::bytes) != Some(credential_id) {
            return Err(wrong);
        }
    }
    let data = map
        .number(2)
        .and_then(Value::bytes)
        .ok_or_else(|| wrong.clone())?;
    let data = AuthenticatorData::read(data, application)?;
    let sealed = data
        .extensions
        .as_ref()
        .and_then(|map| map.name("hmac-secret"))
        .and_then(Value::bytes)
        .ok_or(FidoError::NotCapable)?;
    let secret = agreement.decrypt(sealed)?;
    crate::secret::KeySecret::from_slice(&secret).ok_or(wrong)
}

/// The authenticator data (WebAuthn Level 2, section 6.1).
struct AuthenticatorData<'a> {
    credential_id: Option<&'a [u8]>,
    extensions: Option<Map<'a>>,
}

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const HAS_CREDENTIAL: u8 = 0x40;
const HAS_EXTENSIONS: u8 = 0x80;

impl<'a> AuthenticatorData<'a> {
    /// Reads it, and checks that it is for this application and that the user touched the key and was
    /// verified by it.
    fn read(data: &'a [u8], application: &Application<'_>) -> Result<Self, FidoError> {
        let wrong = FidoError::Misbehaves("its authenticator data");
        let Some((hash, [flags, _, _, _, _, rest @ ..])) = data.split_first_chunk::<32>() else {
            return Err(wrong);
        };
        if *hash != <[u8; 32]>::from(Sha256::digest(application.id)) {
            return Err(wrong);
        }
        if flags & USER_PRESENT == 0 || flags & USER_VERIFIED == 0 {
            return Err(FidoError::Misbehaves("it did not verify its user"));
        }
        let mut rest = rest;
        let mut credential_id = None;
        if flags & HAS_CREDENTIAL != 0 {
            // The model's number, the id's length, the id, the public key.
            let (head, after) = rest
                .split_first_chunk::<18>()
                .ok_or_else(|| wrong.clone())?;
            let length = usize::from(u16::from_be_bytes([head[16], head[17]]));
            let (id, after) = after
                .split_at_checked(length)
                .filter(|(id, _)| request::is_credential_id(id))
                .ok_or_else(|| wrong.clone())?;
            let (_public, after) = cbor::read_first(after).map_err(|_| wrong.clone())?;
            credential_id = Some(id);
            rest = after;
        }
        let mut extensions = None;
        if flags & HAS_EXTENSIONS != 0 {
            let (value, after) = cbor::read_first(rest).map_err(|_| wrong.clone())?;
            let Value::Map(map) = value else {
                return Err(wrong);
            };
            extensions = Some(map);
            rest = after;
        }
        if !rest.is_empty() {
            return Err(wrong);
        }
        Ok(Self {
            credential_id,
            extensions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: Application<'static> = Application {
        id: "example.org",
        name: "Example",
    };

    fn good(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut writer = Writer::default();
        write(&mut writer);
        [&[status::OK][..], &writer.finish()].concat()
    }

    /// The answer to getInfo of a key with these versions, extensions and options.
    fn info(versions: &[&str], extensions: &[&str], options: &[(&str, bool)]) -> Info {
        let answer = good(|writer| {
            writer.map(4).unsigned(1).array(versions.len() as u64);
            for version in versions {
                writer.text(version);
            }
            writer.unsigned(2).array(extensions.len() as u64);
            for extension in extensions {
                writer.text(extension);
            }
            writer.unsigned(3).bytes(&[0; 16]);
            writer.unsigned(4).map(options.len() as u64);
            for (name, value) in options {
                writer.text(name).bool(*value);
            }
        });
        Info::read(&answer).unwrap()
    }

    #[test]
    fn what_a_key_can_do_is_read() {
        let both = ["credProtect", "hmac-secret"];
        let old = info(
            &["U2F_V2", "FIDO_2_0"],
            &both,
            &[("rk", true), ("clientPin", true)],
        );
        assert!(old.capable && old.pin_set && !old.permissions && !old.selection);
        assert_eq!(old.protocol, Some(Protocol::One));
        assert_eq!((old.min_pin_chars, old.max_message), (4, 1024));
        let new = info(
            &["FIDO_2_0", "FIDO_2_1"],
            &both,
            &[("clientPin", false), ("pinUvAuthToken", true)],
        );
        assert!(new.capable && !new.pin_set && new.permissions && new.selection);
        // Without one of the extensions, without CTAP2, without a PIN at all, or with one that may not be
        // used for this.
        let pin = [("clientPin", true)];
        assert!(!info(&["FIDO_2_0"], &both[..1], &pin).capable);
        assert!(!info(&["FIDO_2_0"], &both[1..], &pin).capable);
        assert!(!info(&["U2F_V2"], &both, &pin).capable);
        assert!(!info(&["FIDO_2_0"], &both, &[]).capable);
        let barred = [
            ("clientPin", true),
            ("noMcGaPermissionsWithClientPin", true),
        ];
        assert!(!info(&["FIDO_2_1"], &both, &barred).capable);

        let protocols = |list: &[u64]| {
            let answer = good(|writer| {
                writer.map(2).unsigned(1).array(1).text("FIDO_2_1");
                writer.unsigned(6).array(list.len() as u64);
                for n in list {
                    writer.unsigned(*n);
                }
            });
            Info::read(&answer).unwrap().protocol
        };
        assert_eq!(protocols(&[2, 1]), Some(Protocol::Two));
        assert_eq!(protocols(&[9, 1, 2]), Some(Protocol::One));
        assert_eq!(protocols(&[9]), None);
    }

    fn data(id: &str, flags: u8, rest: &[u8]) -> Vec<u8> {
        let hash: [u8; 32] = Sha256::digest(id).into();
        [&hash[..], &[flags, 0, 0, 0, 1], rest].concat()
    }

    fn credential(id_len: u16, extensions: &[(&str, Option<u64>)]) -> Vec<u8> {
        let mut rest = vec![0; 16];
        rest.extend(id_len.to_be_bytes());
        rest.extend(vec![9; usize::from(id_len)]);
        rest.push(0xa0);
        let mut writer = Writer::default();
        writer.map(extensions.len() as u64);
        for (name, value) in extensions {
            writer.text(name);
            match value {
                Some(n) => writer.unsigned(*n),
                None => writer.bool(true),
            };
        }
        rest.extend(writer.finish());
        rest
    }

    fn read_made(data: &[u8]) -> Result<Vec<u8>, FidoError> {
        let answer = good(|writer| {
            writer.map(3).unsigned(1).text("none");
            writer.unsigned(2).bytes(data);
            writer.unsigned(3).map(0);
        });
        read_credential(&answer, &APP)
    }

    #[test]
    fn a_new_credential_is_checked() {
        let all = [("credProtect", Some(3)), ("hmac-secret", None)];
        let flags = USER_PRESENT | USER_VERIFIED | HAS_CREDENTIAL | HAS_EXTENSIONS;
        let good = credential(64, &all);
        assert_eq!(
            read_made(&data("example.org", flags, &good)).unwrap(),
            vec![9; 64]
        );
        // A weaker protection, none, or no secret.
        for weak in [
            &[("credProtect", Some(2)), ("hmac-secret", None)][..],
            &all[1..],
            &all[..1],
        ] {
            assert_eq!(
                read_made(&data("example.org", flags, &credential(64, weak))),
                Err(FidoError::NotCapable)
            );
        }
        // Another application, no touch, no verification, no credential, no id, more bytes than there
        // should be or fewer.
        let extra = [&good[..], &[0]].concat();
        for (id, flags, rest) in [
            ("example.com", flags, &good[..]),
            ("example.org", flags & !USER_PRESENT, &good[..]),
            ("example.org", flags & !USER_VERIFIED, &good[..]),
            ("example.org", USER_PRESENT | USER_VERIFIED, &[][..]),
            ("example.org", flags, &credential(0, &all)[..]),
            ("example.org", flags, &credential(1024, &all)[..]),
            ("example.org", flags, &extra[..]),
            ("example.org", flags, &good[..good.len() - 1]),
            ("example.org", flags, &good[..40]),
        ] {
            assert!(
                matches!(
                    read_made(&data(id, flags, rest)),
                    Err(FidoError::Misbehaves(_))
                ),
                "{id} {flags:x} {}",
                rest.len()
            );
        }
        assert!(read_made(&[0; 36]).is_err());
    }

    #[test]
    fn a_status_is_told_apart() {
        for (code, error) in [
            (status::OPERATION_DENIED, FidoError::Refused),
            (status::USER_ACTION_TIMEOUT, FidoError::NotTouched),
            (status::PIN_BLOCKED, FidoError::Locked),
            (status::PIN_AUTH_BLOCKED, FidoError::TakeOut),
            (status::PIN_NOT_SET, FidoError::NoPin),
            (status::PIN_POLICY_VIOLATION, FidoError::PinMustChange),
        ] {
            assert_eq!(Info::read(&[code]), Err(error));
        }
        assert!(Info::read(&[]).is_err());
        assert!(Info::read(&[0]).is_err());
        assert!(Info::read(&[0, 0xa0]).is_err());
        assert!(Info::read(&[0, 0xa0, 0]).is_err());
        assert!(Retries::read(&[0, 0xa1, 3, 0x19, 1, 0]).is_err());
        assert_eq!(
            Retries::read(&[0, 0xa2, 3, 8, 4, 0xf5]),
            Ok(Retries {
                left: 8,
                take_out: true
            })
        );
        assert_eq!(read_probe(&[status::NO_CREDENTIALS]), Ok(false));
        assert_eq!(read_probe(&[status::OK, 0xa0]), Ok(true));
        assert_eq!(read_probe(&[status::PIN_BLOCKED]), Err(FidoError::Locked));
    }
}
