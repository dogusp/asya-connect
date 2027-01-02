//! The test vectors of docs/VAULT-FORMAT.md (`crates/vault/tests/vectors/`), checked against
//! this crate. The vectors were computed by `check.mjs`, an independent implementation; here the
//! crate rebuilds every intermediate value and the whole file from the same inputs, and opens
//! the file with the password and the keyring key.
//!
//! The vectors use tiny Argon2id parameters, marked `test_parameters`. They are accepted only
//! through [`Policy::TestVectors`], which exists only in this crate's tests; the last check of
//! each vector is that the product's reader refuses the file.
//!
//! The negative vectors (`v1-negative.json`) are files that must be refused, each with its
//! reason; `check.mjs` built them and its own reader refuses each for the same reason.

use serde_json::Value;

use crate::contents::{self, Contents, Entry, EntryId, Secret, SecurityKeyRecord};
use crate::crypto::tests::FixedRng;
use crate::crypto::{self, SealedKey};
use crate::error::{Damage, VaultError};
use crate::format::{self, Header, KeyringSlot, PasswordSlot, SecuritySlot, VaultId};
use crate::kdf::{self, KdfParams, Policy};
use crate::secret::{Key32, KeyringKey, SecretBytes};
use crate::security_key::{SecurityKeyId, SecurityKeySecret, SecurityKeySlot};
use crate::vault::{ExportError, Unlock, export, unlock_bytes};
use secrecy::SecretString;

const VECTORS: [(&str, &str); 4] = [
    ("v1-empty", include_str!("../tests/vectors/v1-empty.json")),
    (
        "v1-password-only",
        include_str!("../tests/vectors/v1-password-only.json"),
    ),
    (
        "v1-password-and-keyring",
        include_str!("../tests/vectors/v1-password-and-keyring.json"),
    ),
    (
        "v1-security-keys",
        include_str!("../tests/vectors/v1-security-keys.json"),
    ),
];

/// The negative vectors, each with the vector it is built from.
const NEGATIVE: [(&str, &str); 2] = [
    (
        include_str!("../tests/vectors/v1-negative.json"),
        include_str!("../tests/vectors/v1-password-only.json"),
    ),
    (
        include_str!("../tests/vectors/v1-negative-security-keys.json"),
        include_str!("../tests/vectors/v1-security-keys.json"),
    ),
];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value.as_str().unwrap()).try_into().unwrap()
}

fn key(value: &Value) -> Key32 {
    let mut key = Key32::zeroed();
    key.expose_mut().copy_from_slice(&array::<32>(value));
    key
}

/// A timestamp: a JSON number, or a decimal string where JavaScript would lose precision.
fn time(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        .unwrap()
}

fn text(value: &Value, field: &str) -> Option<String> {
    value.get(field).map(|v| v.as_str().unwrap().to_owned())
}

fn bytes(value: &Value, field: &str) -> Option<SecretBytes> {
    value
        .get(field)
        .map(|v| SecretBytes::copy_from(&unhex(v.as_str().unwrap())))
}

fn secret(value: &Value) -> Secret {
    let user = text(value, "user");
    match value["kind"].as_str().unwrap() {
        "password" => Secret::Password {
            user,
            password: bytes(value, "password_hex").unwrap(),
        },
        "ssh_key" => Secret::SshKey {
            user,
            private_key: bytes(value, "private_key_hex").unwrap(),
            passphrase: bytes(value, "passphrase_hex"),
            public_key: text(value, "public_key"),
            certificate: text(value, "certificate"),
        },
        "key_passphrase" => Secret::KeyPassphrase {
            user,
            key_file: text(value, "key_file"),
            passphrase: bytes(value, "passphrase_hex").unwrap(),
        },
        "token" => Secret::Token {
            user,
            token: bytes(value, "token_hex").unwrap(),
        },
        other => panic!("unknown kind {other}"),
    }
}

fn contents_of(vector: &Value) -> Contents {
    let mut entries: Vec<Entry> = vector["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry {
            id: EntryId::from_bytes(array(&e["id_hex"])),
            name: e["name"].as_str().unwrap().to_owned(),
            notes: e["notes"].as_str().unwrap().to_owned(),
            secret: secret(&e["secret"]),
            created: time(&e["created"]),
            modified: time(&e["modified"]),
        })
        .collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let security_keys = security_keys(vector)
        .iter()
        .map(|k| SecurityKeyRecord {
            id: SecurityKeyId::from_bytes(array(&k["id_hex"])),
            added: time(&k["added"]),
            public_key: crypto::public_key(security_secret(k).key()),
        })
        .collect();
    Contents {
        entries,
        security_keys,
    }
}

fn security_keys(vector: &Value) -> &[Value] {
    vector["security_keys"]
        .as_array()
        .map_or(&[], Vec::as_slice)
}

fn security_secret(value: &Value) -> SecurityKeySecret {
    SecurityKeySecret::copy_from(&array(&value["secret_hex"]))
}

fn params_of(vector: &Value) -> KdfParams {
    let kdf = &vector["kdf"];
    assert_eq!(kdf["argon2_version"], 19);
    let number = |field: &str| u32::try_from(kdf[field].as_u64().unwrap()).unwrap();
    let params = KdfParams::unchecked(number("memory_kib"), number("passes"), number("lanes"));
    params.check(Policy::TestVectors).unwrap();
    assert!(params.check(Policy::Production).is_err());
    params
}

fn check(name: &str, json: &str) {
    let v: Value = serde_json::from_str(json).unwrap();
    assert_eq!(v["test_parameters"], Value::Bool(true), "{name}");
    let expected = &v["expected"];
    let params = params_of(&v);

    let password = v["password"].as_str().unwrap();
    let salt = array::<16>(&v["salt_hex"]);
    let kek = kdf::derive_kek(password.as_bytes(), &salt, &params).unwrap();
    assert_eq!(
        hex(kek.expose()),
        expected["password_kek_hex"].as_str().unwrap(),
        "{name}: password KEK"
    );

    let vault_key = key(&v["vault_key_hex"]);
    let keyring_key = v["keyring_key_hex"]
        .as_str()
        .map(|k| KeyringKey::from_bytes(&unhex(k)).unwrap());
    let mut header = Header {
        vault_id: VaultId(array(&v["vault_id_hex"])),
        generation: v["generation"].as_u64().unwrap(),
        password: PasswordSlot {
            params,
            salt,
            nonce: array(&v["password_slot_nonce_hex"]),
            wrapped: [0; crypto::WRAPPED_LEN],
        },
        keyring: keyring_key.as_ref().map(|_| KeyringSlot {
            nonce: array(&v["keyring_slot_nonce_hex"]),
            wrapped: [0; crypto::WRAPPED_LEN],
        }),
        security_keys: Vec::new(),
    };
    let password_aad = header.password_aad();
    assert_eq!(
        hex(&password_aad),
        expected["password_slot_aad_hex"].as_str().unwrap(),
        "{name}: password slot AAD"
    );
    header.password.wrapped =
        crypto::wrap_key(&kek, &header.password.nonce, &password_aad, &vault_key).unwrap();
    if let Some(keyring_key) = &keyring_key {
        let aad = header.keyring_aad();
        assert_eq!(
            hex(&aad),
            expected["keyring_slot_aad_hex"].as_str().unwrap(),
            "{name}: keyring slot AAD"
        );
        let slot = header.keyring.as_mut().unwrap();
        slot.wrapped = crypto::wrap_key(keyring_key.key(), &slot.nonce, &aad, &vault_key).unwrap();
    }

    for (index, k) in security_keys(&v).iter().enumerate() {
        let expected = &expected["security_keys"][index];
        let slot = SecurityKeySlot {
            id: SecurityKeyId::from_bytes(array(&k["id_hex"])),
            name: k["name"].as_str().unwrap().to_owned(),
            salt: array(&k["salt_hex"]),
            credential_id: unhex(k["credential_id_hex"].as_str().unwrap()),
        };
        let public_key = crypto::public_key(security_secret(k).key());
        assert_eq!(
            hex(&public_key),
            expected["public_key_hex"].as_str().unwrap(),
            "{name}: security key {index}: public key"
        );
        let info = header.security_key_info(&slot).unwrap();
        assert_eq!(
            hex(&info),
            expected["info_hex"].as_str().unwrap(),
            "{name}: security key {index}: info"
        );
        let mut rng = FixedRng(array(&k["ephemeral_ikm_hex"]));
        let sealed = crypto::seal_key_with(&public_key, &info, &vault_key, &mut rng).unwrap();
        assert_eq!(
            sealed,
            SealedKey {
                encapsulated: array(&expected["encapsulated_key_hex"]),
                wrapped: array(&expected["wrapped_key_hex"]),
            },
            "{name}: security key {index}: sealed key"
        );
        header.security_keys.push(SecuritySlot { slot, sealed });
    }

    let contents = contents_of(&v);
    let mut plaintext = contents::encode(&contents).unwrap();
    assert_eq!(
        hex(plaintext.as_slice()),
        expected["contents_cbor_hex"].as_str().unwrap(),
        "{name}: contents CBOR"
    );
    let file = format::encode(
        &header,
        &array(&v["body_nonce_hex"]),
        &vault_key,
        &mut plaintext,
    )
    .unwrap();
    let expected_file = expected["file_hex"].as_str().unwrap();
    assert_eq!(hex(&file), expected_file, "{name}: file");

    // The expected file opens, with the password and with the keyring key, to the inputs.
    let file = unhex(expected_file);
    let password = SecretString::from(password);
    let mut unlocks = vec![Unlock::Password(&password)];
    if let Some(keyring_key) = &keyring_key {
        unlocks.push(Unlock::Keyring(keyring_key));
    }
    let secrets: Vec<_> = security_keys(&v)
        .iter()
        .map(|k| {
            let id = SecurityKeyId::from_bytes(array(&k["id_hex"]));
            (id, security_secret(k))
        })
        .collect();
    unlocks.extend(
        secrets
            .iter()
            .map(|(id, secret)| Unlock::SecurityKey(*id, secret)),
    );
    for unlock in &unlocks {
        let unlocked = unlock_bytes(&file, unlock, Policy::TestVectors).unwrap();
        assert_eq!(unlocked.vault_key.expose(), vault_key.expose(), "{name}");
        assert_eq!(unlocked.header, header, "{name}");
        crate::contents::tests::assert_same(&unlocked.contents, &contents);
    }
    // And the product refuses it, before any key derivation.
    assert!(
        matches!(
            format::inspect(&file),
            Err(VaultError::KdfParamsRejected { .. })
        ),
        "{name}"
    );
}

#[test]
fn matches_the_vectors() {
    for (name, json) in VECTORS {
        check(name, json);
    }
}

/// The reason a negative vector names for what opening returned.
fn reason<T>(result: &Result<T, VaultError>) -> &'static str {
    match result {
        Ok(_) => "opened",
        Err(VaultError::WrongPassword) => "wrong_password",
        Err(VaultError::WrongSecurityKey) => "wrong_security_key",
        Err(VaultError::NoSecurityKeySlot) => "no_security_key_slot",
        Err(VaultError::UnsupportedVersion { .. }) => "unsupported_version",
        Err(VaultError::KdfParamsRejected { .. }) => "kdf_params_rejected",
        Err(VaultError::Damaged { damage, .. }) => damage_reason(*damage),
        Err(_) => "other",
    }
}

fn damage_reason(damage: Damage) -> &'static str {
    match damage {
        Damage::Missing => "missing",
        Damage::Truncated => "truncated",
        Damage::NotAVault => "not_a_vault",
        Damage::TooLarge => "too_large",
        Damage::ChecksumMismatch => "checksum_mismatch",
        Damage::Malformed(_) => "malformed",
        Damage::AuthenticationFailed => "authentication_failed",
        Damage::InvalidContents(_) => "invalid_contents",
    }
}

#[test]
fn refuses_the_negative_vectors_for_their_reasons() {
    for (negative, base) in NEGATIVE {
        refuses(negative, base);
    }
}

fn refuses(negative: &str, base: &str) {
    let v: Value = serde_json::from_str(negative).unwrap();
    let base: Value = serde_json::from_str(base).unwrap();
    assert_eq!(
        v["base"].as_str().unwrap(),
        format!("{}.json", base["name"].as_str().unwrap())
    );
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let password = case["password"]
            .as_str()
            .or(base["password"].as_str())
            .unwrap();
        let password = SecretString::from(password);
        let file = unhex(case["file_hex"].as_str().unwrap());
        // A case may be opened with one of the base's security keys instead of the password.
        let security_key = case["security_key"].as_u64().map(|index| {
            let key = &security_keys(&base)[usize::try_from(index).unwrap()];
            let id = SecurityKeyId::from_bytes(array(&key["id_hex"]));
            (id, security_secret(key))
        });
        let unlock = match &security_key {
            Some((id, secret)) => Unlock::SecurityKey(*id, secret),
            None => Unlock::Password(&password),
        };
        let result = unlock_bytes(&file, &unlock, Policy::TestVectors);
        assert_eq!(
            reason(&result),
            case["reason"].as_str().unwrap(),
            "{name}: {:?}",
            result.err()
        );
    }
}

// ----- Exports (section 14) -----

const EXPORT: &str = include_str!("../tests/vectors/export-v1.json");
const EXPORT_NEGATIVE: &str = include_str!("../tests/vectors/export-v1-negative.json");

#[test]
fn an_export_matches_its_vector() {
    let v: Value = serde_json::from_str(EXPORT).unwrap();
    assert_eq!(v["test_parameters"], Value::Bool(true));
    let expected = &v["expected"];
    let header = export::ExportHeader {
        params: params_of(&v),
        salt: array(&v["salt_hex"]),
        nonce: array(&v["nonce_hex"]),
    };
    let password = v["password"].as_str().unwrap();
    let key = kdf::derive_kek(password.as_bytes(), &header.salt, &header.params).unwrap();
    assert_eq!(hex(key.expose()), expected["key_hex"].as_str().unwrap());
    let contents = contents_of(&v);
    let entries: Vec<&Entry> = contents.entries.iter().collect();
    let mut plaintext = contents::encode_entries(&entries).unwrap();
    assert_eq!(
        hex(plaintext.as_slice()),
        expected["contents_cbor_hex"].as_str().unwrap()
    );
    let file = export::encode(password.as_bytes(), &header, &mut plaintext).unwrap();
    let expected_file = expected["file_hex"].as_str().unwrap();
    assert_eq!(hex(&file), expected_file);

    let file = unhex(expected_file);
    let password = SecretString::from(password);
    let entries = export::open(&file, &password, Policy::TestVectors).unwrap();
    let read = Contents {
        entries,
        security_keys: Vec::new(),
    };
    contents::tests::assert_same(&read, &contents);
    // And the product refuses it, before any key derivation.
    assert!(matches!(
        export::open(&file, &password, Policy::Production),
        Err(ExportError::Vault(VaultError::KdfParamsRejected { .. }))
    ));
}

#[test]
fn exports_are_refused_for_their_reasons() {
    let v: Value = serde_json::from_str(EXPORT_NEGATIVE).unwrap();
    let base: Value = serde_json::from_str(EXPORT).unwrap();
    assert_eq!(v["base"], "export-v1.json");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let password = case["password"].as_str().or(base["password"].as_str());
        let password = SecretString::from(password.unwrap());
        let file = unhex(case["file_hex"].as_str().unwrap());
        let result = export::open(&file, &password, Policy::TestVectors);
        let reason = match &result {
            Ok(_) => "opened",
            Err(ExportError::NotAnExport) => "not_an_export",
            Err(ExportError::WrongPassword) => "wrong_password",
            Err(ExportError::UnsupportedVersion { .. }) => "unsupported_version",
            Err(ExportError::Damaged(damage)) => damage_reason(*damage),
            Err(ExportError::Vault(VaultError::KdfParamsRejected { .. })) => "kdf_params_rejected",
            Err(_) => "other",
        };
        assert_eq!(reason, case["reason"].as_str().unwrap(), "{name}");
    }
}
