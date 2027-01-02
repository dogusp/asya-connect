//! The vault file's bytes (docs/VAULT-FORMAT.md, "File layout").
//!
//! The parser borrows the file and allocates nothing but the slot records (at most two and
//! [`MAX_SECURITY_KEYS`] small ones), whatever the bytes are; every length it reads is checked
//! against its limit and what is left before it is used.

use std::fmt;

use crate::contents::SecretBuf;
use crate::crypto::{
    self, CHECKSUM_LEN, NONCE_LEN, PUBLIC_KEY_LEN, SealedKey, TAG_LEN, WRAPPED_LEN,
};
use crate::error::{Damage, VaultError};
use crate::kdf::{ARGON2_VERSION, KdfParams, Policy, SALT_LEN};
use crate::secret::Key32;
use crate::security_key::{
    self, MAX_CREDENTIAL_ID_BYTES, MAX_SECURITY_KEY_NAME_CHARS, MAX_SECURITY_KEYS,
    SECURITY_KEY_SALT_LEN, SecurityKeyId, SecurityKeySlot,
};
use crate::text::Rule;

/// The first 8 bytes of every vault file, in every format version.
pub const MAGIC: [u8; 8] = *b"ASYCVLT\0";
/// The format version this crate reads and writes.
pub const FORMAT_VERSION: u16 = 1;
/// The largest vault file read or written, in bytes (64 MiB).
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

/// The bytes every slot's associated data starts with: magic, version, flags, vault id.
const PREFIX_LEN: usize = 8 + 2 + 2 + 16;
pub(crate) const SLOT_PASSWORD: u8 = 1;
pub(crate) const SLOT_KEYRING: u8 = 2;
pub(crate) const SLOT_SECURITY_KEY: u8 = 3;
const PASSWORD_PARAMS_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN;
/// A security key slot's parameters before the credential id: the slot id and the salt.
const SECURITY_PARAMS_LEN: usize = 16 + SECURITY_KEY_SALT_LEN;
/// The longest name of a security key in bytes (four per character at most).
const MAX_SECURITY_KEY_NAME_BYTES: usize = MAX_SECURITY_KEY_NAME_CHARS * 4;
/// The most one security key slot takes: kind and length, parameters, sealed key, name.
pub(crate) const MAX_SECURITY_SLOT_LEN: usize = 3
    + SECURITY_PARAMS_LEN
    + MAX_CREDENTIAL_ID_BYTES
    + PUBLIC_KEY_LEN
    + WRAPPED_LEN
    + 2
    + MAX_SECURITY_KEY_NAME_BYTES;
/// The fixed part after the slots: body nonce and body length.
const BODY_HEAD_LEN: usize = NONCE_LEN + 4;

/// The vault's random 128-bit identity, fixed for its life. The platform crate files the keyring
/// key under it in the Secret Service.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultId(pub(crate) [u8; 16]);

impl VaultId {
    /// The id's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for VaultId {
    /// 32 lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultId({self})")
    }
}

/// The password slot: the vault key wrapped under the Argon2id key of the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PasswordSlot {
    pub(crate) params: KdfParams,
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) wrapped: [u8; WRAPPED_LEN],
}

/// The keyring slot: the vault key wrapped under a random key kept in the Secret Service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyringSlot {
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) wrapped: [u8; WRAPPED_LEN],
}

/// A security key slot: the vault key sealed to the public key that the security key's answer gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecuritySlot {
    pub(crate) slot: SecurityKeySlot,
    pub(crate) sealed: SealedKey,
}

/// The header: everything before the encrypted contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) vault_id: VaultId,
    pub(crate) generation: u64,
    pub(crate) password: PasswordSlot,
    pub(crate) keyring: Option<KeyringSlot>,
    /// At most [`MAX_SECURITY_KEYS`], in the order they were added.
    pub(crate) security_keys: Vec<SecuritySlot>,
}

impl Header {
    /// Whether exactly the same opens both versions. Any change of a way in gives a new vault key or a new
    /// slot, so the slots themselves are compared; a security key's name opens nothing.
    pub(crate) fn has_ways_in_of(&self, other: &Self) -> bool {
        let keys = |header: &Self| -> Vec<_> {
            let slots = header.security_keys.iter();
            slots.map(|key| (key.slot.id, key.sealed.clone())).collect()
        };
        self.vault_id == other.vault_id
            && self.password == other.password
            && self.keyring == other.keyring
            && keys(self) == keys(other)
    }

    fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut prefix = [0u8; PREFIX_LEN];
        let (magic, rest) = prefix.split_at_mut(8);
        magic.copy_from_slice(&MAGIC);
        let (version, rest) = rest.split_at_mut(2);
        version.copy_from_slice(&FORMAT_VERSION.to_be_bytes());
        // Flags: two zero bytes.
        let (_, id) = rest.split_at_mut(2);
        id.copy_from_slice(&self.vault_id.0);
        prefix
    }

    /// The password slot's descriptor: kind, length, parameters (the slot's bytes before its
    /// nonce).
    fn password_descriptor(&self) -> Vec<u8> {
        let p = &self.password;
        let mut out = Vec::with_capacity(3 + PASSWORD_PARAMS_LEN);
        out.push(SLOT_PASSWORD);
        out.extend_from_slice(&(PASSWORD_PARAMS_LEN as u16).to_be_bytes());
        out.push(ARGON2_VERSION);
        out.extend_from_slice(&p.params.memory_kib().to_be_bytes());
        out.extend_from_slice(&p.params.passes().to_be_bytes());
        out.extend_from_slice(&p.params.lanes().to_be_bytes());
        out.extend_from_slice(&p.salt);
        out
    }

    fn keyring_descriptor() -> [u8; 3] {
        [SLOT_KEYRING, 0, 0]
    }

    /// A security key slot's descriptor: kind, length, slot id, salt, credential id. The name is not
    /// in it, so renaming a key needs neither the key nor its public key; the contents' associated
    /// data covers it.
    fn security_key_descriptor(slot: &SecurityKeySlot) -> Result<Vec<u8>, VaultError> {
        let len = SECURITY_PARAMS_LEN + slot.credential_id.len();
        let mut out = Vec::with_capacity(3 + len);
        out.push(SLOT_SECURITY_KEY);
        out.extend_from_slice(
            &u16::try_from(len)
                .map_err(|_| VaultError::TooLarge)?
                .to_be_bytes(),
        );
        out.extend_from_slice(slot.id.as_bytes());
        out.extend_from_slice(&slot.salt);
        out.extend_from_slice(&slot.credential_id);
        Ok(out)
    }

    /// What a security key slot's sealed key is bound to: this vault, and the slot but for its name.
    pub(crate) fn security_key_info(&self, slot: &SecurityKeySlot) -> Result<Vec<u8>, VaultError> {
        Ok(slot_aad(
            &self.prefix(),
            &Self::security_key_descriptor(slot)?,
        ))
    }

    /// The associated data of the password slot's wrapped key.
    pub(crate) fn password_aad(&self) -> Vec<u8> {
        slot_aad(&self.prefix(), &self.password_descriptor())
    }

    /// The associated data of the keyring slot's wrapped key.
    pub(crate) fn keyring_aad(&self) -> Vec<u8> {
        slot_aad(&self.prefix(), &Self::keyring_descriptor())
    }
}

fn slot_aad(prefix: &[u8], descriptor: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + descriptor.len());
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(descriptor);
    aad
}

/// A parsed file: its header and borrowed views of the parts the body's decryption needs.
#[derive(Debug)]
pub(crate) struct Parsed<'a> {
    pub(crate) header: Header,
    /// Everything before the body ciphertext: the body's associated data.
    pub(crate) body_aad: &'a [u8],
    pub(crate) body_nonce: [u8; NONCE_LEN],
    /// The body ciphertext without its tag.
    pub(crate) body: &'a [u8],
    pub(crate) body_tag: [u8; TAG_LEN],
}

/// A cursor that never reads past the end and never panics.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Reads `bytes` from `pos` on.
    pub(crate) const fn after(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(VaultError::damaged(Damage::Truncated))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(VaultError::damaged(Damage::Truncated))?;
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        self.take(N)?
            .try_into()
            .map_err(|_| VaultError::damaged(Damage::Truncated))
    }

    pub(crate) fn u8(&mut self) -> Result<u8, VaultError> {
        self.array::<1>().map(|[b]| b)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, VaultError> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, VaultError> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64, VaultError> {
        self.array().map(u64::from_be_bytes)
    }
}

fn malformed(rule: &'static str) -> VaultError {
    VaultError::damaged(Damage::Malformed(rule))
}

/// What the checksum of a file covers: everything before it. The envelope is the same in every version of the
/// vault and of an export: `magic`, a 2-byte version, ..., a BLAKE2b-256 checksum of everything before it. A
/// damaged version field is therefore reported as damage, never mistaken for a newer format.
pub(crate) fn covered<'a>(bytes: &'a [u8], magic: &[u8; 8]) -> Result<&'a [u8], VaultError> {
    if bytes.len() < magic.len() {
        return Err(if magic.starts_with(bytes) {
            VaultError::damaged(Damage::Truncated)
        } else {
            VaultError::damaged(Damage::NotAVault)
        });
    }
    if !bytes.starts_with(magic) {
        return Err(VaultError::damaged(Damage::NotAVault));
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err(VaultError::damaged(Damage::TooLarge));
    }
    if bytes.len() < magic.len() + 2 + CHECKSUM_LEN {
        return Err(VaultError::damaged(Damage::Truncated));
    }
    let (covered, stored) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
    if crypto::checksum(covered) != stored {
        return Err(VaultError::damaged(Damage::ChecksumMismatch));
    }
    Ok(covered)
}

/// Parses a vault file. Checks, in this order: magic, size, checksum, version, then the
/// version-1 structure and the password slot's parameter bounds.
pub(crate) fn parse(bytes: &[u8], policy: Policy) -> Result<Parsed<'_>, VaultError> {
    let covered = covered(bytes, &MAGIC)?;
    let mut r = Reader::after(covered, MAGIC.len());
    let version = r.u16()?;
    if version == 0 {
        return Err(malformed("format version 0"));
    }
    if version > FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion {
            found: version,
            supported: FORMAT_VERSION,
        });
    }
    if r.u16()? != 0 {
        return Err(malformed("unknown flags"));
    }
    let vault_id = VaultId(r.array()?);
    let generation = r.u64()?;
    let slot_count = r.u8()?;
    if !(1..=2 + MAX_SECURITY_KEYS).contains(&usize::from(slot_count)) {
        return Err(malformed("slot count is zero or beyond the limit"));
    }

    // Slot 1: the password slot, always first.
    if r.u8()? != SLOT_PASSWORD {
        return Err(malformed("the first slot is not the password slot"));
    }
    if usize::from(r.u16()?) != PASSWORD_PARAMS_LEN {
        return Err(malformed("password slot parameters of the wrong length"));
    }
    if r.u8()? != ARGON2_VERSION {
        return Err(malformed("Argon2 version is not 0x13"));
    }
    let params = KdfParams::unchecked(r.u32()?, r.u32()?, r.u32()?);
    let salt = r.array()?;
    let password = PasswordSlot {
        params,
        salt,
        nonce: r.array()?,
        wrapped: r.array()?,
    };

    // Then the keyring slot, if present, and after it the security keys' slots.
    let mut keyring = None;
    let mut security_keys: Vec<SecuritySlot> = Vec::new();
    for _ in 1..slot_count {
        match r.u8()? {
            SLOT_KEYRING if keyring.is_none() && security_keys.is_empty() => {
                if r.u16()? != 0 {
                    return Err(malformed("keyring slot parameters of the wrong length"));
                }
                keyring = Some(KeyringSlot {
                    nonce: r.array()?,
                    wrapped: r.array()?,
                });
            }
            SLOT_SECURITY_KEY => {
                if security_keys.len() == MAX_SECURITY_KEYS {
                    return Err(malformed("too many security key slots"));
                }
                let slot = parse_security_slot(&mut r)?;
                if security_keys.iter().any(|s| s.slot.id == slot.slot.id) {
                    return Err(malformed("a security key slot's id repeated"));
                }
                security_keys.push(slot);
            }
            _ => return Err(malformed("a slot of an unknown kind or out of its place")),
        }
    }

    let body_nonce = r.array()?;
    let body_len = usize::try_from(r.u32()?).map_err(|_| malformed("body length"))?;
    let body_aad = covered.get(..r.pos).ok_or(malformed("body"))?;
    if body_len < TAG_LEN {
        return Err(malformed("body shorter than its tag"));
    }
    let body = r.take(body_len - TAG_LEN)?;
    let body_tag = r.array()?;
    if r.pos != covered.len() {
        return Err(malformed("bytes after the body"));
    }

    // Checked last, so a damaged file is reported as damaged rather than as refused parameters.
    params.check(policy)?;

    Ok(Parsed {
        header: Header {
            vault_id,
            generation,
            password,
            keyring,
            security_keys,
        },
        body_aad,
        body_nonce,
        body,
        body_tag,
    })
}

/// A security key slot after its kind. Its name is shown before the vault is open, so the text rule
/// is applied here already.
fn parse_security_slot(r: &mut Reader<'_>) -> Result<SecuritySlot, VaultError> {
    let credential_len = usize::from(r.u16()?)
        .checked_sub(SECURITY_PARAMS_LEN)
        .filter(|len| (1..=MAX_CREDENTIAL_ID_BYTES).contains(len))
        .ok_or(malformed(
            "security key slot parameters of the wrong length",
        ))?;
    let id = SecurityKeyId::from_bytes(r.array()?);
    let salt = r.array()?;
    let credential_id = r.take(credential_len)?;
    let sealed = SealedKey {
        encapsulated: r.array()?,
        wrapped: r.array()?,
    };
    let name_len = usize::from(r.u16()?);
    if name_len > MAX_SECURITY_KEY_NAME_BYTES {
        return Err(malformed("a security key's name beyond its limit"));
    }
    let name = std::str::from_utf8(r.take(name_len)?)
        .ok()
        .filter(|name| security_key::is_name(name, Rule::Read))
        .ok_or(malformed("a security key's name that is not allowed"))?;
    Ok(SecuritySlot {
        slot: SecurityKeySlot {
            id,
            name: name.to_owned(),
            salt,
            credential_id: credential_id.to_vec(),
        },
        sealed,
    })
}

/// Writes a vault file: the header, `plaintext` encrypted under `vault_key` with a fresh
/// `body_nonce`, and the checksum. `plaintext` is encrypted in place and holds ciphertext
/// afterwards.
pub(crate) fn encode(
    header: &Header,
    body_nonce: &[u8; NONCE_LEN],
    vault_key: &Key32,
    plaintext: &mut SecretBuf,
) -> Result<Vec<u8>, VaultError> {
    let body_len = plaintext
        .as_slice()
        .len()
        .checked_add(TAG_LEN)
        .ok_or(VaultError::TooLarge)?;
    let body_len_u32 = u32::try_from(body_len).map_err(|_| VaultError::TooLarge)?;
    let slot_count = 1 + usize::from(header.keyring.is_some()) + header.security_keys.len();
    let slot_count = u8::try_from(slot_count).map_err(|_| VaultError::TooLarge)?;
    let security_slots = security_slots(header)?;
    let slots_len = 3
        + PASSWORD_PARAMS_LEN
        + NONCE_LEN
        + WRAPPED_LEN
        + header
            .keyring
            .as_ref()
            .map_or(0, |_| 3 + NONCE_LEN + WRAPPED_LEN)
        + security_slots.len();
    let total = PREFIX_LEN + 8 + 1 + slots_len + BODY_HEAD_LEN + body_len + CHECKSUM_LEN;
    if total > MAX_FILE_BYTES {
        return Err(VaultError::TooLarge);
    }

    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| VaultError::TooLarge)?;
    out.extend_from_slice(&header.prefix());
    out.extend_from_slice(&header.generation.to_be_bytes());
    out.push(slot_count);
    out.extend_from_slice(&header.password_descriptor());
    out.extend_from_slice(&header.password.nonce);
    out.extend_from_slice(&header.password.wrapped);
    if let Some(keyring) = &header.keyring {
        out.extend_from_slice(&Header::keyring_descriptor());
        out.extend_from_slice(&keyring.nonce);
        out.extend_from_slice(&keyring.wrapped);
    }
    out.extend_from_slice(&security_slots);
    out.extend_from_slice(body_nonce);
    out.extend_from_slice(&body_len_u32.to_be_bytes());

    let tag = crypto::seal(vault_key, body_nonce, &out, plaintext.as_mut_slice())?;
    out.extend_from_slice(plaintext.as_slice());
    out.extend_from_slice(&tag);
    let checksum = crypto::checksum(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

/// The bytes of the security keys' slots, one after the other.
fn security_slots(header: &Header) -> Result<Vec<u8>, VaultError> {
    let mut out = Vec::new();
    for SecuritySlot { slot, sealed } in &header.security_keys {
        out.extend_from_slice(&Header::security_key_descriptor(slot)?);
        out.extend_from_slice(&sealed.encapsulated);
        out.extend_from_slice(&sealed.wrapped);
        let name_len = u16::try_from(slot.name.len()).map_err(|_| VaultError::TooLarge)?;
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(slot.name.as_bytes());
    }
    Ok(out)
}

/// What can be learnt about a vault file without opening it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VaultInfo {
    /// The vault's identity.
    pub vault_id: VaultId,
    /// How many times it has been saved.
    pub generation: u64,
    /// The password slot's Argon2id parameters.
    pub password_kdf: KdfParams,
    /// Whether the desktop keyring can unlock it.
    pub has_keyring_slot: bool,
    /// The security keys that can unlock it, in the order they were added.
    pub security_keys: Vec<SecurityKeySlot>,
}

/// Reads what a vault file says about itself without opening it: checks the structure, the
/// checksum, the version and the parameter bounds exactly as opening does.
///
/// # Errors
/// The errors of opening that come before any key is needed: [`VaultError::Damaged`],
/// [`VaultError::UnsupportedVersion`], [`VaultError::KdfParamsRejected`].
pub fn inspect(bytes: &[u8]) -> Result<VaultInfo, VaultError> {
    inspect_with(bytes, Policy::Production)
}

pub(crate) fn inspect_with(bytes: &[u8], policy: Policy) -> Result<VaultInfo, VaultError> {
    let parsed = parse(bytes, policy)?;
    Ok(VaultInfo {
        vault_id: parsed.header.vault_id,
        generation: parsed.header.generation,
        password_kdf: parsed.header.password.params,
        has_keyring_slot: parsed.header.keyring.is_some(),
        security_keys: parsed
            .header
            .security_keys
            .into_iter()
            .map(|slot| slot.slot)
            .collect(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::contents::{self, Contents};

    pub(crate) fn sample_header(keyring: bool) -> Header {
        Header {
            vault_id: VaultId([0x11; 16]),
            generation: 7,
            password: PasswordSlot {
                params: KdfParams::test(64, 1),
                salt: [0x22; 16],
                nonce: [0x33; 24],
                wrapped: [0x44; 48],
            },
            keyring: keyring.then_some(KeyringSlot {
                nonce: [0x55; 24],
                wrapped: [0x66; 48],
            }),
            security_keys: Vec::new(),
        }
    }

    pub(crate) fn sample_slot(byte: u8, name: &str, credential: usize) -> SecuritySlot {
        SecuritySlot {
            slot: SecurityKeySlot {
                id: SecurityKeyId::from_bytes([byte; 16]),
                name: name.to_owned(),
                salt: [byte ^ 0x0f; 32],
                credential_id: vec![byte ^ 0xf0; credential],
            },
            sealed: SealedKey {
                encapsulated: [0x99; 32],
                wrapped: [0xaa; 48],
            },
        }
    }

    pub(crate) fn sample_file(keyring: bool) -> Vec<u8> {
        let mut key = Key32::zeroed();
        key.expose_mut().copy_from_slice(&[0x77; 32]);
        let mut plaintext = contents::encode(&Contents::default()).unwrap();
        encode(&sample_header(keyring), &[0x88; 24], &key, &mut plaintext).unwrap()
    }

    fn file_with(header: &Header) -> Vec<u8> {
        let mut plaintext = contents::encode(&Contents::default()).unwrap();
        encode(header, &[0x88; 24], &Key32::zeroed(), &mut plaintext).unwrap()
    }

    fn reseal(bytes: &mut [u8]) {
        let n = bytes.len() - CHECKSUM_LEN;
        let sum = crypto::checksum(&bytes[..n]);
        bytes[n..].copy_from_slice(&sum);
    }

    #[test]
    fn layout_round_trip() {
        for keyring in [false, true] {
            let bytes = sample_file(keyring);
            let parsed = parse(&bytes, Policy::TestVectors).unwrap();
            assert_eq!(parsed.header, sample_header(keyring));
            assert_eq!(parsed.body_nonce, [0x88; 24]);
            assert_eq!(&bytes[..8], b"ASYCVLT\0");
            assert_eq!(&bytes[8..10], &[0, 1]);
            // Production refuses the test parameters.
            assert!(matches!(
                parse(&bytes, Policy::Production),
                Err(VaultError::KdfParamsRejected {
                    memory_kib: 64,
                    passes: 1,
                    lanes: 4
                })
            ));
        }
    }

    #[test]
    fn sizes_of_the_fixed_parts() {
        // prefix 28 + generation 8 + count 1 + password slot (3 + 29 + 24 + 48) + body head 28
        // + empty contents (10) + tag 16 + checksum 32.
        assert_eq!(
            sample_file(false).len(),
            28 + 8 + 1 + 104 + 28 + 10 + 16 + 32
        );
        // The keyring slot adds 3 + 24 + 48.
        assert_eq!(sample_file(true).len(), sample_file(false).len() + 75);
    }

    #[test]
    fn checks_come_in_order() {
        let good = sample_file(true);
        let damage = |bytes: &[u8]| match parse(bytes, Policy::TestVectors) {
            Err(VaultError::Damaged { damage, .. }) => damage,
            other => panic!("not damage: {other:?}"),
        };
        assert_eq!(damage(&[]), Damage::Truncated);
        assert_eq!(damage(b"ASYC"), Damage::Truncated);
        assert_eq!(damage(b"PK\x03\x04"), Damage::NotAVault);
        assert_eq!(damage(b"not a vault at all, longer"), Damage::NotAVault);
        assert_eq!(damage(&good[..good.len() - 1]), Damage::ChecksumMismatch);
        assert_eq!(damage(&good[..20]), Damage::Truncated);
        let mut flipped = good.clone();
        flipped[9] ^= 0x02; // version 1 -> 3, but the checksum catches it first
        assert_eq!(damage(&flipped), Damage::ChecksumMismatch);

        // A correctly checksummed newer version is refused as newer, untouched.
        let mut newer = good.clone();
        newer[8..10].copy_from_slice(&2u16.to_be_bytes());
        reseal(&mut newer);
        assert!(matches!(
            parse(&newer, Policy::TestVectors),
            Err(VaultError::UnsupportedVersion {
                found: 2,
                supported: 1
            })
        ));
        let mut zero = good.clone();
        zero[8..10].copy_from_slice(&[0, 0]);
        reseal(&mut zero);
        assert!(matches!(damage(&zero), Damage::Malformed(_)));
        let mut flags = good.clone();
        flags[11] = 1;
        reseal(&mut flags);
        assert!(matches!(damage(&flags), Damage::Malformed(_)));
        for count in [0, 3, 11, 255] {
            let mut counted = good.clone();
            counted[36] = count;
            reseal(&mut counted);
            assert!(matches!(damage(&counted), Damage::Malformed(_)), "{count}");
        }
        let mut trailing = good[..good.len() - CHECKSUM_LEN].to_vec();
        trailing.push(0);
        trailing.extend_from_slice(&[0; CHECKSUM_LEN]);
        reseal(&mut trailing);
        assert!(matches!(damage(&trailing), Damage::Malformed(_)));
    }

    #[test]
    fn security_key_slots_round_trip() {
        for keyring in [false, true] {
            for count in 1..=MAX_SECURITY_KEYS {
                let mut header = sample_header(keyring);
                header.security_keys = (0..count)
                    .map(|i| {
                        let byte = u8::try_from(i).unwrap();
                        sample_slot(byte, &format!("Key {i}"), 1 + i * 146)
                    })
                    .collect();
                let bytes = file_with(&header);
                let parsed = parse(&bytes, Policy::TestVectors).unwrap();
                assert_eq!(parsed.header, header);
                let info = inspect_with(&bytes, Policy::TestVectors).unwrap();
                assert_eq!(info.security_keys.len(), count);
                assert_eq!(info.security_keys[0].name(), "Key 0");
            }
        }
        // The largest slot is what the vault's limit counts with.
        let mut header = sample_header(false);
        let name = "\u{1F511}".repeat(MAX_SECURITY_KEY_NAME_CHARS);
        header.security_keys = vec![sample_slot(1, &name, MAX_CREDENTIAL_ID_BYTES)];
        let bytes = file_with(&header);
        assert_eq!(
            bytes.len(),
            sample_file(false).len() + MAX_SECURITY_SLOT_LEN
        );
        assert_eq!(parse(&bytes, Policy::TestVectors).unwrap().header, header);
    }

    /// What is sealed for a security key is bound to the vault and the slot, and not to the name.
    #[test]
    fn a_security_key_slot_is_bound_to_everything_but_its_name() {
        let header = sample_header(false);
        let slot = sample_slot(1, "Blue key", 64).slot;
        let info = header.security_key_info(&slot).unwrap();
        assert_eq!(info.len(), 28 + 3 + 48 + 64);
        assert_eq!(info[28..31], [3, 0, 112]);
        let mut renamed = slot.clone();
        renamed.name = "Red key".into();
        assert_eq!(header.security_key_info(&renamed).unwrap(), info);
        let mut other = header.clone();
        other.vault_id.0[0] ^= 1;
        assert_ne!(other.security_key_info(&slot).unwrap(), info);
        let mut other = slot.clone();
        other.salt[0] ^= 1;
        assert_ne!(header.security_key_info(&other).unwrap(), info);
        let mut other = slot;
        other.credential_id.push(0);
        assert_ne!(header.security_key_info(&other).unwrap(), info);
    }

    #[test]
    fn malformed_security_key_slots_are_refused() {
        let refused = |bytes: &[u8], why: &str| {
            assert!(
                matches!(
                    parse(bytes, Policy::TestVectors),
                    Err(VaultError::Damaged {
                        damage: Damage::Malformed(_) | Damage::Truncated,
                        ..
                    })
                ),
                "accepted: {why}"
            );
        };
        let with = |slots: Vec<SecuritySlot>| {
            let mut header = sample_header(true);
            header.security_keys = slots;
            file_with(&header)
        };
        refused(
            &with(vec![sample_slot(1, "a", 8), sample_slot(1, "b", 8)]),
            "one id twice",
        );
        refused(&with(vec![sample_slot(1, "a", 0)]), "no credential id");
        refused(
            &with(vec![sample_slot(1, "a", MAX_CREDENTIAL_ID_BYTES + 1)]),
            "a credential id too long",
        );
        for name in ["", " a", "a\nb", "a\u{202e}b", "a\u{2028}b"] {
            refused(&with(vec![sample_slot(1, name, 8)]), name);
        }
        refused(&with(vec![sample_slot(1, &"x".repeat(65), 8)]), "long name");
        let many = (0..9).map(|i| sample_slot(i, "a", 8)).collect();
        refused(&with(many), "nine keys");

        // The slot starts after the keyring slot: 37 + 104 + 75 = 216.
        let good = with(vec![sample_slot(1, "a", 8)]);
        assert_eq!(good[216..219], [SLOT_SECURITY_KEY, 0, 56]);
        let changed = |at: usize, value: u8, why: &str| {
            let mut bytes = good.clone();
            bytes[at] = value;
            reseal(&mut bytes);
            refused(&bytes, why);
        };
        changed(216, SLOT_KEYRING, "a second keyring slot");
        changed(216, SLOT_PASSWORD, "a second password slot");
        changed(216, 4, "a slot of an unknown kind");
        changed(217, 0xff, "parameters longer than the file");
        changed(218, 48, "parameters without a credential id");
        let name = 216 + 3 + 56 + 80;
        assert_eq!(good[name..name + 3], [0, 1, b'a']);
        changed(name + 2, 0xff, "a name that is not UTF-8");
        changed(name + 1, 0, "an empty name");
        changed(name, 0xff, "a name longer than the file");
    }

    #[test]
    fn too_large_is_refused_before_hashing() {
        let mut big = vec![0u8; MAX_FILE_BYTES + 1];
        big[..8].copy_from_slice(&MAGIC);
        assert!(matches!(
            parse(&big, Policy::TestVectors),
            Err(VaultError::Damaged {
                damage: Damage::TooLarge,
                ..
            })
        ));
    }

    #[test]
    fn parameter_bounds_are_enforced_on_read() {
        let mut bytes = sample_file(false);
        // Memory (offset 28+8+1+3+1 = 41) set to 2 GiB.
        bytes[41..45].copy_from_slice(&(2 * 1024 * 1024u32).to_be_bytes());
        reseal(&mut bytes);
        assert!(matches!(
            parse(&bytes, Policy::TestVectors),
            Err(VaultError::KdfParamsRejected { .. })
        ));
    }

    #[test]
    fn vault_id_display() {
        let id = VaultId([0xab; 16]);
        assert_eq!(id.to_string(), "ab".repeat(16));
    }

    #[test]
    fn inspect_reports_and_applies_production_bounds() {
        assert!(matches!(
            inspect(&sample_file(true)),
            Err(VaultError::KdfParamsRejected { .. })
        ));
    }
}
