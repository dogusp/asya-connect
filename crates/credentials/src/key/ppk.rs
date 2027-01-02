//! PuTTY's key files, versions 2 and 3 (PuTTY's manual, appendix C).
//!
//! `ssh-key` reads them too. Its reader leaves the passphrase and the decrypted key in memory that is not
//! wiped, and its bounds on the cost of Argon2 are far higher than ours; so the file is taken apart here.
//! The cryptography is RustCrypto's, as there.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hmac::{Hmac, KeyInit, Mac};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use ssh_key::Cipher;
use ssh_key::Mpint;
use ssh_key::private::{EcdsaKeypair, KeypairData, RsaKeypair, RsaPrivateKey};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use zeroize::Zeroizing;

use super::{KeyProblem, armour, der};
use crate::wire::Reader;

const START: &[u8] = b"PuTTY-User-Key-File-";
/// The most memory of Argon2, in KiB: 1 GiB.
const MAX_MEMORY_KIB: u32 = 1 << 20;
/// The most work: 16 passes over that memory. Passes alone say little: PuTTY takes 8 MiB and as many
/// passes as fit into a tenth of a second, which are more than 16 on any computer of today.
const MAX_WORK_KIB: u64 = 16 << 20;
const MAX_LANES: u32 = 64;
/// More lines than a file of [`super::MAX_FILE_BYTES`] has.
const MAX_LINES: usize = 4096;
/// AES-256's key and block, and the key of the authentication.
const KEY: usize = 32;
const BLOCK: usize = 16;

enum Form {
    Two,
    Three(Option<Costs>),
}

/// How version 3 makes its keys of the passphrase.
struct Costs {
    kind: Algorithm,
    params: Params,
    salt: Vec<u8>,
}

/// A key file, taken apart.
pub(super) struct Ppk {
    version: Form,
    /// The key's algorithm, the encryption and the comment as the file has them: they are authenticated.
    algorithm: Vec<u8>,
    encryption: Vec<u8>,
    comment: Vec<u8>,
    public: Zeroizing<Vec<u8>>,
    private: Zeroizing<Vec<u8>>,
    mac: Vec<u8>,
}

pub(super) fn is_ppk(text: &[u8]) -> bool {
    text.trim_ascii_start().starts_with(START)
}

struct Lines<'a, I: Iterator<Item = &'a [u8]>>(I);

impl<'a, I: Iterator<Item = &'a [u8]>> Lines<'a, I> {
    /// The value of the next line, which has to be `name`'s: the order is fixed.
    fn value(&mut self, name: &str) -> Result<&'a [u8], KeyProblem> {
        self.0
            .next()
            .and_then(|line| line.strip_prefix(name.as_bytes())?.strip_prefix(b": "))
            .ok_or(KeyProblem::Damaged)
    }

    fn number(&mut self, name: &str) -> Result<u32, KeyProblem> {
        std::str::from_utf8(self.value(name)?)
            .ok()
            .and_then(|digits| digits.parse().ok())
            .ok_or(KeyProblem::Damaged)
    }

    /// As many lines of Base64 as the line before them says.
    fn blob(&mut self, name: &str) -> Result<Zeroizing<Vec<u8>>, KeyProblem> {
        let count = usize::try_from(self.number(name)?).map_err(|_| KeyProblem::Damaged)?;
        if count > MAX_LINES {
            return Err(KeyProblem::Damaged);
        }
        // At most 64 characters in each (PuTTY's `base64_encode`), so it never grows and moves.
        let mut encoded = Zeroizing::new(Vec::with_capacity(count * 64));
        for _ in 0..count {
            let line = self.0.next().ok_or(KeyProblem::Damaged)?;
            if line.len() > 64 {
                return Err(KeyProblem::Damaged);
            }
            encoded.extend_from_slice(line);
        }
        armour::decode(&encoded)
    }
}

fn hex(digits: &[u8]) -> Result<Vec<u8>, KeyProblem> {
    let digit = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .and_then(|digit| u8::try_from(digit).ok())
            .ok_or(KeyProblem::Damaged)
    };
    digits
        .chunks(2)
        .map(|pair| match pair {
            [high, low] => Ok((digit(*high)? << 4) | digit(*low)?),
            _ => Err(KeyProblem::Damaged),
        })
        .collect()
}

impl Ppk {
    pub(super) fn read(text: &[u8]) -> Result<Self, KeyProblem> {
        // PuTTY reads the line ends of every system.
        let mut lines = Lines(
            text.trim_ascii_start()
                .split(|byte| *byte == b'\n')
                .map(|line| line.strip_suffix(b"\r").unwrap_or(line)),
        );
        let first = lines.0.next().unwrap_or_default();
        let (two, algorithm) = match first.strip_prefix(START) {
            Some([b'2', b':', b' ', algorithm @ ..]) => (true, algorithm),
            Some([b'3', b':', b' ', algorithm @ ..]) => (false, algorithm),
            // Version 1 has a known weakness; PuTTY reads it and warns.
            Some([b'1', ..]) => return Err(KeyProblem::OldEncryption),
            _ => return Err(KeyProblem::Unsupported),
        };
        if algorithm == b"ssh-dss" {
            return Err(KeyProblem::TooWeak);
        }
        let encryption = lines.value("Encryption")?;
        let is_encrypted = match encryption {
            b"none" => false,
            b"aes256-cbc" => true,
            _ => return Err(KeyProblem::Unsupported),
        };
        let comment = lines.value("Comment")?;
        let public = lines.blob("Public-Lines")?;
        let version = if two {
            Form::Two
        } else if is_encrypted {
            Form::Three(Some(Costs::read(&mut lines)?))
        } else {
            Form::Three(None)
        };
        let private = lines.blob("Private-Lines")?;
        let mac = hex(lines.value("Private-MAC")?)?;
        if lines.0.any(|line| !line.trim_ascii().is_empty()) {
            return Err(KeyProblem::Damaged);
        }
        // HMAC with SHA-1, or with SHA-256.
        if mac.len() != if two { 20 } else { 32 } {
            return Err(KeyProblem::Damaged);
        }
        if is_encrypted && (private.is_empty() || !private.len().is_multiple_of(BLOCK)) {
            return Err(KeyProblem::Damaged);
        }
        Ok(Self {
            version,
            algorithm: algorithm.to_vec(),
            encryption: encryption.to_vec(),
            comment: comment.to_vec(),
            public,
            private,
            mac,
        })
    }

    /// Whether its keys are made without any cost, as version 2 does.
    #[cfg(feature = "fuzzing")]
    pub(super) fn is_cheap(&self) -> bool {
        matches!(self.version, Form::Two)
    }

    pub(super) fn is_encrypted(&self) -> bool {
        self.encryption != b"none"
    }

    /// The public key, which is not encrypted. It is only known to belong to the private one once that is
    /// open.
    pub(super) fn public(&self) -> &[u8] {
        &self.public
    }

    /// The key. `passphrase` is empty for a file without encryption.
    pub(super) fn open(&self, passphrase: &[u8]) -> Result<KeypairData, KeyProblem> {
        let mut private = Zeroizing::new(self.private.to_vec());
        let authentic = match &self.version {
            Form::Two => {
                if self.is_encrypted() {
                    let (one, other) = (
                        sha1(&[&[0; 4], passphrase]),
                        sha1(&[&[0, 0, 0, 1], passphrase]),
                    );
                    let mut key = Zeroizing::new([0; KEY]);
                    for (to, from) in key.iter_mut().zip(one.iter().chain(other.iter())) {
                        *to = *from;
                    }
                    decrypt(&key[..], &[0; BLOCK], &mut private)?;
                }
                let key = sha1(&[b"putty-private-key-file-mac-key", passphrase]);
                self.is_authentic::<Hmac<Sha1>>(&key[..], &private)?
            }
            Form::Three(None) => self.is_authentic::<Hmac<Sha256>>(&[], &private)?,
            Form::Three(Some(costs)) => {
                let keys = costs.keys(passphrase)?;
                let (key, rest) = keys.split_at(KEY);
                let (iv, mac_key) = rest.split_at(BLOCK);
                decrypt(key, iv, &mut private)?;
                self.is_authentic::<Hmac<Sha256>>(mac_key, &private)?
            }
        };
        if !authentic {
            return Err(if self.is_encrypted() {
                KeyProblem::WrongPassphrase
            } else {
                KeyProblem::Damaged
            });
        }
        self.pair(&private)
    }

    /// Whether the file is as PuTTY wrote it, compared in constant time.
    fn is_authentic<M: Mac + KeyInit>(
        &self,
        key: &[u8],
        private: &[u8],
    ) -> Result<bool, KeyProblem> {
        let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| KeyProblem::Damaged)?;
        for part in [
            &self.algorithm[..],
            &self.encryption,
            &self.comment,
            &self.public,
            private,
        ] {
            let length = u32::try_from(part.len()).map_err(|_| KeyProblem::Damaged)?;
            mac.update(&length.to_be_bytes());
            mac.update(part);
        }
        Ok(mac.verify_slice(&self.mac).is_ok())
    }

    fn pair(&self, private: &[u8]) -> Result<KeypairData, KeyProblem> {
        let public =
            ssh_key::PublicKey::from_bytes(&self.public).map_err(|_| KeyProblem::Unsupported)?;
        if public.algorithm().as_str().as_bytes() != self.algorithm {
            return Err(KeyProblem::Damaged);
        }
        let mut reader = Reader::new(private);
        let mut part = || reader.string().ok_or(KeyProblem::Damaged);
        match public.key_data() {
            KeyData::Rsa(public) => {
                let mut number = || Mpint::from_bytes(part()?).map_err(|_| KeyProblem::Unsupported);
                let (d, p, q, iqmp) = (number()?, number()?, number()?, number()?);
                let private = RsaPrivateKey::new(d, iqmp, p, q).map_err(|_| KeyProblem::Damaged)?;
                RsaKeypair::new(public.clone(), private)
                    .map(KeypairData::from)
                    .map_err(|_| KeyProblem::Damaged)
            }
            KeyData::Ed25519(public) => {
                let pair = der::ed25519(part()?)?;
                if pair.public != *public {
                    return Err(KeyProblem::Damaged);
                }
                Ok(KeypairData::from(pair))
            }
            KeyData::Ecdsa(point) => {
                let number = part()?;
                // A number may have a zero in front (RFC 4251 section 5).
                let number = match number {
                    [0, rest @ ..] => rest,
                    number => number,
                };
                Ok(KeypairData::Ecdsa(match *point {
                    EcdsaPublicKey::NistP256(public) => EcdsaKeypair::NistP256 {
                        public,
                        private: der::scalar(number)?,
                    },
                    EcdsaPublicKey::NistP384(public) => EcdsaKeypair::NistP384 {
                        public,
                        private: der::scalar(number)?,
                    },
                    EcdsaPublicKey::NistP521(public) => EcdsaKeypair::NistP521 {
                        public,
                        private: der::scalar(number)?,
                    },
                }))
            }
            KeyData::Dsa(_) => Err(KeyProblem::TooWeak),
            _ => Err(KeyProblem::Unsupported),
        }
    }
}

impl Costs {
    fn read<'a>(lines: &mut Lines<'a, impl Iterator<Item = &'a [u8]>>) -> Result<Self, KeyProblem> {
        let kind = match lines.value("Key-Derivation")? {
            b"Argon2id" => Algorithm::Argon2id,
            b"Argon2i" => Algorithm::Argon2i,
            b"Argon2d" => Algorithm::Argon2d,
            _ => return Err(KeyProblem::Unsupported),
        };
        let memory = lines.number("Argon2-Memory")?;
        let passes = lines.number("Argon2-Passes")?;
        let lanes = lines.number("Argon2-Parallelism")?;
        let salt = hex(lines.value("Argon2-Salt")?)?;
        if memory > MAX_MEMORY_KIB
            || u64::from(memory) * u64::from(passes) > MAX_WORK_KIB
            || lanes > MAX_LANES
        {
            return Err(KeyProblem::TooCostly);
        }
        let params = Params::new(memory, passes, lanes, Some(KEY + BLOCK + KEY))
            .map_err(|_| KeyProblem::Damaged)?;
        Ok(Self { kind, params, salt })
    }

    /// The key, the first block and the authentication's key.
    fn keys(&self, passphrase: &[u8]) -> Result<Zeroizing<[u8; KEY + BLOCK + KEY]>, KeyProblem> {
        let blocks = self.params.block_count();
        let argon = Argon2::new(self.kind, Version::V0x13, self.params.clone());
        let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(blocks)
            .map_err(|_| KeyProblem::TooCostly)?;
        memory.resize(blocks, Block::default());
        let mut keys = Zeroizing::new([0; KEY + BLOCK + KEY]);
        argon
            .hash_password_into_with_memory(
                passphrase,
                &self.salt,
                &mut keys[..],
                memory.as_mut_slice(),
            )
            .map_err(|_| KeyProblem::Damaged)?;
        Ok(keys)
    }
}

fn sha1(parts: &[&[u8]]) -> Zeroizing<[u8; 20]> {
    let mut hash = Sha1::new();
    for part in parts {
        hash.update(part);
    }
    Zeroizing::new(hash.finalize().into())
}

fn decrypt(key: &[u8], iv: &[u8], private: &mut [u8]) -> Result<(), KeyProblem> {
    Cipher::Aes256Cbc
        .decrypt(key, iv, private, None)
        .map_err(|_| KeyProblem::Damaged)
}

/// A file of version 3 without encryption, as PuTTY writes it.
#[cfg(test)]
pub(super) fn write(algorithm: &str, public: &[u8], private: &[u8]) -> String {
    use base64ct::{Base64, Encoding};

    use crate::wire::put;

    let mut data = Vec::new();
    for part in [algorithm.as_bytes(), b"none", b"made up", public, private] {
        put(&mut data, part);
    }
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[]).unwrap();
    mac.update(&data);
    let mac: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let lines = |name: &str, bytes: &[u8]| {
        let encoded = Base64::encode_string(bytes);
        let lines: Vec<_> = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!("{name}-Lines: {}\n{}\n", lines.len(), lines.join("\n"))
    };
    format!(
        "PuTTY-User-Key-File-3: {algorithm}\nEncryption: none\nComment: made up\n{}{}\
         Private-MAC: {mac}\n",
        lines("Public", public),
        lines("Private", private),
    )
}
