//! Private keys from files and from the vault, in the forms people have them in.
//!
//! | Form | Encrypted |
//! | --- | --- |
//! | OpenSSH's own, also of a key that lives on a security key | yes |
//! | PKCS#8 (`PRIVATE KEY`) | yes, with PBKDF2 or scrypt |
//! | PKCS#1 (`RSA PRIVATE KEY`), SEC1 (`EC PRIVATE KEY`) | no: their encryption is MD5 without any cost |
//! | PuTTY's `.ppk`, versions 2 and 3 | yes |
//!
//! A file is the user's own and may still come from anywhere. So its size is bounded, and what opening it
//! costs is looked at before the passphrase is asked for.

use std::sync::Arc;

use asya_connect_hostkeys::PublicKey;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::public::KeyData;
use ssh_key::{Kdf, PrivateKey};
use zeroize::Zeroizing;

use self::armour::Label;
use self::ppk::Ppk;

mod armour;
mod der;
mod ppk;

/// The largest key file that is read.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The most rounds of bcrypt. `ssh-keygen` takes 24, and about 10 ms for each.
const MAX_BCRYPT_ROUNDS: u32 = 1024;
/// RSA keys below sign nothing; larger ones than the other bound no library here signs with.
const RSA_BITS: std::ops::RangeInclusive<u32> = 2048..=8192;

/// Why a key cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum KeyProblem {
    /// There is no such file.
    #[error("the key isn't there")]
    NotThere,
    /// It is no private key in a form that is known.
    #[error("this is not a private key")]
    NotAKey,
    /// It is the public half.
    #[error("this is a public key; the private one is needed")]
    IsPublic,
    /// It begins as a key and does not go on as one.
    #[error("the key is damaged")]
    Damaged,
    /// Encrypted with MD5, SHA-1 or DES: `ssh-keygen -p -f …` writes it anew.
    #[error("the key is encrypted in an old way; ssh-keygen -p changes that")]
    OldEncryption,
    /// DSA, or RSA with fewer than 2,048 bits.
    #[error("the key is too weak to use")]
    TooWeak,
    /// A kind of key that is not known, an RSA key with more than 8,192 bits, or one on a security key that was
    /// not made for SSH.
    #[error("keys of this kind are not supported")]
    Unsupported,
    /// A key for a NIST curve that was written without its public half.
    #[error("the file has no public key in it; ssh-keygen -p adds it")]
    NoPublicPart,
    /// Opening it would take more memory or time than any real key needs.
    #[error("the key asks for too much work to open it")]
    TooCostly,
    /// The passphrase does not open it.
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    /// What is written beside it as its public half is another key's.
    #[error("the public key beside it belongs to another key")]
    AnotherPublic,
}

/// A private key that can sign, and the public key it belongs to.
///
/// Its parts wipe themselves when they are dropped. `ssh_key` takes and gives the keys by value, though, so
/// while one is read, copies of a short private number (Ed25519, the NIST curves) stay on the stack, which
/// nobody wipes (ARCHITECTURE section 10.5). Once it is whole it is put into an [`Arc`] and not moved again.
///
/// Never printed: `ssh_key` shows the handle of a security key.
pub(crate) struct OpenKey {
    pub(crate) public: PublicKey,
    pub(crate) private: PrivateKey,
}

/// A key whose passphrase is not known yet.
pub(crate) struct LockedKey {
    /// What the file says in the clear. PKCS#8 says nothing: then what is written beside it, or `None`.
    pub(crate) public: Option<PublicKey>,
    /// It was written beside it.
    is_beside: bool,
    form: Form,
}

enum Form {
    OpenSsh(Box<PrivateKey>),
    Pkcs8(Zeroizing<Vec<u8>>),
    Ppk(Box<Ppk>),
}

pub(crate) enum ReadKey {
    Open(Arc<OpenKey>),
    Locked(LockedKey),
}

impl ReadKey {
    /// The public key, where it is known.
    pub(crate) fn public(&self) -> Option<&PublicKey> {
        match self {
            Self::Open(key) => Some(&key.public),
            Self::Locked(key) => key.public.as_ref(),
        }
    }

    /// For a key that doesn't say which one it is: what is written beside it. Opening it shows whether that
    /// is true.
    pub(crate) fn or_beside(mut self, public: impl FnOnce() -> Option<PublicKey>) -> Self {
        if let Self::Locked(key) = &mut self
            && key.public.is_none()
        {
            key.public = public();
            key.is_beside = key.public.is_some();
        }
        self
    }
}

/// A new Ed25519 key. `None` when the system gives no random numbers.
pub(crate) fn fresh() -> Option<Arc<OpenKey>> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *seed).ok()?;
    open(KeypairData::from(Ed25519Keypair::from_seed(&seed))).ok()
}

/// Reads a key, from a file or from a vault: both are bounded.
pub(crate) fn read(text: &[u8]) -> Result<ReadKey, KeyProblem> {
    if !u64::try_from(text.len()).is_ok_and(|length| length <= MAX_FILE_BYTES) {
        return Err(KeyProblem::NotAKey);
    }
    if ppk::is_ppk(text) {
        let file = Ppk::read(text)?;
        return if file.is_encrypted() {
            Ok(ReadKey::Locked(LockedKey {
                public: Some(public_of(file.public())?),
                is_beside: false,
                form: Form::Ppk(Box::new(file)),
            }))
        } else {
            open(file.open(&[])?).map(ReadKey::Open)
        };
    }
    let Some((label, bytes)) = armour::read(text)? else {
        return Err(if is_public_line(text) {
            KeyProblem::IsPublic
        } else {
            KeyProblem::NotAKey
        });
    };
    match label {
        Label::OpenSsh => open_ssh(&bytes),
        Label::Rsa => open(der::rsa(&bytes)?).map(ReadKey::Open),
        Label::Ec => open(der::ec(&bytes, None)?).map(ReadKey::Open),
        Label::Pkcs8 => open(der::pkcs8(&bytes)?).map(ReadKey::Open),
        Label::EncryptedPkcs8 => {
            der::check_encrypted(&bytes)?;
            Ok(ReadKey::Locked(LockedKey {
                public: None,
                is_beside: false,
                form: Form::Pkcs8(bytes),
            }))
        }
    }
}

impl LockedKey {
    /// Whether the fuzzer has the time to open it.
    #[cfg(feature = "fuzzing")]
    pub(crate) fn is_cheap(&self) -> bool {
        match &self.form {
            Form::OpenSsh(key) => matches!(key.kdf(), Kdf::Bcrypt { rounds: 1, .. }),
            Form::Pkcs8(_) => false,
            Form::Ppk(file) => file.is_cheap(),
        }
    }

    /// Opens it. This takes as long as the key's maker wanted it to, and as much memory: not for a thread that
    /// others wait for, and one at a time ([`HeldKey::unlock`](crate::signing::HeldKey::unlock)).
    pub(crate) fn open(&self, passphrase: &[u8]) -> Result<Arc<OpenKey>, KeyProblem> {
        let key = match &self.form {
            Form::OpenSsh(key) => {
                let key = key.decrypt(passphrase).map_err(|error| match error {
                    // The two numbers that have to be equal are not.
                    ssh_key::Error::Crypto => KeyProblem::WrongPassphrase,
                    _ => KeyProblem::Damaged,
                })?;
                usable(key)?
            }
            Form::Pkcs8(der) => open(der::decrypt(der, passphrase)?)?,
            Form::Ppk(file) => open(file.open(passphrase)?)?,
        };
        // It was said in the clear which key it is, and that is what was shown and offered.
        if self.public.as_ref().is_some_and(|said| *said != key.public) {
            return Err(if self.is_beside {
                KeyProblem::AnotherPublic
            } else {
                KeyProblem::Damaged
            });
        }
        Ok(key)
    }
}

fn open_ssh(bytes: &[u8]) -> Result<ReadKey, KeyProblem> {
    let key = PrivateKey::from_bytes(bytes).map_err(|_| KeyProblem::Damaged)?;
    if !key.is_encrypted() {
        return usable(key).map(ReadKey::Open);
    }
    match key.kdf() {
        Kdf::Bcrypt { rounds, .. } if *rounds > MAX_BCRYPT_ROUNDS => {
            return Err(KeyProblem::TooCostly);
        }
        // bcrypt takes no empty salt, which would look like a wrong passphrase.
        Kdf::Bcrypt { salt, .. } if !salt.is_empty() => {}
        _ => return Err(KeyProblem::Damaged),
    }
    check_application(&key)?;
    let public = key.public_key().to_bytes();
    Ok(ReadKey::Locked(LockedKey {
        public: Some(public_of(&public.map_err(|_| KeyProblem::Damaged)?)?),
        is_beside: false,
        form: Form::OpenSsh(Box::new(key)),
    }))
}

/// A key that lives on a security key was made for SSH: `ssh-keygen` takes only applications that begin with
/// `ssh:`. Any other is a website's or a program's, and a file that names it wants us to sign in there.
fn check_application(key: &PrivateKey) -> Result<(), KeyProblem> {
    let application = match key.public_key().key_data() {
        KeyData::SkEd25519(key) => key.application(),
        KeyData::SkEcdsaSha2NistP256(key) => key.application(),
        _ => return Ok(()),
    };
    if application.starts_with(asya_connect_fido::SSH_APPLICATION) {
        Ok(())
    } else {
        Err(KeyProblem::Unsupported)
    }
}

fn open(pair: KeypairData) -> Result<Arc<OpenKey>, KeyProblem> {
    // The comment is the user's own text and not needed.
    usable(PrivateKey::new(pair, "").map_err(|_| KeyProblem::Damaged)?)
}

/// Checks that we can and want to sign with a key.
fn usable(private: PrivateKey) -> Result<Arc<OpenKey>, KeyProblem> {
    check_application(&private)?;
    let public = private
        .public_key()
        .to_bytes()
        .map_err(|_| KeyProblem::Damaged)?;
    Ok(Arc::new(OpenKey {
        public: public_of(&public)?,
        private,
    }))
}

/// A public key as SSH writes it, if a private one that belongs to it may be used.
fn public_of(wire: &[u8]) -> Result<PublicKey, KeyProblem> {
    let mut reader = crate::wire::Reader::new(wire);
    if reader.string() == Some(b"ssh-dss") {
        return Err(KeyProblem::TooWeak);
    }
    let key = PublicKey::from_wire(wire).map_err(|error| match error {
        asya_connect_hostkeys::KeyError::RsaKeyLength { bits } if bits < 2048 => {
            KeyProblem::TooWeak
        }
        asya_connect_hostkeys::KeyError::Malformed(_) => KeyProblem::Damaged,
        _ => KeyProblem::Unsupported,
    })?;
    if key.algorithm() == "ssh-rsa" && !RSA_BITS.contains(&key.bits()) {
        return Err(if key.bits() < *RSA_BITS.start() {
            KeyProblem::TooWeak
        } else {
            KeyProblem::Unsupported
        });
    }
    Ok(key)
}

/// Whether the file is a line of `id_ed25519.pub`, which people choose by mistake.
fn is_public_line(text: &[u8]) -> bool {
    std::str::from_utf8(text).is_ok_and(|text| PublicKey::from_openssh(text).is_ok())
}

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
pub(crate) mod vectors;
