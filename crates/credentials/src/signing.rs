//! A key that signs in, wherever its private half is (docs/SSH.md section 5.3).

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asya_connect_fido as fido;
use asya_connect_fido::{
    Cancel, FidoError, PinAnswer, PinPrompt, SkAlgorithm, SkSignature, SshSign, Step,
};
use asya_connect_hashivault::UserCertificate;
use asya_connect_hostkeys::{PublicKey, RsaHashes, verify};
use asya_connect_model::KeyPath;
use asya_connect_ssh_wire::RsaBest;
use asya_connect_vault::SecretBytes;
use getrandom::SysRng;
use pkcs8::der::Decode;
use pkcs8::der::asn1::UintRef;
use rsa::pkcs1v15;
use rsa::rand_core::TryCryptoRng;
use sha2::{Sha256, Sha512};
use signature::{RandomizedSigner, SignatureEncoding, Signer};
use ssh_key::private::{KeypairData, RsaKeypair};
use ssh_key::{HashAlg, Signature};
use tokio::sync::Semaphore;
use tokio::task::{JoinError, spawn_blocking};
use zeroize::ZeroizeOnDrop;

use crate::agent::{AgentKey, AgentProblem};
use crate::algorithm::{self, Algorithm};
use crate::key::{KeyProblem, LockedKey, OpenKey, ReadKey};
use crate::label::KeyLabel;
use crate::session::{ProvenSession, userauth_bytes};
use crate::wire::put;

/// In the flags of a key that lives on a security key: it signs only for a user it has verified
/// (`SSH_SK_USER_VERIFICATION_REQD` of OpenSSH's `PROTOCOL.u2f`).
const VERIFY_USER: u8 = 0x04;

/// What `ssh-key` makes of a key and its passphrase has to wipe itself. That hangs on features that `Cargo.toml`
/// turns on; without them this does not compile.
const _: () = {
    const fn wipes_itself<T: ZeroizeOnDrop>() {}
    wipes_itself::<ed25519_dalek::SigningKey>();
    wipes_itself::<Sha512>();
};

/// Why there is no signature.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignError {
    /// The key does not sign in this way: none of its [`SigningKey::algorithms`].
    #[error("this key doesn't sign in that way")]
    Algorithm,
    /// Its passphrase is not known yet: [`Credentials::unlock`](crate::Credentials::unlock) first.
    #[error("the key's passphrase is needed first")]
    Locked,
    /// Its two halves do not belong together, or the computer made a mistake. The signature was thrown
    /// away.
    #[error("the key made a signature that doesn't hold; it is damaged")]
    DoesNotHold,
    /// The system gives no random numbers, and an RSA key does not sign without.
    #[error("the system gives no random numbers")]
    Random,
    /// The agent.
    #[error(transparent)]
    Agent(#[from] AgentProblem),
    /// The security key.
    #[error(transparent)]
    SecurityKey(#[from] FidoError),
    /// The program is ending.
    #[error("signing was interrupted")]
    Interrupted,
}

impl From<JoinError> for SignError {
    fn from(_error: JoinError) -> Self {
        Self::Interrupted
    }
}

/// The user's side when a security key signs: what to do, and its PIN. All of it is called on a thread of
/// its own, and as [`asya_connect_fido::Conversation`] says: nothing in it may block for long.
///
/// Dropping the future of [`SigningKey::sign`] ends the operation and tells the key to stop blinking.
pub trait Touch: Send + Sync {
    /// The window Windows' own appears in front of.
    fn window(&self) -> fido::Window;

    /// Tells what to do now.
    fn show(&self, step: Step);

    /// Asks for the key's PIN. A question asked before is over.
    fn ask_pin(&self, prompt: PinPrompt);

    /// Waits for the answer to the last question, no longer than `wait`.
    fn pin_answer(&self, wait: Duration) -> PinAnswer;
}

struct Talk(Arc<dyn Touch>);

impl fido::Conversation for Talk {
    fn show(&mut self, step: Step) {
        self.0.show(step);
    }

    fn ask_pin(&mut self, prompt: PinPrompt) {
        self.0.ask_pin(prompt);
    }

    fn pin_answer(&mut self, wait: Duration) -> PinAnswer {
        self.0.pin_answer(wait)
    }
}

/// Ends the conversation with a security key when nobody waits for it any more.
struct EndWithMe(Cancel);

impl Drop for EndWithMe {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// One key is opened at a time in the whole program: each may take 1 GiB and some seconds.
static OPENING: Semaphore = Semaphore::const_new(1);

/// A private key in this program's memory, dropped with the last [`SigningKey`] of it. What is wiped then is
/// said at [`OpenKey`].
pub(crate) struct HeldKey {
    state: Mutex<State>,
    /// The passphrase that is stored with the key, until it was tried.
    stored: Mutex<Option<Arc<SecretBytes>>>,
    /// The file, as a credential with its passphrase would name it.
    pub(crate) files: Vec<KeyPath>,
}

enum State {
    Locked(Arc<LockedKey>),
    Open(Arc<OpenKey>),
}

impl HeldKey {
    pub(crate) fn new(key: ReadKey, files: Vec<KeyPath>) -> Self {
        let state = match key {
            ReadKey::Open(key) => State::Open(key),
            ReadKey::Locked(key) => State::Locked(Arc::new(key)),
        };
        Self {
            state: Mutex::new(state),
            stored: Mutex::new(None),
            files,
        }
    }

    /// With the passphrase that is stored with it. Not needed for a key that is open, and dropped.
    pub(crate) fn with_passphrase(mut self, passphrase: Option<SecretBytes>) -> Self {
        if self.is_locked() {
            self.stored = Mutex::new(passphrase.map(Arc::new));
        }
        self
    }

    /// The passphrase that is stored with it and was not tried yet.
    pub(crate) fn stored(&self) -> Option<Arc<SecretBytes>> {
        let stored = self.stored.lock().unwrap_or_else(PoisonError::into_inner);
        stored.clone()
    }

    pub(crate) fn forget_stored(&self) {
        *self.stored.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The public key, where it is known.
    pub(crate) fn public(&self) -> Option<PublicKey> {
        match &*self.state.lock().unwrap_or_else(PoisonError::into_inner) {
            State::Locked(key) => key.public.clone(),
            State::Open(key) => Some(key.public.clone()),
        }
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.locked().is_some()
    }

    fn locked(&self) -> Option<Arc<LockedKey>> {
        match &*self.state.lock().unwrap_or_else(PoisonError::into_inner) {
            State::Locked(key) => Some(Arc::clone(key)),
            State::Open(_) => None,
        }
    }

    fn open(&self) -> Option<Arc<OpenKey>> {
        match &*self.state.lock().unwrap_or_else(PoisonError::into_inner) {
            State::Locked(_) => None,
            State::Open(key) => Some(Arc::clone(key)),
        }
    }

    /// Opens it with a passphrase, on a thread of its own, after those that wait already. Who stops waiting
    /// leaves the queue; an opening that began goes on to its end, and the next one waits for that. `None` when
    /// the program is ending.
    pub(crate) async fn unlock(
        &self,
        passphrase: &Arc<SecretBytes>,
    ) -> Option<Result<(), KeyProblem>> {
        if !self.is_locked() {
            return Some(Ok(()));
        }
        let turn = OPENING.acquire().await.ok()?;
        // Another connection may have opened it meanwhile.
        let Some(key) = self.locked() else {
            return Some(Ok(()));
        };
        let passphrase = Arc::clone(passphrase);
        let opened = spawn_blocking(move || {
            let opened = key.open(passphrase.expose_secret());
            drop(turn);
            opened
        })
        .await
        .ok()?;
        Some(opened.map(|key| {
            *self.state.lock().unwrap_or_else(PoisonError::into_inner) = State::Open(key);
        }))
    }
}

#[derive(Clone)]
pub(crate) enum Source {
    Held(Arc<HeldKey>),
    Agent(AgentKey),
}

/// A key to sign in with, or a key with its certificate. It signs for one purpose only, and only bytes
/// that are put together here.
#[derive(Clone)]
pub struct SigningKey {
    label: KeyLabel,
    public: PublicKey,
    certificate: Option<UserCertificate>,
    /// What is offered: the certificate, or the public key.
    offered: Vec<u8>,
    source: Source,
}

impl SigningKey {
    /// `None` for a public key that cannot be written, which none that was read is.
    pub(crate) fn new(
        mut label: KeyLabel,
        public: PublicKey,
        certificate: Option<UserCertificate>,
        source: Source,
    ) -> Option<Self> {
        let offered = match &certificate {
            Some(certificate) => certificate.to_wire().to_vec(),
            None => public.to_wire().ok()?,
        };
        label.public = Some(public.clone());
        Some(Self {
            label,
            public,
            certificate,
            offered,
            source,
        })
    }

    /// How it is called to the user.
    pub fn label(&self) -> &KeyLabel {
        &self.label
    }

    /// The public key. For a certificate, the key in it.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The certificate, when this is one. Its critical options are shown before connecting.
    pub fn certificate(&self) -> Option<&UserCertificate> {
        self.certificate.as_ref()
    }

    /// The bytes that are offered to the server: the certificate, or the public key.
    pub fn offered(&self) -> &[u8] {
        &self.offered
    }

    /// Whether it needs its passphrase before it signs ([`Credentials::unlock`](crate::Credentials::unlock)).
    /// It can be offered without.
    pub fn is_locked(&self) -> bool {
        match &self.source {
            Source::Held(key) => key.is_locked(),
            Source::Agent(_) => false,
        }
    }

    pub(crate) fn held(&self) -> Option<&Arc<HeldKey>> {
        match &self.source {
            Source::Held(key) => Some(key),
            Source::Agent(_) => None,
        }
    }

    /// The names to try with this key, the best first. `rsa` counts for RSA keys alone. None: the key is
    /// not offered, as the server takes only signatures with SHA-1.
    pub fn algorithms(&self, rsa: RsaBest) -> Vec<&'static str> {
        algorithm::to_try(&self.public.algorithm(), rsa)
            .map(|algorithm| algorithm.name(self.certificate.is_some()))
            .collect()
    }

    /// Signs the request to sign in as `user` in `session` with this key (RFC 4252 section 7), and gives
    /// the signature as SSH sends it. The bytes are made here of these parts, and the signature is checked
    /// before it is given.
    ///
    /// # Errors
    /// [`SignError`].
    pub async fn sign(
        &self,
        session: &ProvenSession,
        user: &str,
        algorithm: &str,
        touch: &Arc<dyn Touch>,
    ) -> Result<Vec<u8>, SignError> {
        let with_certificate = self.certificate.is_some();
        let algorithm = algorithm::of_key(&self.public.algorithm())
            .find(|known| known.name(with_certificate) == algorithm)
            .ok_or(SignError::Algorithm)?;
        let data = userauth_bytes(
            session.id(),
            user,
            algorithm.name(with_certificate),
            &self.offered,
        );
        let blob = match &self.source {
            // It has checked it already, and closed the connection if it did not hold.
            Source::Agent(key) => return Ok(key.sign(&self.public, &data, algorithm).await?),
            Source::Held(key) => {
                let key = key.open().ok_or(SignError::Locked)?;
                sign_with(key, &data, algorithm, touch).await?
            }
        };
        verify(&self.public, &data, &blob, RsaHashes::Sha2).map_err(|_| SignError::DoesNotHold)?;
        Ok(blob)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("public", &self.public)
            .field("with_certificate", &self.certificate.is_some())
            .finish_non_exhaustive()
    }
}

async fn sign_with(
    key: Arc<OpenKey>,
    data: &[u8],
    algorithm: &'static Algorithm,
    touch: &Arc<dyn Touch>,
) -> Result<Vec<u8>, SignError> {
    let data = data.to_vec();
    let on_security_key = matches!(
        key.private.key_data(),
        KeypairData::SkEd25519(_) | KeypairData::SkEcdsaSha2NistP256(_)
    );
    if !on_security_key {
        return spawn_blocking(move || in_memory(key.private.key_data(), &data, algorithm)).await?;
    }
    let cancel = Cancel::new();
    let _end = EndWithMe(cancel.clone());
    let talk = Talk(Arc::clone(touch));
    spawn_blocking(move || on_key(key.private.key_data(), &data, talk, &cancel)).await?
}

/// Signs with a key that is here.
pub(crate) fn in_memory(
    pair: &KeypairData,
    data: &[u8],
    algorithm: &Algorithm,
) -> Result<Vec<u8>, SignError> {
    let signature: Signature = match pair {
        KeypairData::Rsa(pair) => with_rsa(pair, data, algorithm.hash, &mut SysRng)?,
        pair => pair.try_sign(data).map_err(|_| SignError::DoesNotHold)?,
    };
    Vec::try_from(signature).map_err(|_| SignError::DoesNotHold)
}

/// Signs with RSA (RFC 8332), blinded with numbers of `random`. They do not change the signature.
fn with_rsa(
    pair: &RsaKeypair,
    data: &[u8],
    hash: Option<HashAlg>,
    random: &mut impl TryCryptoRng,
) -> Result<Signature, SignError> {
    let damaged = |_: ssh_key::Error| SignError::DoesNotHold;
    let signed = match hash {
        Some(HashAlg::Sha512) => pkcs1v15::SigningKey::<Sha512>::try_from(pair)
            .map_err(damaged)?
            .try_sign_with_rng(random, data),
        Some(HashAlg::Sha256) => pkcs1v15::SigningKey::<Sha256>::try_from(pair)
            .map_err(damaged)?
            .try_sign_with_rng(random, data),
        _ => return Err(SignError::Algorithm),
    };
    let signed = signed.map_err(|error| {
        let cause = std::error::Error::source(&error);
        match cause.and_then(|cause| cause.downcast_ref::<rsa::Error>()) {
            Some(rsa::Error::Rng) => SignError::Random,
            _ => SignError::DoesNotHold,
        }
    })?;
    Signature::new(ssh_key::Algorithm::Rsa { hash }, signed.to_vec()).map_err(damaged)
}

/// Has the security key sign, and writes the signature as OpenSSH's `PROTOCOL.u2f` has it.
fn on_key(
    pair: &KeypairData,
    data: &[u8],
    mut talk: Talk,
    cancel: &Cancel,
) -> Result<Vec<u8>, SignError> {
    let (algorithm, application, handle, flags) = match pair {
        KeypairData::SkEd25519(key) => (
            SkAlgorithm::Ed25519,
            key.public().application(),
            key.key_handle(),
            key.flags(),
        ),
        KeypairData::SkEcdsaSha2NistP256(key) => (
            SkAlgorithm::EcdsaP256,
            key.public().application(),
            key.key_handle(),
            key.flags(),
        ),
        _ => return Err(SignError::Algorithm),
    };
    let request = SshSign {
        application,
        key_handle: handle,
        message: data,
        verify_user: flags & VERIFY_USER != 0,
        algorithm,
    };
    let window = talk.0.window();
    let signed = fido::sign(&request, window, &mut talk, cancel)?;
    sk_blob(algorithm, &signed)
}

fn sk_blob(algorithm: SkAlgorithm, signed: &SkSignature) -> Result<Vec<u8>, SignError> {
    let (name, signature) = match algorithm {
        SkAlgorithm::Ed25519 => ("sk-ssh-ed25519@openssh.com", signed.signature.clone()),
        SkAlgorithm::EcdsaP256 => (
            "sk-ecdsa-sha2-nistp256@openssh.com",
            two_numbers(&signed.signature).ok_or(SignError::DoesNotHold)?,
        ),
    };
    let mut blob = Vec::new();
    put(&mut blob, name.as_bytes());
    put(&mut blob, &signature);
    blob.push(signed.flags);
    blob.extend_from_slice(&signed.counter.to_be_bytes());
    Ok(blob)
}

/// An ECDSA signature as SSH writes it (RFC 5656 section 3.1.2), of one as security keys do: `SEQUENCE`
/// of two `INTEGER`s.
fn two_numbers(der: &[u8]) -> Option<Vec<u8>> {
    let numbers = Vec::<UintRef<'_>>::from_der(der).ok()?;
    let [r, s] = numbers[..] else {
        return None;
    };
    let mut out = Vec::new();
    for number in [r, s] {
        let bytes = number.as_bytes();
        // An `mpint` whose first bit is set would be negative.
        let sign: &[u8] = if bytes.first().is_some_and(|first| first & 0x80 != 0) {
            &[0]
        } else {
            &[]
        };
        put(&mut out, &[sign, bytes].concat());
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests;
