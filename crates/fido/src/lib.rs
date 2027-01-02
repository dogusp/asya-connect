//! FIDO2 security keys (ARCHITECTURE section 3.2): makes a credential on a key, and later gets from the
//! same key the secret that only it can compute, for the vault's security key slots
//! (docs/VAULT-FORMAT.md section 3.4).
//!
//! - [`add`] makes a credential and gets its first secret; [`open`] finds which of several credentials a
//!   key holds and gets that one's secret. Both block for as long as the user takes: run them on a thread
//!   of their own. [`Cancel`] ends them from any thread.
//! - [`sign`] has a key sign for an SSH key that lives on it (docs/SSH.md section 5.3). It has nothing to do
//!   with the vault's credentials: another application, and no secret is asked for.
//! - [`Conversation`] is the caller's side: it is told what the user should do ([`Step`]) and asked for the
//!   key's PIN ([`PinPrompt`]).
//! - [`key_present`] says whether a key is plugged in.
//!
//! For the vault, a key is always asked to verify its user, and its credentials are made so that they can't
//! even be seen without (`credProtect` 3): a found key opens nothing.
//!
//! # The same secret everywhere
//!
//! The secret is the key's `hmac-secret` (CTAP 2.1, section 12.5) for one salt of 32 bytes. Ours is the
//! WebAuthn `prf` extension's form of the 32 bytes that are kept,
//! `SHA-256("WebAuthn PRF" || 0x00 || salt)`, and is computed here on every system. A key has two secrets
//! for a salt, one with and one without user verification; as the user is always verified, it is always the
//! same one. So a credential made on one system opens on the others.
//!
//! # How each system gets to the key
//!
//! - **Linux**: `/dev/hidraw*`, which udev's `uaccess` rule opens to the user at the screen.
//! - **macOS**: `IOHIDDevice`. AuthenticationServices would need a signature of a paid team and a web
//!   domain of ours.
//! - **Windows**: `webauthn.dll`. Windows gives no other program but its own service access to a key, and
//!   shows its own windows for PIN and touch.
//!
//! On Linux and macOS the key is spoken to by the small CTAP2 client in this crate, over USB. It is written
//! for exactly this (one PIN, one credential, one secret or signature) and holds no cryptography of its
//! own: the protocol's steps are CTAP's, the primitives RustCrypto's. What a key answers is read as
//! hostile: every length is bounded, every wait has an end, and nothing of it is shown but the name the key
//! gives itself, made plain and short ([`PinPrompt::key`]).
//!
//! PINs and secrets are in types that are wiped when dropped and never printed. Copies that the compiler
//! leaves in registers and on the stack, and the inner state of the hash functions, are not.

#![deny(unsafe_code)]

mod cancel;
#[cfg(any(unix, test, feature = "fuzzing"))]
mod cbor;
#[cfg(any(unix, test, feature = "fuzzing"))]
mod channel;
#[cfg(any(unix, test, feature = "fuzzing"))]
mod client;
#[cfg(any(unix, test, feature = "fuzzing"))]
mod ctap;
#[cfg(any(target_os = "linux", test, feature = "fuzzing"))]
mod descriptor;
mod error;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
#[cfg(any(unix, test, feature = "fuzzing"))]
mod pin;
#[cfg(any(windows, target_os = "macos"))]
#[allow(unsafe_code)]
mod raw;
mod request;
mod secret;
mod signature;
mod system;
#[cfg(test)]
mod virtual_key;

pub use cancel::Cancel;
pub use error::FidoError;
pub use request::{
    Added, Application, Conversation, Credential, MAX_CREDENTIAL_ID_BYTES, MAX_CREDENTIALS, Opened,
    PinAnswer, PinProblem, PinPrompt, SALT_LEN, Step, Window,
};
pub use secret::{KeySecret, Pin};
pub use signature::{SSH_APPLICATION, SkAlgorithm, SkSignature, SshSign};

/// Makes a credential for `application` on a security key and gets its secret.
///
/// `existing` are the credentials that are there already: a key that holds one of them is not added a
/// second time.
///
/// The user is asked for the key's PIN once and to touch the key twice: once to make the credential, once
/// for its secret (and once before, to choose, when several keys are plugged in). On Windows all of this
/// happens in Windows' own windows, in front of `window`.
///
/// # Errors
/// Every trouble is its own [`FidoError`]. [`FidoError::LeftBehind`]: it failed after a credential was made
/// that is stored on the key, where it stays. That happens with a phone, and on a Windows whose WebAuthn
/// service is older than version 6; otherwise nothing is left on the key.
pub fn add(
    application: &Application<'_>,
    existing: &[Credential<'_>],
    window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Added, FidoError> {
    request::check(application, existing)?;
    system::add(application, existing, window, ask, cancel)
}

/// Gets the secret of whichever of `credentials` the user's security key holds.
///
/// The user is asked for the key's PIN and to touch it once (and once before, to choose, when several keys
/// are plugged in). On Windows this happens in Windows' own windows, in front of `window`.
///
/// # Errors
/// Every trouble is its own [`FidoError`]; [`FidoError::NotThisKey`] when the key holds none of them.
pub fn open(
    application: &Application<'_>,
    credentials: &[Credential<'_>],
    window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Opened, FidoError> {
    request::check(application, credentials)?;
    if credentials.is_empty() {
        return Err(FidoError::NotThisKey);
    }
    system::open(application, credentials, window, ask, cancel)
}

/// Signs with an SSH key that lives on a security key.
///
/// The user touches the key once (and once before, to choose, when several keys are plugged in). They are
/// asked for its PIN only where the SSH key was made with `verify-required`, or the security key always
/// wants it. On Windows this happens in Windows' own windows, in front of `window`.
///
/// Whether the signature holds is for the caller to check, who has the public key.
///
/// # Errors
/// Every trouble is its own [`FidoError`]; [`FidoError::NotThisKey`] when the SSH key is on another one.
pub fn sign(
    request: &SshSign<'_>,
    window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<SkSignature, FidoError> {
    request.check()?;
    system::sign(request, window, ask, cancel)
}

/// Whether a security key is plugged in, without asking it anything. Always `false` on Windows, which
/// doesn't tell.
#[must_use]
pub fn key_present() -> bool {
    system::key_present()
}
