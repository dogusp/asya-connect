//! What a caller asks for, and what it is asked in return.

use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::error::FidoError;
use crate::secret::{KeySecret, Pin};

/// The length of the salt that is kept with a credential.
pub const SALT_LEN: usize = 32;
/// The longest credential id that is taken from a key or sent to one.
pub const MAX_CREDENTIAL_ID_BYTES: usize = 1023;
/// The most credentials one request names.
pub const MAX_CREDENTIALS: usize = 64;
/// The longest name of an application, and the longest id (a domain name's length).
const MAX_NAME_BYTES: usize = 64;
const MAX_ID_BYTES: usize = 253;

/// Who asks a key. A credential belongs to the `id` it was made for, and is found under no other.
#[derive(Debug, Clone, Copy)]
pub struct Application<'a> {
    /// The relying party id of WebAuthn. Ours looks like a domain name, so that Windows takes it.
    pub id: &'a str,
    /// What Windows' window and a key's own screen show.
    pub name: &'a str,
}

/// A credential made before, with the salt it was made with.
#[derive(Debug, Clone, Copy)]
pub struct Credential<'a> {
    /// The key's name for it.
    pub id: &'a [u8],
    /// The salt [`add`](crate::add) gave with it.
    pub salt: &'a [u8; SALT_LEN],
}

/// A new credential.
#[derive(Debug)]
pub struct Added {
    /// The key's name for it: 1 to [`MAX_CREDENTIAL_ID_BYTES`] bytes. Not secret.
    pub credential_id: Vec<u8>,
    /// The salt to ask with again. Random, and not secret.
    pub salt: [u8; SALT_LEN],
    /// What the key gives for this salt.
    pub secret: KeySecret,
    /// The credential is stored on the key (a phone, or a Windows whose service is older than version 6) and
    /// stays there until the user deletes it. Without the vault file it opens nothing.
    pub stored: bool,
}

/// What a key gave for one of the credentials asked for.
#[derive(Debug)]
pub struct Opened {
    /// Which one, by its place in the list.
    pub index: usize,
    /// What the key gave for its salt.
    pub secret: KeySecret,
}

/// The window Windows' own window appears in front of. The other systems don't look at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Window(pub Option<isize>);

/// What the user should do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// No key is there: put one in.
    PutIn,
    /// Several keys are in: touch the one to use.
    Choose,
    /// The key is working; nothing to do.
    Working,
    /// Touch the key so that it makes the credential.
    TouchToAdd,
    /// Touch the key so that it gives its secret. When opening, `Some` is the credential it holds.
    TouchForSecret(Option<usize>),
    /// Touch the key so that it signs.
    TouchToSign,
    /// Windows shows its own window: follow that.
    SystemWindow,
}

/// Why the PIN is asked for again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PinProblem {
    /// The key refused the last one.
    Wrong,
    /// It had fewer than this many characters. The key was not asked, so no try was lost.
    TooShort(usize),
    /// It had more than 63 bytes. The key was not asked, so no try was lost.
    TooLong,
}

/// A question for the key's PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinPrompt {
    /// What the key calls itself, so that the user knows whose PIN to type: at most 64 printable ASCII
    /// characters, whatever it said. `None` when it says nothing. It is the key's word and proves nothing.
    pub key: Option<String>,
    /// How many wrong PINs the key still takes before it locks itself.
    pub tries_left: u32,
    /// Why this is asked again; `None` the first time.
    pub problem: Option<PinProblem>,
}

/// What has become of a question for the PIN.
#[derive(Debug)]
pub enum PinAnswer {
    /// Nothing yet.
    Waiting,
    /// The PIN.
    Given(Pin),
    /// The user gave up: the operation ends with [`FidoError::Cancelled`].
    GivenUp,
}

/// The user's side of a conversation with a key. All of it is called on the thread that called
/// [`add`](crate::add), [`open`](crate::open) or [`sign`](crate::sign), which looks after the key while the
/// user types: when it is taken out, or nobody answers for two minutes, the operation ends. Never asked for
/// a PIN on Windows.
pub trait Conversation {
    /// Tells what to do now. Must return at once.
    fn show(&mut self, step: Step);

    /// Asks for the PIN. Must return at once; a question asked before is over.
    fn ask_pin(&mut self, prompt: PinPrompt);

    /// Waits for the answer to the last question, no longer than `wait`.
    fn pin_answer(&mut self, wait: Duration) -> PinAnswer;
}

/// What a key may call itself, in at most this many characters.
const MAX_KEY_NAME: usize = 64;

/// The name a key gives itself, made plain: printable ASCII, one space between words. The text is a
/// device's, which anybody can build.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "Windows' own window asks for the PIN")
)]
pub(crate) fn plain_name(said: &str) -> Option<String> {
    let mut plain = String::new();
    for character in said.chars() {
        if character.is_ascii_graphic() {
            plain.push(character);
        } else if !plain.is_empty() && !plain.ends_with(' ') {
            plain.push(' ');
        }
        if plain.len() == MAX_KEY_NAME {
            break;
        }
    }
    plain.truncate(plain.trim_end().len());
    (!plain.is_empty()).then_some(plain)
}

/// Refuses what no key could take, before one is asked.
pub(crate) fn check(
    application: &Application<'_>,
    credentials: &[Credential<'_>],
) -> Result<(), FidoError> {
    let name = |text: &str, max: usize| {
        !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
    };
    if !name(application.id, MAX_ID_BYTES) || !name(application.name, MAX_NAME_BYTES) {
        return Err(FidoError::InvalidRequest("the application's id or name"));
    }
    if credentials.len() > MAX_CREDENTIALS {
        return Err(FidoError::InvalidRequest("too many credentials"));
    }
    if credentials
        .iter()
        .any(|credential| !is_credential_id(credential.id))
    {
        return Err(FidoError::InvalidRequest("the length of a credential id"));
    }
    Ok(())
}

/// Whether `id` has a length a credential id can have.
pub(crate) fn is_credential_id(id: &[u8]) -> bool {
    (1..=MAX_CREDENTIAL_ID_BYTES).contains(&id.len())
}

/// The salt a key gets for the one that is kept: WebAuthn's `prf` extension, so that the secret is the one
/// every WebAuthn client would get.
pub(crate) fn prf_salt(salt: &[u8; SALT_LEN]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"WebAuthn PRF\0")
        .chain_update(salt)
        .finalize()
        .into()
}

/// `N` random bytes from the system.
pub(crate) fn random<const N: usize>() -> Result<[u8; N], FidoError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| FidoError::Random)?;
    Ok(bytes)
}

/// What is hashed in place of a browser's client data. It is the same every time: the signature that would
/// bind a challenge is not what proves the key here, its secret is, and that one is encrypted for a key
/// agreement of its own each time.
pub(crate) const CLIENT_DATA: &[u8] = br#"{"type":"asya-connect.secret","challenge":""}"#;

/// The user a credential is made for. The id is random each time: a credential stored on a key replaces the
/// one with the same application and user id.
pub(crate) const USER_NAME: &str = "Asya Connect";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_checked() {
        let good = Application {
            id: "example.org",
            name: "Example",
        };
        let salt = [0; 32];
        let id = [1; MAX_CREDENTIAL_ID_BYTES + 1];
        let credential = |len: usize| Credential {
            id: &id[..len],
            salt: &salt,
        };
        check(&good, &[credential(1), credential(1023)]).unwrap();
        for len in [0, 1024] {
            check(&good, &[credential(len)]).unwrap_err();
        }
        check(&good, &[credential(1); MAX_CREDENTIALS + 1]).unwrap_err();
        for id in ["", "a\nb", &"a".repeat(254)] {
            check(&Application { id, name: "x" }, &[]).unwrap_err();
        }
        for name in ["", "a\0", &"a".repeat(65)] {
            check(&Application { id: "x", name }, &[]).unwrap_err();
        }
    }

    #[test]
    fn a_keys_own_name_is_made_plain() {
        let plain = |said: &str| plain_name(said);
        assert_eq!(
            plain("Yubico YubiKey OTP+FIDO").as_deref(),
            Some("Yubico YubiKey OTP+FIDO")
        );
        assert_eq!(
            plain("\n a\u{202e}b\u{7}\u{7} \u{e9}c \0").as_deref(),
            Some("a b c")
        );
        assert_eq!(plain(&"x".repeat(5000)).unwrap().len(), MAX_KEY_NAME);
        for nothing in ["", "  \n", "\u{202e}\u{200b}"] {
            assert_eq!(plain(nothing), None);
        }
    }

    /// Computed with Python's `hashlib`: `sha256(b"WebAuthn PRF\0" + bytes(32))` and
    /// `sha256(b"WebAuthn PRF\0" + bytes(range(32)))`.
    #[test]
    fn the_salt_has_the_form_of_webauthn() {
        assert_eq!(hex(&prf_salt(&[0; 32])), PRF_ZERO);
        let counting: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(hex(&prf_salt(&counting)), PRF_COUNTING);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    const PRF_ZERO: &str = "4f24c9221e0ed3b764b4558a0d880ecea08117d62f2bdc13ae2c6c3ea662e3a1";
    const PRF_COUNTING: &str = "dc1f4f3b3d759586245d5de7e2e115d2a056a2df27109db7cef9b4b3a89bb106";
}
