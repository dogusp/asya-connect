//! A conversation with a security key, as the interface sees it: what the user should do, the question for
//! the key's PIN, and the outcome.
//!
//! The key is spoken to on a blocking thread that does nothing else ([`asya_connect_fido`]). What it
//! has to say comes as a [`KeyEvent`]. Everything ends the moment either side goes away or something
//! else ends it ([`Stop`]): a question waits for an answer, for its dialog to go, and for the stop.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use asya_connect_fido::{
    Application, Cancel, Conversation, Credential, FidoError, Pin, PinAnswer, PinProblem,
    PinPrompt, Step, Window,
};
use asya_connect_vault::{
    OldCopy, SECURITY_KEY_RP_ID, SecretString, SecurityKeyId, SecurityKeySecret, SecurityKeySlot,
};
use secrecy::ExposeSecret;
use tokio::sync::oneshot::{self, error::TryRecvError};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

use super::{Changed, OwnVaultError, OwnVaultOpened};

const APPLICATION: Application<'static> = Application {
    id: SECURITY_KEY_RP_ID,
    name: "Asya Connect",
};

/// What a security key made for the vault.
pub(super) struct Made {
    pub(super) credential_id: Vec<u8>,
    pub(super) salt: [u8; 32],
    pub(super) secret: SecurityKeySecret,
    /// The key keeps the credential until the user deletes it there.
    pub(super) stored: bool,
}

/// The security keys at this computer. The tests have some of their own.
pub(super) trait SecurityKeys: Send + Sync + 'static {
    fn is_present(&self) -> bool;

    fn add(
        &self,
        existing: &[Credential<'_>],
        window: Window,
        ask: &mut dyn Conversation,
        cancel: &Cancel,
    ) -> Result<Made, FidoError>;

    /// Which of `credentials` the key holds, by its place, and its answer.
    fn open(
        &self,
        credentials: &[Credential<'_>],
        window: Window,
        ask: &mut dyn Conversation,
        cancel: &Cancel,
    ) -> Result<(usize, SecurityKeySecret), FidoError>;
}

/// The real ones.
pub(super) struct PluggedIn;

impl SecurityKeys for PluggedIn {
    fn is_present(&self) -> bool {
        asya_connect_fido::key_present()
    }

    fn add(
        &self,
        existing: &[Credential<'_>],
        window: Window,
        ask: &mut dyn Conversation,
        cancel: &Cancel,
    ) -> Result<Made, FidoError> {
        let added = asya_connect_fido::add(&APPLICATION, existing, window, ask, cancel)?;
        Ok(Made {
            secret: SecurityKeySecret::copy_from(added.secret.expose()),
            credential_id: added.credential_id,
            salt: added.salt,
            stored: added.stored,
        })
    }

    fn open(
        &self,
        credentials: &[Credential<'_>],
        window: Window,
        ask: &mut dyn Conversation,
        cancel: &Cancel,
    ) -> Result<(usize, SecurityKeySecret), FidoError> {
        let opened = asya_connect_fido::open(&APPLICATION, credentials, window, ask, cancel)?;
        let secret = SecurityKeySecret::copy_from(opened.secret.expose());
        Ok((opened.index, secret))
    }
}

/// What the keys in `slots` are asked about.
pub(super) fn credentials(slots: &[SecurityKeySlot]) -> Vec<Credential<'_>> {
    slots
        .iter()
        .map(|slot| Credential {
            id: slot.credential_id(),
            salt: slot.salt(),
        })
        .collect()
}

/// Their names, for the user. Before the vault is open nobody vouches for them, so they are made plain.
pub(super) fn names(slots: &[SecurityKeySlot]) -> Arc<[String]> {
    slots
        .iter()
        .map(|slot| asya_connect_model::sanitize_line(slot.name()))
        .collect()
}

/// What the user should do now.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyStep {
    /// No security key is there: put one in.
    PutIn,
    /// Several are in: touch the one to use.
    Choose,
    /// The key is working; nothing to do.
    Working,
    /// Touch the key, so that it can be added.
    TouchToAdd,
    /// Touch the key, so that it gives what opens the vault.
    Touch {
        /// The name the user gave it; `None` when it is a new one or not known yet.
        key: Option<String>,
    },
    /// Windows shows its own window: follow that.
    SystemWindow,
}

impl fmt::Debug for KeyStep {
    /// Without the key's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PutIn => "PutIn",
            Self::Choose => "Choose",
            Self::Working => "Working",
            Self::TouchToAdd => "TouchToAdd",
            Self::Touch { .. } => "Touch",
            Self::SystemWindow => "SystemWindow",
        })
    }
}

/// Why the PIN is asked for again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PinTrouble {
    /// The key refused it.
    Wrong,
    /// It had fewer than this many characters. No try was lost.
    TooShort(usize),
    /// It was too long for any key. No try was lost.
    TooLong,
}

/// The key asks for its PIN. Dropped without an answer, it ends the conversation as Cancel does. The key waits
/// two minutes ([`SecurityKeyError::NoPinGiven`]).
#[derive(Debug)]
pub struct PinQuestion {
    /// What the key calls itself, as its maker named it, when it says so: a user with several knows by it
    /// whose PIN to type. At most 64 printable ASCII characters. Nobody vouches for it: show it as the
    /// key's own word.
    pub key: Option<String>,
    /// How many wrong PINs the key still takes before it locks itself.
    pub tries_left: u32,
    /// Why this is asked again; `None` the first time.
    pub trouble: Option<PinTrouble>,
    answer: oneshot::Sender<Pin>,
}

impl PinQuestion {
    /// Gives the PIN. `false` when nobody waits for it any more, as the conversation has ended; it is
    /// wiped then.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "the typed PIN goes with the question: the caller keeps no copy"
    )]
    pub fn answer(self, pin: SecretString) -> bool {
        let pin = Pin::new(Zeroizing::new(pin.expose_secret().to_owned()));
        self.answer.send(pin).is_ok()
    }

    /// Waits until nobody waits for the answer any more: the dialog goes then. Cancel safe.
    pub async fn over(&mut self) {
        self.answer.closed().await;
    }
}

/// What a conversation led to.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyDone {
    /// The key was added and saved: it opens the vault from now on.
    Added(Changed<SecurityKeyId>),
    /// The vault is open.
    Opened(Box<OwnVaultOpened>),
    /// The vault has the new password. The older versions beside it open with the old one.
    PasswordReset(Changed<Vec<OldCopy>>),
}

/// What comes from a conversation with a security key.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyEvent {
    /// What to do now.
    Step(KeyStep),
    /// The key's PIN is needed. Never on Windows, whose own window asks.
    Pin(PinQuestion),
    /// It is over. Nothing comes after this.
    Done(Result<KeyDone, OwnVaultError>),
}

/// A conversation with a security key. Dropping it cancels it.
#[derive(Debug)]
pub struct KeyConversation {
    pub(super) events: mpsc::UnboundedReceiver<KeyEvent>,
    pub(super) stop: Stop,
}

impl KeyConversation {
    /// What comes next; `None` after [`KeyEvent::Done`]. Cancel safe.
    pub async fn next(&mut self) -> Option<KeyEvent> {
        self.events.recv().await
    }

    /// Ends it: an open question is over at once, the key stops blinking within about a second, and then
    /// [`KeyEvent::Done`] comes with [`OwnVaultError::Cancelled`]. Nothing is half done: if the vault was
    /// being saved with the new key already, the key is added and `Done` says so.
    pub fn cancel(&self) {
        self.stop.stop(Why::Cancelled);
    }
}

impl Drop for KeyConversation {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Why a conversation was ended from outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Why {
    /// The user gave it up, or began something that takes its place.
    Cancelled,
    /// The vault was locked.
    Locked,
    /// Asya Connect is closing.
    Closed,
}

/// Ends a conversation from anywhere. Clones share one state; the first reason stays.
#[derive(Debug, Clone)]
pub(super) struct Stop {
    key: Cancel,
    why: Arc<watch::Sender<Option<Why>>>,
}

impl Stop {
    pub(super) fn new() -> Self {
        Self {
            key: Cancel::new(),
            why: Arc::new(watch::Sender::new(None)),
        }
    }

    pub(super) fn stop(&self, why: Why) {
        self.why.send_if_modified(|now| {
            let first = now.is_none();
            if first {
                *now = Some(why);
            }
            first
        });
        self.key.cancel();
    }

    /// The error it ends with, once it was stopped.
    pub(super) fn error(&self) -> Option<OwnVaultError> {
        let why = *self.why.borrow();
        why.map(|why| match why {
            Why::Cancelled => OwnVaultError::Cancelled,
            Why::Locked => OwnVaultError::Locked,
            Why::Closed => OwnVaultError::Closed,
        })
    }

    pub(super) fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.why, &other.why)
    }

    pub(super) fn cancel(&self) -> &Cancel {
        &self.key
    }
}

/// The side of the thread that speaks to the key.
pub(super) struct Asker {
    pub(super) events: mpsc::UnboundedSender<KeyEvent>,
    pub(super) stop: Stop,
    pub(super) names: Arc<[String]>,
    /// Where the answer to the question for the PIN comes.
    pub(super) answer: Option<oneshot::Receiver<Pin>>,
}

impl Conversation for Asker {
    fn show(&mut self, step: Step) {
        let step = match step {
            Step::PutIn => KeyStep::PutIn,
            Step::Choose => KeyStep::Choose,
            Step::TouchToAdd => KeyStep::TouchToAdd,
            Step::TouchForSecret(at) => KeyStep::Touch {
                key: at.and_then(|at| self.names.get(at).cloned()),
            },
            Step::SystemWindow => KeyStep::SystemWindow,
            _ => KeyStep::Working,
        };
        // Nobody listening has stopped it as well.
        let _ = self.events.send(KeyEvent::Step(step));
    }

    fn ask_pin(&mut self, prompt: PinPrompt) {
        let (answer, answered) = oneshot::channel();
        self.answer = Some(answered);
        let question = PinQuestion {
            key: prompt.key,
            tries_left: prompt.tries_left,
            trouble: prompt.problem.map(|problem| match problem {
                PinProblem::TooShort(least) => PinTrouble::TooShort(least),
                PinProblem::TooLong => PinTrouble::TooLong,
                _ => PinTrouble::Wrong,
            }),
            answer,
        };
        // Nobody listening drops the question, which gives it up.
        let _ = self.events.send(KeyEvent::Pin(question));
    }

    fn pin_answer(&mut self, wait: Duration) -> PinAnswer {
        let answer = match &mut self.answer {
            Some(answer) if self.stop.error().is_none() => answer.try_recv(),
            _ => Err(TryRecvError::Closed),
        };
        match answer {
            Err(TryRecvError::Empty) => {
                std::thread::sleep(wait);
                PinAnswer::Waiting
            }
            // The dialog goes at once.
            Err(TryRecvError::Closed) => {
                self.answer = None;
                PinAnswer::GivenUp
            }
            Ok(pin) => {
                self.answer = None;
                PinAnswer::Given(pin)
            }
        }
    }
}

/// What is wrong with a security key, or with how it was used.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SecurityKeyError {
    /// None was put in in time.
    #[error("no security key was found")]
    NotFound,
    /// It is not one that opens this vault.
    #[error("this is not a security key that opens this vault")]
    NotOfThisVault,
    /// It opens the vault already.
    #[error("this security key opens the vault already")]
    AddedAlready {
        /// The name the user gave it; `None` on Windows, which does not tell which one it is.
        name: Option<String>,
    },
    /// It cannot give a secret.
    #[error("this security key can't open a vault: it lacks hmac-secret or credProtect")]
    NotCapable,
    /// It has no PIN. One has to be set first.
    #[error("this security key has no PIN; set one first")]
    NoPin,
    /// It wants its PIN changed before anything else.
    #[error("the security key's PIN must be changed first")]
    PinMustChange,
    /// Three wrong PINs in a row.
    #[error("take the security key out and put it in again before the next try")]
    TakeOut,
    /// No tries are left: only a reset opens it, which erases it.
    #[error("the security key has locked itself; only a reset opens it, which erases it")]
    LockedItself,
    /// Nobody touched it in time.
    #[error("nobody touched the security key")]
    NotTouched,
    /// Nobody typed its PIN in time.
    #[error("the security key's PIN was not typed in time")]
    NoPinGiven,
    /// It was taken out in the middle.
    #[error("the security key was taken out")]
    TakenOut,
    /// The system does not let this user use it (on Linux, a missing udev rule).
    #[error("this computer doesn't let you use the security key")]
    NoAccess,
    /// Another program is using it.
    #[error("another program is using the security key")]
    InUse,
    /// The user refused on the key itself.
    #[error("refused on the security key")]
    Refused,
    /// It has no room for another credential.
    #[error("the security key has no room left")]
    Full,
    /// This system cannot do it: a Windows that is too old.
    #[error("this system can't open a vault with a security key")]
    Unsupported,
    /// The key or the system failed; in fixed words, without anything the key said.
    #[error("the security key could not be used: {detail}")]
    Failed {
        /// What happened.
        detail: String,
    },
}

impl fmt::Debug for SecurityKeyError {
    /// As it is shown, which is without the key's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecurityKeyError({self})")
    }
}

/// The error of a conversation that `stop` may have ended, about the keys called `names`.
pub(super) fn trouble(error: FidoError, stop: &Stop, names: &[String]) -> OwnVaultError {
    use SecurityKeyError as E;
    let error = match error {
        // A PIN that was not given, and Cancel in Windows' window, stop nothing from outside.
        FidoError::Cancelled => return stop.error().unwrap_or(OwnVaultError::Cancelled),
        FidoError::LeftBehind(error) => {
            return OwnVaultError::LeftOnKey(Box::new(trouble(*error, stop, names)));
        }
        FidoError::NoKey => E::NotFound,
        FidoError::NotThisKey => E::NotOfThisVault,
        FidoError::AlreadyAdded(at) => E::AddedAlready {
            name: at.and_then(|at| names.get(at).cloned()),
        },
        FidoError::NotCapable => E::NotCapable,
        FidoError::NoPin => E::NoPin,
        FidoError::PinMustChange => E::PinMustChange,
        FidoError::TakeOut => E::TakeOut,
        FidoError::Locked => E::LockedItself,
        FidoError::NotTouched => E::NotTouched,
        FidoError::NoPinGiven => E::NoPinGiven,
        FidoError::Removed => E::TakenOut,
        FidoError::NoAccess => E::NoAccess,
        FidoError::InUse => E::InUse,
        FidoError::Refused => E::Refused,
        FidoError::Full => E::Full,
        FidoError::Unsupported => E::Unsupported,
        error => E::Failed {
            detail: error.to_string(),
        },
    };
    OwnVaultError::SecurityKey(error)
}
