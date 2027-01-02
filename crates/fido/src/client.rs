//! The conversation with the keys that are plugged in: finding the one to use, its PIN, and the requests
//! that lead to a secret or a signature. Linux and macOS use it with their own way to a key ([`Keys`]), the
//! tests with a key in software.
//!
//! One thread does all of it. It never waits for long in one place, so a cancel, a key taken out and a
//! deadline are noticed wherever it is, while the user types the PIN too.

use std::thread;
use std::time::{Duration, Instant};

use crate::cancel::Cancel;
use crate::channel::{Channel, Device, DeviceError, Polled, SLICE, Trouble};
use crate::ctap::{self, Info, Permission, Retries, status};
use crate::error::FidoError;
use crate::pin::{Agreement, PinHash, Protocol, Token};
use crate::request::{
    self, Added, Application, Conversation, Credential, Opened, PinAnswer, PinProblem, PinPrompt,
    Step,
};
use crate::secret::{KeySecret, MAX_PIN_BYTES, Pin};
use crate::signature::{SkSignature, SshSign};

/// The keys of this computer, in the system's own way.
pub(crate) trait Keys {
    /// Where a key is plugged in, for as long as it is.
    type Place: PartialEq;
    type Device: Device;

    /// Every FIDO key that is plugged in now.
    fn list(&mut self) -> Result<Vec<Self::Place>, FidoError>;

    /// What it calls itself, as [`request::plain_name`] gives it.
    fn name(&self, place: &Self::Place) -> Option<String>;

    /// Opens one for ourselves alone.
    fn open(&mut self, place: &Self::Place) -> Result<Self::Device, OpenError>;
}

/// Why a key that is plugged in could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// It was taken out meanwhile.
    Gone,
    NoAccess,
    InUse,
    System(i32),
}

/// How long is waited for what.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timing {
    /// For a key to be put in, and for each touch.
    pub(crate) touch: Duration,
    /// For the user to type the PIN. The key is ours alone for that time, so it has an end.
    pub(crate) pin: Duration,
    /// For an answer that needs no touch. Deriving a PIN's token takes some keys a second.
    pub(crate) answer: Duration,
    /// Between two looks at which keys are plugged in.
    pub(crate) rescan: Duration,
    /// How long a key may be out of reach before that is the error: after it is put in, udev needs a moment
    /// to give the user the right to it, and another program may be reading what it can do.
    pub(crate) patience: Duration,
}

impl Timing {
    #[cfg_attr(windows, allow(dead_code, reason = "Windows' own service waits there"))]
    pub(crate) const USUAL: Self = Self {
        touch: Duration::from_secs(60),
        pin: Duration::from_secs(120),
        answer: Duration::from_secs(10),
        rescan: Duration::from_millis(300),
        patience: Duration::from_secs(3),
    };
}

/// [`crate::add`] with this system's keys.
pub(crate) fn add<K: Keys>(
    keys: K,
    timing: Timing,
    application: &Application<'_>,
    existing: &[Credential<'_>],
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Added, FidoError> {
    let salt = request::random()?;
    let mut key = choose(keys, Use::Secret, timing, ask, cancel)?;
    let (pin, held) = key.ask_pin(application, existing, ask)?;
    if held.is_some() {
        return Err(FidoError::AlreadyAdded(held));
    }

    let (_, token) = key.token(&pin, Permission::MakeCredential, application)?;
    ask.show(Step::TouchToAdd);
    let answer = key.touch(ctap::make_credential(application, &token)?)?;
    let credential_id = ctap::read_credential(&answer, application)?;

    // The touch has used up the token.
    let credential = Credential {
        id: &credential_id,
        salt: &salt,
    };
    let secret = key.secret(&pin, application, &credential, || {
        ask.show(Step::TouchForSecret(None));
    })?;
    Ok(Added {
        credential_id,
        salt,
        secret,
        // `rk` is not asked for.
        stored: false,
    })
}

/// [`crate::open`] with this system's keys.
pub(crate) fn open<K: Keys>(
    keys: K,
    timing: Timing,
    application: &Application<'_>,
    credentials: &[Credential<'_>],
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Opened, FidoError> {
    let mut key = choose(keys, Use::Secret, timing, ask, cancel)?;
    let (pin, held) = key.ask_pin(application, credentials, ask)?;
    let (index, credential) = held
        .and_then(|index| Some((index, credentials.get(index)?)))
        .ok_or(FidoError::NotThisKey)?;
    let secret = key.secret(&pin, application, credential, || {
        ask.show(Step::TouchForSecret(Some(index)));
    })?;
    Ok(Opened { index, secret })
}

/// [`crate::sign`] with this system's keys.
pub(crate) fn sign<K: Keys>(
    keys: K,
    timing: Timing,
    request: &SshSign<'_>,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<SkSignature, FidoError> {
    let verify_user = request.verify_user;
    let mut key = choose(keys, Use::Signature { verify_user }, timing, ask, cancel)?;
    let application = request.application();
    let credentials = [Credential {
        id: request.key_handle,
        // No secret is asked for.
        salt: &[0; request::SALT_LEN],
    }];
    let (held, token) = if verify_user || key.info.always_verifies {
        let (pin, held) = key.ask_pin(&application, &credentials, ask)?;
        let token = match held {
            Some(_) => Some(key.token(&pin, Permission::GetAssertion, &application)?.1),
            None => None,
        };
        (held, token)
    } else {
        ask.show(Step::Working);
        (key.find(&application, &credentials, None)?, None)
    };
    if held.is_none() {
        return Err(FidoError::NotThisKey);
    }
    let message = ctap::sign(request, token.as_ref())?;
    ask.show(Step::TouchToSign);
    let answer = key.touch(message)?;
    ctap::read_signature(&answer, request)
}

/// What a key is wanted for.
#[derive(Debug, Clone, Copy)]
enum Use {
    Secret,
    Signature { verify_user: bool },
}

impl Use {
    /// Why a key is of no use for it. `None`: it is.
    fn trouble(self, info: &Info) -> Option<FidoError> {
        let (can, missing, wants_pin) = match self {
            Self::Secret => (info.capable, FidoError::NotCapable, true),
            Self::Signature { verify_user } => {
                let wants_pin = verify_user || info.always_verifies;
                let can = info.ctap2 && (info.pin_usable || !wants_pin);
                (can, FidoError::CannotSign, wants_pin)
            }
        };
        if !can {
            Some(missing)
        } else if wants_pin && !info.pin_set {
            Some(FidoError::NoPin)
        } else if wants_pin && info.pin_must_change {
            Some(FidoError::PinMustChange)
        } else {
            None
        }
    }

    /// The error for a key that only speaks U2F.
    fn too_old(self) -> FidoError {
        match self {
            Self::Secret => FidoError::NotCapable,
            Self::Signature { .. } => FidoError::CannotSign,
        }
    }
}

/// The error for a key that was being talked to.
fn error_of(trouble: Trouble) -> FidoError {
    match trouble {
        Trouble::Device(DeviceError::Gone) => FidoError::Removed,
        Trouble::Device(DeviceError::System(code)) => FidoError::System(code),
        Trouble::Silent => FidoError::Misbehaves("it doesn't answer"),
        Trouble::Cancelled => FidoError::Cancelled,
        Trouble::Busy => FidoError::InUse,
        Trouble::Random => FidoError::Random,
        Trouble::Misbehaves(what) => FidoError::Misbehaves(what),
    }
}

/// One key that can do what is wanted, and the wait for it.
struct Key<'a, K: Keys> {
    keys: K,
    place: K::Place,
    channel: Channel<K::Device>,
    info: Info,
    protocol: Protocol,
    timing: Timing,
    cancel: &'a Cancel,
}

impl<K: Keys> Key<'_, K> {
    /// Sends a request that needs no touch.
    fn call(&mut self, request: Vec<u8>) -> Result<Vec<u8>, FidoError> {
        let deadline = Instant::now() + self.timing.answer;
        self.channel
            .ask(request, deadline, self.cancel)
            .map_err(error_of)
    }

    /// Sends a request that is answered after a touch.
    fn touch(&mut self, request: Vec<u8>) -> Result<Vec<u8>, FidoError> {
        let deadline = Instant::now() + self.timing.touch;
        self.channel
            .ask(request, deadline, self.cancel)
            .map_err(|trouble| match trouble {
                Trouble::Silent => FidoError::NotTouched,
                other => error_of(other),
            })
    }

    /// Asks for the PIN until the key takes it, and finds which of `credentials` the key holds. That needs
    /// the PIN: the credentials are made so that the key keeps quiet about them without it.
    fn ask_pin(
        &mut self,
        application: &Application<'_>,
        credentials: &[Credential<'_>],
        ask: &mut dyn Conversation,
    ) -> Result<(PinHash, Option<usize>), FidoError> {
        let mut problem = None;
        loop {
            let retries = Retries::read(&self.call(ctap::get_pin_retries(self.protocol))?)?;
            if retries.left == 0 {
                return Err(FidoError::Locked);
            }
            if retries.take_out {
                return Err(FidoError::TakeOut);
            }
            let pin = self.pin(retries.left, problem, ask)?;
            ask.show(Step::Working);
            let hash = PinHash::of(&pin);
            drop(pin);
            let Some((_, token)) = self.try_token(&hash, Permission::GetAssertion, application)?
            else {
                problem = Some(PinProblem::Wrong);
                continue;
            };
            let held = self.find(application, credentials, Some(&token))?;
            return Ok((hash, held));
        }
    }

    /// Asks the caller for a PIN that is as long as the key wants it, so that no try is lost on one that
    /// can't be right.
    fn pin(
        &mut self,
        tries_left: u32,
        mut problem: Option<PinProblem>,
        ask: &mut dyn Conversation,
    ) -> Result<Pin, FidoError> {
        loop {
            ask.ask_pin(PinPrompt {
                key: self.keys.name(&self.place),
                tries_left,
                problem,
            });
            let pin = self.pin_answer(ask)?;
            problem = Some(if pin.chars() < self.info.min_pin_chars {
                PinProblem::TooShort(self.info.min_pin_chars)
            } else if pin.as_bytes().len() > MAX_PIN_BYTES {
                PinProblem::TooLong
            } else {
                return Ok(pin);
            });
        }
    }

    /// Waits for the PIN, and looks after the key meanwhile.
    fn pin_answer(&mut self, ask: &mut dyn Conversation) -> Result<Pin, FidoError> {
        let deadline = Instant::now() + self.timing.pin;
        let mut next_look = Instant::now() + self.timing.rescan;
        loop {
            let answer = ask.pin_answer(SLICE);
            if self.cancel.is_cancelled() {
                return Err(FidoError::Cancelled);
            }
            match answer {
                PinAnswer::Given(pin) => return Ok(pin),
                PinAnswer::GivenUp => return Err(FidoError::Cancelled),
                PinAnswer::Waiting => {}
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(FidoError::NoPinGiven);
            }
            if now >= next_look {
                // A list that the system doesn't give says nothing about the key.
                let places = self.keys.list();
                if places.is_ok_and(|places| !places.contains(&self.place)) {
                    return Err(FidoError::Removed);
                }
                next_look = now + self.timing.rescan;
            }
        }
    }

    /// Gets a token for the PIN; `None` when the PIN is wrong. Each needs a key agreement of its own.
    fn try_token(
        &mut self,
        pin: &PinHash,
        permission: Permission,
        application: &Application<'_>,
    ) -> Result<Option<(Agreement, Token)>, FidoError> {
        let answer = self.call(ctap::get_key_agreement(self.protocol))?;
        let agreement = ctap::read_key_agreement(self.protocol, &answer)?;
        let permission = self.info.permissions.then_some(permission);
        let answer = self.call(ctap::get_token(&agreement, pin, permission, application)?)?;
        if ctap::split(&answer)?.0 == status::PIN_INVALID {
            return Ok(None);
        }
        let token = ctap::read_token(&agreement, &answer)?;
        Ok(Some((agreement, token)))
    }

    /// Another token for a PIN the key took before.
    fn token(
        &mut self,
        pin: &PinHash,
        permission: Permission,
        application: &Application<'_>,
    ) -> Result<(Agreement, Token), FidoError> {
        self.try_token(pin, permission, application)?
            .ok_or(FidoError::Misbehaves("it refuses the PIN it took"))
    }

    /// Which of `credentials` the key holds, without a touch.
    fn find(
        &mut self,
        application: &Application<'_>,
        credentials: &[Credential<'_>],
        token: Option<&Token>,
    ) -> Result<Option<usize>, FidoError> {
        for (index, credential) in credentials.iter().enumerate() {
            // Longer than what the key takes: another key made it.
            if self
                .info
                .max_credential_id
                .is_some_and(|max| credential.id.len() > max)
            {
                continue;
            }
            let request = ctap::probe(application, credential.id, token)?;
            if request.len() > self.info.max_message {
                continue;
            }
            if ctap::read_probe(&self.call(request)?)? {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    /// Gets the secret of a credential; `show` tells the user to touch the key.
    fn secret(
        &mut self,
        pin: &PinHash,
        application: &Application<'_>,
        credential: &Credential<'_>,
        show: impl FnOnce(),
    ) -> Result<KeySecret, FidoError> {
        let (agreement, token) = self.token(pin, Permission::GetAssertion, application)?;
        let salt = request::prf_salt(credential.salt);
        let request = ctap::get_secret(application, credential.id, &salt, &agreement, &token)?;
        show();
        let answer = self.touch(request)?;
        ctap::read_secret(&answer, application, credential.id, &agreement)
    }
}

/// A key that is plugged in, and what is known about it.
struct Found<P, D> {
    place: P,
    since: Instant,
    state: State<D>,
}

enum State<D> {
    Usable {
        channel: Channel<D>,
        info: Info,
        protocol: Protocol,
        /// A touch was asked for.
        asked: bool,
    },
    /// It can't be used, and that won't change while it is plugged in.
    Unusable(FidoError),
    /// It can't be reached now; it is tried again.
    OutOfReach(FidoError),
}

impl<D: Device> State<D> {
    /// Opens a key and asks what it can do.
    fn of<K: Keys<Device = D>>(
        keys: &mut K,
        place: &K::Place,
        wanted: Use,
        timing: &Timing,
        cancel: &Cancel,
    ) -> Self {
        let device = match keys.open(place) {
            Ok(device) => device,
            Err(OpenError::Gone) => return Self::OutOfReach(FidoError::Removed),
            Err(OpenError::NoAccess) => return Self::OutOfReach(FidoError::NoAccess),
            Err(OpenError::InUse) => return Self::OutOfReach(FidoError::InUse),
            Err(OpenError::System(code)) => return Self::OutOfReach(FidoError::System(code)),
        };
        let deadline = Instant::now() + timing.answer;
        let asked = Channel::open(device, deadline, cancel).and_then(|mut channel| {
            if !channel.speaks_ctap2() {
                return Ok((channel, None));
            }
            let answer = channel.ask(ctap::get_info(), deadline, cancel)?;
            Ok((channel, Some(answer)))
        });
        let (channel, info) = match asked {
            Ok((channel, Some(answer))) => match Info::read(&answer) {
                Ok(info) => (channel, info),
                Err(error) => return Self::Unusable(error),
            },
            Ok((_, None)) => return Self::Unusable(wanted.too_old()),
            Err(trouble @ (Trouble::Device(_) | Trouble::Cancelled | Trouble::Random)) => {
                return Self::OutOfReach(error_of(trouble));
            }
            // One that used up all its time is not asked again: it would hold up the others each time.
            Err(trouble) => return Self::Unusable(error_of(trouble)),
        };
        match wanted.trouble(&info) {
            Some(error) => Self::Unusable(error),
            None => Self::Usable {
                channel,
                // One that names only protocols we don't know is used without a PIN, if at all.
                protocol: info.protocol.unwrap_or(Protocol::One),
                info,
                asked: false,
            },
        }
    }

    fn is_usable(&self) -> bool {
        matches!(self, Self::Usable { .. })
    }

    /// Waits a moment for a touch, after asking for one. Gives whether the key was touched.
    fn is_touched(&mut self, wait: Duration) -> bool {
        let Self::Usable {
            channel,
            info,
            protocol,
            asked,
        } = self
        else {
            return false;
        };
        let polled = if *asked {
            channel.poll(wait)
        } else {
            *asked = true;
            let request = if info.selection {
                ctap::selection()
            } else {
                ctap::touch_only(*protocol)
            };
            channel.start(request).map(|()| Polled::Nothing)
        };
        let code = match polled {
            Ok(Polled::Answer(answer)) => ctap::split(&answer).map(|(code, _)| code),
            Ok(_) => return false,
            Err(Trouble::Device(DeviceError::Gone)) => {
                *self = Self::OutOfReach(FidoError::Removed);
                return false;
            }
            Err(trouble) => Err(error_of(trouble)),
        };
        match code {
            Ok(code) if ctap::is_touch(code) => return true,
            // The key's own wait for a touch is shorter than ours: it is asked again.
            Ok(
                status::USER_ACTION_TIMEOUT
                | status::ACTION_TIMEOUT
                | status::KEEPALIVE_CANCEL
                | status::CHANNEL_BUSY,
            ) => {
                *asked = false;
                thread::sleep(wait);
            }
            Ok(code) => *self = Self::Unusable(ctap::error_of(code)),
            Err(error) => *self = Self::Unusable(error),
        }
        false
    }
}

/// Finds the key to use: the only one that can be, or the one of several that the user touches. Waits for
/// one to be put in when there is none.
fn choose<'a, K: Keys>(
    mut keys: K,
    wanted: Use,
    timing: Timing,
    ask: &mut dyn Conversation,
    cancel: &'a Cancel,
) -> Result<Key<'a, K>, FidoError> {
    let deadline = Instant::now() + timing.touch;
    let mut found: Vec<Found<K::Place, K::Device>> = Vec::new();
    let mut next_look = Instant::now();
    let mut shown = None;
    let mut show = |step| {
        if shown != Some(step) {
            shown = Some(step);
            ask.show(step);
        }
    };
    let mut choosing = false;
    let chosen = loop {
        if cancel.is_cancelled() {
            break Err(FidoError::Cancelled);
        }
        if Instant::now() >= next_look {
            match look(&mut keys, &mut found, wanted, &timing, cancel) {
                Ok(()) => next_look = Instant::now() + timing.rescan,
                Err(error) => break Err(error),
            }
        }
        match found.iter().filter(|key| key.state.is_usable()).count() {
            0 => {
                choosing = false;
                if let Some(error) = found.iter().find_map(|key| trouble_of(key, &timing)) {
                    break Err(error);
                }
                show(Step::PutIn);
                thread::sleep(SLICE);
            }
            1 if !choosing => {
                if let Some(at) = found.iter().position(|key| key.state.is_usable()) {
                    break Ok(at);
                }
            }
            count => {
                choosing = true;
                show(Step::Choose);
                let wait = SLICE / u32::try_from(count).unwrap_or(u32::MAX);
                if let Some(at) = found.iter_mut().position(|key| key.state.is_touched(wait)) {
                    break Ok(at);
                }
            }
        }
        if Instant::now() >= deadline {
            break Err(if choosing {
                FidoError::NotTouched
            } else {
                FidoError::NoKey
            });
        }
    };
    let chosen = chosen.map(|at| found.swap_remove(at));
    // The others stop asking for a touch.
    for other in &mut found {
        if let State::Usable { channel, .. } = &mut other.state {
            channel.cancel();
        }
    }
    let Found { place, state, .. } = chosen?;
    match state {
        State::Usable {
            channel,
            info,
            protocol,
            ..
        } => Ok(Key {
            keys,
            place,
            channel,
            info,
            protocol,
            timing,
            cancel,
        }),
        State::Unusable(error) | State::OutOfReach(error) => Err(error),
    }
}

/// Brings `found` up to date with the keys that are plugged in.
fn look<K: Keys>(
    keys: &mut K,
    found: &mut Vec<Found<K::Place, K::Device>>,
    wanted: Use,
    timing: &Timing,
    cancel: &Cancel,
) -> Result<(), FidoError> {
    let places = keys.list()?;
    found.retain(|key| places.contains(&key.place));
    for place in places {
        match found.iter_mut().find(|key| key.place == place) {
            Some(key) => {
                if matches!(key.state, State::OutOfReach(_)) {
                    key.state = State::of(keys, &place, wanted, timing, cancel);
                }
            }
            None => found.push(Found {
                since: Instant::now(),
                state: State::of(keys, &place, wanted, timing, cancel),
                place,
            }),
        }
    }
    Ok(())
}

/// Why a key can't be used, once that is certain.
fn trouble_of<P, D>(key: &Found<P, D>, timing: &Timing) -> Option<FidoError> {
    match &key.state {
        State::Usable { .. } => None,
        State::Unusable(error) => Some(error.clone()),
        State::OutOfReach(error) => (key.since.elapsed() >= timing.patience).then(|| error.clone()),
    }
}

#[cfg(test)]
mod tests;
