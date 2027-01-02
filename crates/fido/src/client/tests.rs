//! Whole conversations with keys in software, good, old, troubled and hostile.

use std::cell::RefCell;
use std::rc::Rc;

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::signature::SkAlgorithm;
use crate::virtual_key::{Desk, Key, Touch};

const APP: Application<'static> = Application {
    id: "example.org",
    name: "Example",
};

/// Short waits, so that a test of one that ends doesn't take a minute.
const SHORT: Timing = Timing {
    touch: Duration::from_secs(1),
    pin: Duration::from_secs(1),
    answer: Duration::from_secs(5),
    rescan: Duration::from_millis(10),
    patience: Duration::from_millis(60),
};

/// A user who types these PINs, one after the other, and then gives up.
struct User {
    pins: Vec<&'static str>,
    steps: Vec<Step>,
    prompts: Vec<PinPrompt>,
    /// Pressed while the PIN is asked for.
    cancels: Option<Cancel>,
    /// Takes this key out while the PIN is asked for.
    takes_out: Option<Shared>,
    /// Never answers.
    silent: bool,
}

fn user(pins: &[&'static str]) -> User {
    User {
        pins: pins.iter().rev().copied().collect(),
        steps: Vec::new(),
        prompts: Vec::new(),
        cancels: None,
        takes_out: None,
        silent: false,
    }
}

impl Conversation for User {
    fn show(&mut self, step: Step) {
        self.steps.push(step);
    }

    fn ask_pin(&mut self, prompt: PinPrompt) {
        self.prompts.push(prompt);
        if let Some(cancel) = &self.cancels {
            cancel.cancel();
        }
        if let Some(key) = &self.takes_out {
            key.borrow_mut().plugged_in = false;
        }
    }

    fn pin_answer(&mut self, wait: Duration) -> PinAnswer {
        if self.silent || self.takes_out.is_some() {
            thread::sleep(wait.min(Duration::from_millis(5)));
            return PinAnswer::Waiting;
        }
        match self.pins.pop() {
            Some(pin) => PinAnswer::Given(Pin::new(Zeroizing::new(pin.to_owned()))),
            None => PinAnswer::GivenUp,
        }
    }
}

type Shared = Rc<RefCell<Key>>;

fn add_to(key: &Shared, user: &mut User, existing: &[Credential<'_>]) -> Result<Added, FidoError> {
    let desk = Desk::with(&[key]);
    add(desk, SHORT, &APP, existing, user, &Cancel::new())
}

fn open_desk(desk: Desk, user: &mut User, added: &[&Added]) -> Result<Opened, FidoError> {
    let credentials: Vec<_> = added.iter().copied().map(credential).collect();
    open(desk, SHORT, &APP, &credentials, user, &Cancel::new())
}

fn open_key(key: &Shared, user: &mut User, added: &[&Added]) -> Result<Opened, FidoError> {
    open_desk(Desk::with(&[key]), user, added)
}

fn credential(added: &Added) -> Credential<'_> {
    Credential {
        id: &added.credential_id,
        salt: &added.salt,
    }
}

/// A key with one credential, and the credential.
fn enrolled(key: Shared) -> (Shared, Added) {
    let added = add_to(&key, &mut user(&["2468"]), &[]).unwrap();
    key.borrow_mut().commands.clear();
    (key, added)
}

#[test]
fn a_key_gives_the_same_secret_again() {
    for (key, token_kind) in [(Key::new(), 9), (Key::old(), 5)] {
        let mut adding = user(&["2468"]);
        let added = add_to(&key, &mut adding, &[]).unwrap();
        assert_eq!(
            adding.steps,
            [Step::Working, Step::TouchToAdd, Step::TouchForSecret(None)]
        );
        assert_eq!(
            adding.prompts,
            [PinPrompt {
                key: None,
                tries_left: 8,
                problem: None
            }]
        );
        assert_eq!(key.borrow().touches, 2);
        assert_eq!(key.borrow().token_kind, token_kind);

        let mut opening = user(&["2468"]);
        let opened = open_key(&key, &mut opening, &[&added]).unwrap();
        assert_eq!(opened.index, 0);
        assert_eq!(opened.secret.expose(), added.secret.expose());
        assert_eq!(
            opening.steps,
            [Step::Working, Step::TouchForSecret(Some(0))]
        );
        assert_eq!(key.borrow().touches, 3);

        // Another credential, and the same one with another salt, give other secrets.
        let second = add_to(&key, &mut user(&["2468"]), &[]).unwrap();
        assert_ne!(second.secret.expose(), added.secret.expose());
        assert_ne!(second.salt, added.salt);
        let other = Credential {
            id: &added.credential_id,
            salt: &second.salt,
        };
        let desk = Desk::with(&[&key]);
        let mut again = user(&["2468"]);
        let opened = open(desk, SHORT, &APP, &[other], &mut again, &Cancel::new()).unwrap();
        assert_ne!(opened.secret.expose(), added.secret.expose());
    }
}

#[test]
fn the_right_one_of_several_credentials_is_found() {
    let (first, a) = enrolled(Key::new());
    let (second, b) = enrolled(Key::old());
    let opened = open_key(&second, &mut user(&["2468"]), &[&a, &b]).unwrap();
    assert_eq!(opened.index, 1);
    assert_eq!(opened.secret.expose(), b.secret.expose());
    let opened = open_key(&first, &mut user(&["2468"]), &[&a, &b]).unwrap();
    assert_eq!(opened.index, 0);

    let (third, c) = enrolled(Key::new());
    let result = open_key(&third, &mut user(&["2468"]), &[&a, &b]);
    assert_eq!(result.err(), Some(FidoError::NotThisKey));
    // It was not touched for nothing.
    assert_eq!(third.borrow().touches, 2);
    // The same key under another application's name is another one.
    let other = Application {
        id: "example.com",
        name: "Other",
    };
    let result = open(
        Desk::with(&[&third]),
        SHORT,
        &other,
        &[credential(&c)],
        &mut user(&["2468"]),
        &Cancel::new(),
    );
    assert_eq!(result.err(), Some(FidoError::NotThisKey));
    // A credential longer than the key takes is not even asked for.
    let long = Credential {
        id: &[1; 200],
        salt: &a.salt,
    };
    third.borrow_mut().commands.clear();
    let result = open(
        Desk::with(&[&third]),
        SHORT,
        &APP,
        &[long],
        &mut user(&["2468"]),
        &Cancel::new(),
    );
    assert_eq!(result.err(), Some(FidoError::NotThisKey));
    assert!(!third.borrow().commands.contains(&0x02));
}

#[test]
fn a_key_is_not_added_twice() {
    let (key, a) = enrolled(Key::new());
    let (_, b) = enrolled(Key::new());
    let existing = [credential(&b), credential(&a)];
    let result = add_to(&key, &mut user(&["2468"]), &existing);
    assert_eq!(result.err(), Some(FidoError::AlreadyAdded(Some(1))));
    assert_eq!(key.borrow().made(), 1);
    add_to(&key, &mut user(&["2468"]), &[credential(&b)]).unwrap();
}

#[test]
fn a_wrong_pin_is_asked_for_again() {
    let (key, added) = enrolled(Key::new());
    let mut user_ = user(&["1111", "12", "2468"]);
    open_key(&key, &mut user_, &[&added]).unwrap();
    assert_eq!(
        user_.prompts,
        [
            PinPrompt {
                key: None,
                tries_left: 8,
                problem: None
            },
            PinPrompt {
                key: None,
                tries_left: 7,
                problem: Some(PinProblem::Wrong)
            },
            // Too short to be one: no try is lost on it.
            PinPrompt {
                key: None,
                tries_left: 7,
                problem: Some(PinProblem::TooShort(4))
            },
        ]
    );
    assert_eq!(key.borrow().tries, 8);

    // A key that wants longer ones, and a PIN no key takes.
    key.borrow_mut().min_pin = Some(6);
    let long: &'static str = "0123456789012345678901234567890123456789012345678901234567890123";
    let mut user_ = user(&["24680", long]);
    let result = open_key(&key, &mut user_, &[&added]);
    assert_eq!(result.err(), Some(FidoError::Cancelled));
    let problems: Vec<_> = user_.prompts.iter().map(|prompt| prompt.problem).collect();
    assert_eq!(
        problems,
        [
            None,
            Some(PinProblem::TooShort(6)),
            Some(PinProblem::TooLong)
        ]
    );
    assert_eq!(key.borrow().tries, 8);
}

/// Nobody types for ever, and a key that is taken out takes its question with it.
#[test]
fn a_question_for_the_pin_has_an_end() {
    let (key, added) = enrolled(Key::new());
    key.borrow_mut().name = Some("A\u{202e} key\n");
    let mut silent = user(&["2468"]);
    silent.silent = true;
    let begun = Instant::now();
    let result = open_key(&key, &mut silent, &[&added]);
    assert_eq!(result.err(), Some(FidoError::NoPinGiven));
    assert!(begun.elapsed() >= SHORT.pin);
    assert_eq!(silent.prompts.len(), 1);
    assert_eq!(silent.prompts[0].key.as_deref(), Some("A key"));
    // No try was lost, and the key is free again.
    assert_eq!(key.borrow().tries, 8);
    open_key(&key, &mut user(&["2468"]), &[&added]).unwrap();

    let long = Timing {
        pin: Duration::from_secs(60),
        ..SHORT
    };
    let mut leaving = user(&["2468"]);
    leaving.takes_out = Some(Rc::clone(&key));
    let begun = Instant::now();
    let result = open(
        Desk::with(&[&key]),
        long,
        &APP,
        &[credential(&added)],
        &mut leaving,
        &Cancel::new(),
    );
    assert_eq!(result.err(), Some(FidoError::Removed));
    assert!(begun.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_key_locks_itself() {
    let (key, added) = enrolled(Key::new());
    let mut wrong = user(&["1111", "2222", "3333", "4444"]);
    let result = open_key(&key, &mut wrong, &[&added]);
    assert_eq!(result.err(), Some(FidoError::TakeOut));
    assert_eq!(wrong.prompts.len(), 3);
    // Before it was taken out, no PIN is asked for.
    let mut right = user(&["2468"]);
    let result = open_key(&key, &mut right, &[&added]);
    assert_eq!(result.err(), Some(FidoError::TakeOut));
    assert!(right.prompts.is_empty());

    for left in [5, 2] {
        assert_eq!(key.borrow().tries, left);
        key.borrow_mut().wrong_in_a_row = 0;
        let mut wrong = user(&["1111", "2222", "3333"]);
        let error = open_key(&key, &mut wrong, &[&added]).err();
        let expected = if left == 5 {
            FidoError::TakeOut
        } else {
            FidoError::Locked
        };
        assert_eq!(error, Some(expected));
    }
    key.borrow_mut().wrong_in_a_row = 0;
    let mut right = user(&["2468"]);
    let result = open_key(&key, &mut right, &[&added]);
    assert_eq!(result.err(), Some(FidoError::Locked));
    assert!(right.prompts.is_empty());
}

#[test]
fn keys_that_cannot_be_used() {
    let error = |change: fn(&mut Key)| {
        let key = Key::new();
        change(&mut key.borrow_mut());
        let mut user = user(&["2468"]);
        let error = add_to(&key, &mut user, &[]).err();
        assert!(user.prompts.is_empty());
        error
    };
    assert_eq!(error(|key| key.pin = None), Some(FidoError::NoPin));
    assert_eq!(
        error(|key| key.extensions = vec!["credProtect"]),
        Some(FidoError::NotCapable)
    );
    assert_eq!(
        error(|key| key.extensions = vec!["hmac-secret"]),
        Some(FidoError::NotCapable)
    );
    assert_eq!(
        error(|key| key.versions = vec!["U2F_V2"]),
        Some(FidoError::NotCapable)
    );
    assert_eq!(
        error(|key| key.protocols = vec![3]),
        Some(FidoError::NotCapable)
    );
    assert_eq!(
        error(|key| key.pin_must_change = true),
        Some(FidoError::PinMustChange)
    );
    assert_eq!(
        error(|key| key.barred = Some(OpenError::NoAccess)),
        Some(FidoError::NoAccess)
    );
    assert_eq!(
        error(|key| key.barred = Some(OpenError::InUse)),
        Some(FidoError::InUse)
    );
    assert_eq!(error(|key| key.plugged_in = false), Some(FidoError::NoKey));
}

#[test]
fn a_key_is_waited_for() {
    let (key, added) = enrolled(Key::new());
    key.borrow_mut().plugged_in = false;
    let mut desk = Desk::with(&[&key]);
    desk.at_look = Some((4, |keys| keys[0].borrow_mut().plugged_in = true));
    let mut user_ = user(&["2468"]);
    open_desk(desk, &mut user_, &[&added]).unwrap();
    assert_eq!(user_.steps[0], Step::PutIn);

    // udev gives the right to a new key a moment after it is there.
    key.borrow_mut().barred = Some(OpenError::NoAccess);
    let mut desk = Desk::with(&[&key]);
    desk.at_look = Some((2, |keys| keys[0].borrow_mut().barred = None));
    open_desk(desk, &mut user(&["2468"]), &[&added]).unwrap();

    // One that can't be used is no trouble while another can.
    let without = Key::new();
    without.borrow_mut().pin = None;
    let desk = Desk::with(&[&without, &key]);
    open_desk(desk, &mut user(&["2468"]), &[&added]).unwrap();
}

#[test]
fn one_of_several_keys_is_chosen_by_a_touch() {
    for wanted in [Key::new as fn() -> Shared, Key::old] {
        let (key, added) = enrolled(wanted());
        let (other, _) = enrolled(Key::new());
        let (third, _) = enrolled(Key::old());
        other.borrow_mut().touch = Touch::Never;
        third.borrow_mut().touch = Touch::Never;
        let mut user_ = user(&["2468"]);
        let desk = Desk::with(&[&other, &key, &third]);
        let opened = open_desk(desk, &mut user_, &[&added]).unwrap();
        assert_eq!(opened.secret.expose(), added.secret.expose());
        assert_eq!(
            user_.steps,
            [Step::Choose, Step::Working, Step::TouchForSecret(Some(0))]
        );
        // The others stopped asking, and got no PIN.
        for other in [&other, &third] {
            assert_eq!(other.borrow().cancels, 1);
            assert!(!other.borrow().commands.contains(&0x06));
        }
    }
}

#[test]
fn nobody_chooses() {
    let (first, added) = enrolled(Key::new());
    let (second, _) = enrolled(Key::old());
    for (touch, error) in [
        (Touch::Never, FidoError::NotTouched),
        // They give up sooner than we do, and are asked again.
        (
            Touch::Answer(status::USER_ACTION_TIMEOUT),
            FidoError::NotTouched,
        ),
        (Touch::Answer(status::OPERATION_DENIED), FidoError::Refused),
    ] {
        first.borrow_mut().touch = touch;
        second.borrow_mut().touch = touch;
        let desk = Desk::with(&[&first, &second]);
        let result = open_desk(desk, &mut user(&["2468"]), &[&added]);
        assert_eq!(result.err(), Some(error));
    }
}

#[test]
fn troubles_at_the_touch() {
    let (key, added) = enrolled(Key::new());
    for (touch, error) in [
        (Touch::Never, FidoError::NotTouched),
        (
            Touch::Answer(status::USER_ACTION_TIMEOUT),
            FidoError::NotTouched,
        ),
        (Touch::Answer(status::ACTION_TIMEOUT), FidoError::NotTouched),
        (Touch::Answer(status::OPERATION_DENIED), FidoError::Refused),
        (Touch::Answer(status::KEY_STORE_FULL), FidoError::Full),
        (Touch::Answer(0x7f), FidoError::Misbehaves("its status")),
    ] {
        key.borrow_mut().touch = touch;
        let opened = open_key(&key, &mut user(&["2468"]), &[&added]);
        assert_eq!(opened.err(), Some(error.clone()), "{touch:?}");
        let added = add_to(&key, &mut user(&["2468"]), &[]);
        assert_eq!(added.err(), Some(error), "{touch:?}");
    }
    // The one that was never touched was told to stop.
    assert_eq!(key.borrow().cancels, 2);
}

#[test]
fn a_key_pulled_out_at_any_report() {
    let (key, added) = enrolled(Key::new());
    let mut whole = 0;
    for left in 0..200 {
        {
            let mut key = key.borrow_mut();
            key.plugged_in = true;
            key.leaves_after = Some(left);
        }
        match open_key(&key, &mut user(&["2468"]), &[&added]) {
            Ok(opened) => {
                assert_eq!(opened.secret.expose(), added.secret.expose());
                whole = left;
                break;
            }
            // Before it is known what it can do, it is waited for again.
            Err(FidoError::Removed | FidoError::NoKey) => {}
            Err(error) => panic!("{left}: {error:?}"),
        }
    }
    assert!(whole > 10);
}

#[test]
fn a_cancel_ends_everything() {
    let (key, added) = enrolled(Key::new());
    let long = Timing {
        touch: Duration::from_secs(60),
        ..SHORT
    };
    let credentials = [credential(&added)];
    let run = |desk: Desk, user: &mut User, cancel: &Cancel| {
        let begun = Instant::now();
        let result = open(desk, long, &APP, &credentials, user, cancel);
        assert!(begun.elapsed() < Duration::from_secs(10));
        assert_eq!(result.err(), Some(FidoError::Cancelled));
    };
    let later = || {
        let cancel = Cancel::new();
        let other = cancel.clone();
        let waiting = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            other.cancel();
        });
        (cancel, waiting)
    };

    // While there is no key, while one is chosen, and while a touch is waited for.
    let (cancel, waiting) = later();
    run(Desk::with(&[]), &mut user(&[]), &cancel);
    waiting.join().unwrap();
    key.borrow_mut().touch = Touch::Never;
    let (cancel, waiting) = later();
    let (second, _) = enrolled(Key::new());
    second.borrow_mut().touch = Touch::Never;
    run(Desk::with(&[&key, &second]), &mut user(&[]), &cancel);
    waiting.join().unwrap();
    assert_eq!((key.borrow().cancels, second.borrow().cancels), (1, 1));
    let (cancel, waiting) = later();
    run(Desk::with(&[&key]), &mut user(&["2468"]), &cancel);
    waiting.join().unwrap();
    assert_eq!(key.borrow().cancels, 2);

    // Before it begins, and while the PIN is typed: the PIN is not used.
    let cancelled = Cancel::new();
    cancelled.cancel();
    run(Desk::with(&[&key]), &mut user(&["2468"]), &cancelled);
    let cancel = Cancel::new();
    let mut typing = user(&["1111"]);
    typing.cancels = Some(cancel.clone());
    run(Desk::with(&[&key]), &mut typing, &cancel);
    assert_eq!(key.borrow().tries, 8);
}

/// The next conversation works after one that was cancelled.
#[test]
fn a_key_can_be_asked_again_after_a_cancel() {
    let (key, added) = enrolled(Key::new());
    key.borrow_mut().touch = Touch::Never;
    let result = open_key(&key, &mut user(&["2468"]), &[&added]);
    assert_eq!(result.err(), Some(FidoError::NotTouched));
    key.borrow_mut().touch = Touch::After(0);
    open_key(&key, &mut user(&["2468"]), &[&added]).unwrap();
}

/// A key that leaves out a protection that it says it has is not taken.
#[test]
fn a_key_that_does_not_protect_is_refused() {
    let key = Key::new();
    key.borrow_mut().tamper = Some(Box::new(|command, _, mut answer| {
        // "credProtect" and its level, which becomes the weakest.
        if command == 0x01
            && let Some(at) = answer.windows(12).position(|w| w == b"credProtect\x03")
        {
            answer[at + 11] = 1;
        }
        answer
    }));
    let result = add_to(&key, &mut user(&["2468"]), &[]);
    assert_eq!(result.err(), Some(FidoError::NotCapable));
}

/// A key with an SSH key on it, and what the SSH key's file says.
struct WithSsh {
    key: Shared,
    handle: Vec<u8>,
    public: VerifyingKey,
    verifies: bool,
}

const MESSAGE: &[u8] = b"a request to sign in";

fn with_ssh(key: Shared, verifies: bool) -> WithSsh {
    let (handle, public) = key.borrow_mut().hold_ssh_key("ssh:", verifies);
    WithSsh {
        key,
        handle,
        public,
        verifies,
    }
}

impl WithSsh {
    fn sign_at(&self, desk: Desk, user: &mut User) -> Result<SkSignature, FidoError> {
        let request = SshSign {
            application: "ssh:",
            key_handle: &self.handle,
            message: MESSAGE,
            verify_user: self.verifies,
            algorithm: SkAlgorithm::EcdsaP256,
        };
        sign(desk, SHORT, &request, user, &Cancel::new())
    }

    fn sign(&self, user: &mut User) -> Result<SkSignature, FidoError> {
        self.sign_at(Desk::with(&[&self.key]), user)
    }

    /// Checks it as an SSH server does (`PROTOCOL.u2f`).
    fn holds(&self, signed: &SkSignature) -> bool {
        let mut data = Sha256::digest("ssh:").to_vec();
        data.push(signed.flags);
        data.extend(signed.counter.to_be_bytes());
        data.extend(Sha256::digest(MESSAGE));
        let signature = Signature::from_der(&signed.signature).unwrap();
        self.public.verify(&data, &signature).is_ok()
    }
}

#[test]
fn an_ssh_key_signs_with_a_touch_alone() {
    for key in [Key::new(), Key::old()] {
        // What the vault needs is not needed here.
        key.borrow_mut().extensions.clear();
        for pin in [Some("2468"), None] {
            key.borrow_mut().pin = pin;
            let ssh = with_ssh(Rc::clone(&key), false);
            key.borrow_mut().commands.clear();
            key.borrow_mut().touches = 0;
            let mut user = user(&[]);
            let signed = ssh.sign(&mut user).unwrap();
            assert!(ssh.holds(&signed));
            assert_eq!((signed.flags, signed.counter), (1, 9));
            assert_eq!(user.steps, [Step::Working, Step::TouchToSign]);
            assert!(user.prompts.is_empty());
            assert_eq!(key.borrow().touches, 1);
            // What it can do, whether it has the key, and the signature: no PIN, no token.
            assert_eq!(key.borrow().commands, [0x04, 0x02, 0x02]);
        }
    }
}

#[test]
fn the_pin_is_asked_for_where_the_ssh_key_wants_it() {
    for key in [Key::new(), Key::old()] {
        let ssh = with_ssh(key, true);
        let mut user = user(&["1357", "2468"]);
        let signed = ssh.sign(&mut user).unwrap();
        assert!(ssh.holds(&signed));
        assert_eq!(signed.flags, 5);
        assert_eq!(user.prompts.len(), 2);
        assert_eq!(user.prompts[1].problem, Some(PinProblem::Wrong));
        assert_eq!(user.steps.last(), Some(&Step::TouchToSign));
    }
    // And where the security key always does.
    let key = Key::new();
    key.borrow_mut().options.push(("alwaysUv", true));
    let ssh = with_ssh(key, false);
    let signed = ssh.sign(&mut user(&["2468"])).unwrap();
    assert!(ssh.holds(&signed));
    assert_eq!(signed.flags, 5);
}

#[test]
fn a_key_that_cannot_sign_is_told_apart() {
    type Change = fn(&mut Key);
    let cases: [(bool, Change, FidoError); 5] = [
        (true, |key| key.pin = None, FidoError::NoPin),
        (
            true,
            |key| key.pin_must_change = true,
            FidoError::PinMustChange,
        ),
        (
            true,
            |key| key.options.push(("noMcGaPermissionsWithClientPin", true)),
            FidoError::CannotSign,
        ),
        (
            false,
            |key| key.versions = vec!["U2F_V2"],
            FidoError::CannotSign,
        ),
        (
            false,
            |key| key.touch = Touch::Answer(status::OPERATION_DENIED),
            FidoError::Refused,
        ),
    ];
    for (verifies, change, error) in cases {
        let ssh = with_ssh(Key::new(), verifies);
        change(&mut ssh.key.borrow_mut());
        assert_eq!(ssh.sign(&mut user(&["2468"])), Err(error));
    }
}

#[test]
fn another_key_is_not_touched_for_nothing() {
    let other = Key::new();
    for verifies in [false, true] {
        let ssh = with_ssh(Key::new(), verifies);
        let signed = ssh.sign_at(Desk::with(&[&other]), &mut user(&["2468"]));
        assert_eq!(signed, Err(FidoError::NotThisKey));
    }
    assert_eq!(other.borrow().touches, 0);

    // A handle longer than it takes can't be its own, and is not sent.
    let mut ssh = with_ssh(Rc::clone(&other), false);
    ssh.handle = vec![1; 200];
    assert_eq!(ssh.sign(&mut user(&[])), Err(FidoError::NotThisKey));
}

/// The vault's credential stays hidden from whoever has the key and not its PIN, and is no SSH key.
#[test]
fn the_vaults_credential_signs_nothing_without_the_pin() {
    let (key, added) = enrolled(Key::new());
    let request = SshSign {
        application: APP.id,
        key_handle: &added.credential_id,
        message: MESSAGE,
        verify_user: false,
        algorithm: SkAlgorithm::EcdsaP256,
    };
    let signed = sign(
        Desk::with(&[&key]),
        SHORT,
        &request,
        &mut user(&[]),
        &Cancel::new(),
    );
    assert_eq!(signed, Err(FidoError::NotThisKey));
}

#[test]
fn a_cancel_ends_the_wait_for_a_signature() {
    let ssh = with_ssh(Key::new(), false);
    ssh.key.borrow_mut().touch = Touch::Never;
    let cancel = Cancel::new();
    cancel.cancel();
    let request = SshSign {
        application: "ssh:",
        key_handle: &ssh.handle,
        message: MESSAGE,
        verify_user: false,
        algorithm: SkAlgorithm::EcdsaP256,
    };
    let desk = || Desk::with(&[&ssh.key]);
    let signed = sign(desk(), SHORT, &request, &mut user(&[]), &cancel);
    assert_eq!(signed, Err(FidoError::Cancelled));
    assert_eq!(ssh.sign(&mut user(&[])), Err(FidoError::NotTouched));
}

proptest! {
    /// Whatever a key answers, signing ends, and what is given has the form of a signature.
    #[test]
    fn a_hostile_key_signs_nothing_of_another_form(
        answers in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..300), 1..6,
        ),
    ) {
        let ssh = with_ssh(Key::new(), false);
        let mut answers = answers.into_iter().cycle();
        ssh.key.borrow_mut().tamper = Some(Box::new(move |command, _, answer| {
            if command == 0x04 { answer } else { answers.next().unwrap_or_default() }
        }));
        prop_assert!(ssh.sign(&mut user(&[])).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Any change to any of a key's answers ends in an error or in some secret, in the time there is, and
    /// without a panic.
    #[test]
    fn changed_answers(
        command in prop::sample::select(vec![0x01u8, 0x02, 0x04, 0x06]),
        nth in 0u32..4,
        at in any::<prop::sample::Index>(),
        change in prop_oneof![
            (1u8..=255).prop_map(Some),
            Just(None),
        ],
    ) {
        let key = Key::new();
        key.borrow_mut().touch = Touch::After(0);
        key.borrow_mut().tamper = Some(Box::new(move |got, before, mut answer| {
            if got == command && before == nth && !answer.is_empty() {
                let at = at.index(answer.len());
                match change {
                    Some(bits) => answer[at] ^= bits,
                    None => answer.truncate(at),
                }
            }
            answer
        }));
        let begun = Instant::now();
        let _ = add_to(&key, &mut user(&["2468"]), &[]);
        prop_assert!(begun.elapsed() < Duration::from_secs(10));
    }

    /// Answers that are not from a key at all.
    #[test]
    fn random_answers(answers in proptest::collection::vec(
        proptest::collection::vec(any::<u8>(), 0..300), 1..6,
    )) {
        let key = Key::new();
        let mut answers = answers.into_iter().cycle();
        key.borrow_mut().tamper = Some(Box::new(move |command, _, answer| {
            if command == 0x04 { answer } else { answers.next().unwrap_or_default() }
        }));
        let result = add_to(&key, &mut user(&["2468", "2468"]), &[]);
        prop_assert!(result.is_err());
    }
}
