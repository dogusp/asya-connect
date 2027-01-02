//! In which order a connection signs in (docs/SSH.md 5.2): a state machine without a clock, a channel or a
//! secret. It says what is tried next, by what the server made of the last try.
//!
//! 1. `none` first, which tells what the server takes.
//! 2. What the connection names, and nothing else. A refused key does not end in a question for a password:
//!    whoever runs the server would get what the user types into a question they did not expect. Quick connect
//!    does ask then, as nothing was saved and `ssh` asks too.
//! 3. After a **partial success** (RFC 4252 section 5.1) the list starts again with what the server takes
//!    now. What succeeded is not used again, and passwords and codes come from the user.
//!
//! It always ends: after [`MAX_STEPS`] steps, [`MAX_TYPED`] refused answers of the user or [`MAX_KEYS`] keys,
//! whatever a server says.
//!
//! **Whether the server asked** for what the connection names is watched, too. One that lets the user in
//! without it can go on with a made-up "Passphrase for key:" in the terminal, where the user takes it for
//! ours (CVE-2021-36367). So the end says what was never asked for, and the header shows it.

use asya_connect_credentials::SigningKey;
use asya_connect_ssh_wire::{MethodSet, RsaBest, Tried};

use super::types::Named;

/// The most steps of one sign-in, the first `none` counted.
pub(crate) const MAX_STEPS: u32 = 24;
/// How often an answer the user typed may be refused (`NumberOfPasswordPrompts`).
pub(crate) const MAX_TYPED: u32 = 3;
/// The most keys that are offered.
pub(crate) const MAX_KEYS: usize = 16;

/// A key, as far as the order goes.
pub(crate) trait Offered {
    /// Whether it is an RSA key, for which the server is asked what it takes.
    fn is_rsa(&self) -> bool;
    /// The algorithms it can be offered with to such a server, the best first.
    fn algorithms(&self, best: RsaBest) -> Vec<&'static str>;
}

impl Offered for SigningKey {
    fn is_rsa(&self) -> bool {
        self.public().algorithm() == "ssh-rsa"
    }

    fn algorithms(&self, best: RsaBest) -> Vec<&'static str> {
        SigningKey::algorithms(self, best)
    }
}

/// What is there to sign in with.
#[derive(Debug)]
pub(crate) struct Means<K> {
    /// The keys, in order.
    pub(crate) keys: Vec<K>,
    /// A password is stored.
    pub(crate) password: bool,
    /// The user may be asked, after the keys.
    pub(crate) ask: bool,
    /// What the connection names, if it names anything.
    pub(crate) named: Option<Named>,
}

/// A way to sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    /// Method `none`.
    Nothing,
    /// The key with this place in [`Means::keys`].
    Key { key: usize, algorithm: &'static str },
    /// The stored password, as a password.
    StoredPassword,
    /// The password that the user types now.
    TypedPassword { again: bool },
    /// The server's questions. The first that asks for one hidden thing gets the stored password, if `stored`
    /// says so; all others go to the user.
    Questions { stored: bool, again: bool },
}

/// What to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
    /// Try this, and tell what came of it.
    Try(Way),
    /// Ask the server which RSA signatures it takes, and tell ([`Plan::rsa`]).
    AskRsaHash,
    /// Signed in.
    SignedIn {
        /// What the connection names and was never asked for.
        without: Option<Named>,
        /// The server asked for nothing at all.
        for_nothing: bool,
    },
    /// Not signed in, and nothing is left to try.
    Refused(Refusal),
}

/// Why nobody is signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// What was tried was refused.
    Refused { left: MethodSet },
    /// The server takes nothing of what there is.
    OtherMethod { left: MethodSet },
    /// There are only RSA keys, and the server takes them only with SHA-1.
    OnlyOlderRsa,
    /// There was no key to offer.
    NoKey,
    /// The server did not answer. Nothing else can be tried after it.
    NoAnswer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyState {
    Waiting,
    /// Refused, or nobody could sign with it.
    Refused,
    /// It was accepted, and is not used again.
    Used,
}

/// The order of one sign-in.
#[derive(Debug)]
pub(crate) struct Plan<K> {
    means: Means<K>,
    states: Vec<KeyState>,
    /// The key that is offered, and with which of its algorithms.
    offering: Option<(usize, usize)>,
    rsa: Option<RsaBest>,
    left: MethodSet,
    password_used: bool,
    ask: bool,
    /// Questions led to nothing but a refusal, so the server is asked for a password.
    no_questions: bool,
    typed: u32,
    steps: u32,
    running: Option<Way>,
    /// Something was tried since the start, or since the last partial success.
    tried: bool,
    older_rsa: bool,
    /// The server asked for something, and it was right.
    proved: bool,
}

impl<K: Offered> Plan<K> {
    pub(crate) fn new(mut means: Means<K>) -> Self {
        means.keys.truncate(MAX_KEYS);
        Self {
            states: vec![KeyState::Waiting; means.keys.len()],
            offering: None,
            rsa: None,
            left: MethodSet::EMPTY,
            password_used: false,
            ask: means.ask,
            no_questions: false,
            typed: 0,
            steps: 0,
            running: None,
            tried: false,
            older_rsa: false,
            proved: false,
            means,
        }
    }

    /// The key with this place.
    pub(crate) fn key(&self, key: usize) -> Option<&K> {
        self.means.keys.get(key)
    }

    /// The first step.
    pub(crate) fn start(&mut self) -> Next {
        self.try_it(Way::Nothing)
    }

    /// What the server takes of RSA, after [`Next::AskRsaHash`].
    pub(crate) fn rsa(&mut self, best: RsaBest) -> Next {
        self.rsa = Some(best);
        self.choose()
    }

    /// What the server made of the last try. `asked`: it wanted a signature of the key, or an answer to a
    /// question. For a password it is always so.
    pub(crate) fn next(&mut self, got: Tried, asked: bool) -> Next {
        let way = self.running.take();
        let asked = match way {
            Some(Way::StoredPassword | Way::TypedPassword { .. }) => true,
            Some(Way::Key { .. } | Way::Questions { .. }) => asked,
            Some(Way::Nothing) | None => false,
        };
        match got {
            Tried::NoAnswer => Next::Refused(Refusal::NoAnswer),
            Tried::SignedIn => {
                self.proved |= asked;
                Next::SignedIn {
                    without: self.means.named.filter(|_| !self.proved),
                    for_nothing: !self.proved,
                }
            }
            Tried::Refused {
                partial: true,
                left,
            } if way != Some(Way::Nothing) => {
                self.proved |= asked;
                self.left = left;
                self.start_again(way);
                self.choose()
            }
            Tried::Refused { left, .. } => {
                self.left = left;
                self.refused(way, asked);
                self.choose()
            }
        }
    }

    /// Something was right, and more is needed.
    fn start_again(&mut self, way: Option<Way>) {
        for state in &mut self.states {
            if *state == KeyState::Refused {
                *state = KeyState::Waiting;
            }
        }
        if let Some(Way::Key { key, .. }) = way
            && let Some(state) = self.states.get_mut(key)
        {
            *state = KeyState::Used;
        }
        self.offering = None;
        self.password_used = true;
        self.ask = true;
        self.no_questions = false;
        self.typed = 0;
        self.tried = false;
    }

    fn refused(&mut self, way: Option<Way>, asked: bool) {
        match way {
            Some(Way::Key { key, .. }) => {
                let more = self.offering.and_then(|(offered, algorithm)| {
                    let algorithms = self.algorithms(key)?;
                    // With a signature it was the key that was refused, and not the algorithm.
                    (offered == key && !asked && algorithm + 1 < algorithms.len())
                        .then_some((key, algorithm + 1))
                });
                self.offering = more;
                if more.is_none()
                    && let Some(state) = self.states.get_mut(key)
                {
                    *state = KeyState::Refused;
                }
            }
            Some(Way::TypedPassword { .. }) => self.typed += 1,
            Some(Way::Questions { .. }) if asked => self.typed += 1,
            Some(Way::Questions { .. }) => self.no_questions = true,
            Some(Way::Nothing | Way::StoredPassword) | None => {}
        }
    }

    fn algorithms(&self, key: usize) -> Option<Vec<&'static str>> {
        let key = self.means.keys.get(key)?;
        Some(key.algorithms(self.rsa.unwrap_or(RsaBest::Unknown)))
    }

    fn try_it(&mut self, way: Way) -> Next {
        if self.steps >= MAX_STEPS {
            return Next::Refused(Refusal::Refused { left: self.left });
        }
        self.steps += 1;
        self.tried |= way != Way::Nothing;
        self.running = Some(way);
        Next::Try(way)
    }

    fn choose(&mut self) -> Next {
        if self.left.contains(MethodSet::PUBLIC_KEY)
            && let Some(next) = self.next_key()
        {
            return next;
        }
        let password = self.left.contains(MethodSet::PASSWORD);
        let questions = self.left.contains(MethodSet::KEYBOARD_INTERACTIVE) && !self.no_questions;
        if self.means.password && !self.password_used && (password || questions) {
            self.password_used = true;
            return self.try_it(if password {
                Way::StoredPassword
            } else {
                Way::Questions {
                    stored: true,
                    again: false,
                }
            });
        }
        if self.ask && self.typed < MAX_TYPED && (password || questions) {
            let again = self.typed > 0;
            return self.try_it(if questions {
                Way::Questions {
                    stored: false,
                    again,
                }
            } else {
                Way::TypedPassword { again }
            });
        }
        let left = self.left;
        Next::Refused(if self.tried {
            Refusal::Refused { left }
        } else if self.older_rsa {
            Refusal::OnlyOlderRsa
        } else if left.contains(MethodSet::PUBLIC_KEY)
            && self.means.keys.is_empty()
            && !self.means.password
            && !self.ask
        {
            Refusal::NoKey
        } else {
            Refusal::OtherMethod { left }
        })
    }

    /// The next key with an algorithm that the server may take.
    fn next_key(&mut self) -> Option<Next> {
        loop {
            let (key, algorithm) = match self.offering {
                Some(offering) => offering,
                None => {
                    let waiting = self
                        .states
                        .iter()
                        .position(|state| *state == KeyState::Waiting)?;
                    (waiting, 0)
                }
            };
            self.offering = Some((key, algorithm));
            if self.rsa.is_none() && self.means.keys.get(key).is_some_and(Offered::is_rsa) {
                return Some(Next::AskRsaHash);
            }
            if let Some(algorithm) = self.algorithms(key)?.get(algorithm).copied() {
                return Some(self.try_it(Way::Key { key, algorithm }));
            }
            self.older_rsa |= self.rsa == Some(RsaBest::Sha1Only);
            self.offering = None;
            *self.states.get_mut(key)? = KeyState::Refused;
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const KEY: MethodSet = MethodSet::PUBLIC_KEY;
    const PASSWORD: MethodSet = MethodSet::PASSWORD;
    const QUESTIONS: MethodSet = MethodSet::KEYBOARD_INTERACTIVE;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fake {
        Ed25519,
        Rsa,
    }

    impl Offered for Fake {
        fn is_rsa(&self) -> bool {
            *self == Self::Rsa
        }

        fn algorithms(&self, best: RsaBest) -> Vec<&'static str> {
            match (self, best) {
                (Self::Ed25519, _) => vec!["ssh-ed25519"],
                (Self::Rsa, RsaBest::Unknown) => vec!["rsa-sha2-512", "rsa-sha2-256"],
                (Self::Rsa, RsaBest::Sha512) => vec!["rsa-sha2-512"],
                (Self::Rsa, RsaBest::Sha256) => vec!["rsa-sha2-256"],
                (Self::Rsa, RsaBest::Sha1Only) => vec![],
            }
        }
    }

    fn keys(keys: &[Fake]) -> Plan<Fake> {
        Plan::new(Means {
            keys: keys.to_vec(),
            password: false,
            ask: false,
            named: Some(Named::Key),
        })
    }

    fn password() -> Plan<Fake> {
        Plan::new(Means {
            keys: Vec::new(),
            password: true,
            ask: false,
            named: Some(Named::Password),
        })
    }

    fn ask(keys: &[Fake]) -> Plan<Fake> {
        Plan::new(Means {
            keys: keys.to_vec(),
            password: false,
            ask: true,
            named: None,
        })
    }

    fn refused(left: MethodSet) -> Tried {
        Tried::Refused {
            partial: false,
            left,
        }
    }

    fn partial(left: MethodSet) -> Tried {
        Tried::Refused {
            partial: true,
            left,
        }
    }

    fn key(key: usize, algorithm: &'static str) -> Next {
        Next::Try(Way::Key { key, algorithm })
    }

    const ALONE: Next = Next::SignedIn {
        without: None,
        for_nothing: false,
    };

    /// The plan after its first `none` was answered with `left`.
    fn begun(mut plan: Plan<Fake>, left: MethodSet) -> (Plan<Fake>, Next) {
        assert_eq!(plan.start(), Next::Try(Way::Nothing));
        let next = plan.next(refused(left), false);
        (plan, next)
    }

    #[test]
    fn a_key_is_offered_and_no_password_is_asked_for_after_it() {
        let (mut plan, next) = begun(keys(&[Fake::Ed25519]), KEY.with(PASSWORD));
        assert_eq!(next, key(0, "ssh-ed25519"));
        assert_eq!(
            plan.next(refused(KEY.with(PASSWORD)), false),
            Next::Refused(Refusal::Refused {
                left: KEY.with(PASSWORD)
            })
        );
        let (mut plan, _) = begun(keys(&[Fake::Ed25519]), KEY);
        assert_eq!(plan.next(Tried::SignedIn, true), ALONE);
    }

    #[test]
    fn what_was_never_asked_for_is_said() {
        for (mut plan, named) in [
            (keys(&[Fake::Ed25519]), Some(Named::Key)),
            (password(), Some(Named::Password)),
            (ask(&[]), None),
        ] {
            plan.start();
            assert_eq!(
                plan.next(Tried::SignedIn, false),
                Next::SignedIn {
                    without: named,
                    for_nothing: true
                }
            );
        }
        // It took the key and wanted no signature.
        let (mut plan, _) = begun(keys(&[Fake::Ed25519]), KEY);
        assert_eq!(
            plan.next(Tried::SignedIn, false),
            Next::SignedIn {
                without: Some(Named::Key),
                for_nothing: true
            }
        );
        // It let the user in by questions, and asked none.
        let (mut plan, next) = begun(password(), QUESTIONS);
        assert_eq!(
            next,
            Next::Try(Way::Questions {
                stored: true,
                again: false
            })
        );
        assert_eq!(
            plan.next(Tried::SignedIn, false),
            Next::SignedIn {
                without: Some(Named::Password),
                for_nothing: true
            }
        );
    }

    #[test]
    fn rsa_is_offered_as_the_server_takes_it() {
        let (mut plan, next) = begun(keys(&[Fake::Rsa, Fake::Rsa]), KEY);
        assert_eq!(next, Next::AskRsaHash);
        assert_eq!(plan.rsa(RsaBest::Unknown), key(0, "rsa-sha2-512"));
        assert_eq!(plan.next(refused(KEY), false), key(0, "rsa-sha2-256"));
        // Asked once only. After a signature it is the key that was refused.
        assert_eq!(plan.next(refused(KEY), false), key(1, "rsa-sha2-512"));
        assert!(matches!(
            plan.next(refused(KEY), true),
            Next::Refused(Refusal::Refused { .. })
        ));

        let (mut plan, _) = begun(keys(&[Fake::Rsa]), KEY);
        assert_eq!(
            plan.rsa(RsaBest::Sha1Only),
            Next::Refused(Refusal::OnlyOlderRsa)
        );
        let (mut plan, _) = begun(keys(&[Fake::Rsa, Fake::Ed25519]), KEY);
        assert_eq!(plan.rsa(RsaBest::Sha1Only), key(1, "ssh-ed25519"));
    }

    #[test]
    fn a_stored_password_is_sent_once() {
        let both = PASSWORD.with(QUESTIONS);
        let (mut plan, next) = begun(password(), both);
        assert_eq!(next, Next::Try(Way::StoredPassword));
        assert_eq!(
            plan.next(refused(both), false),
            Next::Refused(Refusal::Refused { left: both })
        );
        let (mut plan, _) = begun(password(), QUESTIONS);
        assert_eq!(plan.next(Tried::SignedIn, true), ALONE);
    }

    #[test]
    fn the_user_is_asked_three_times() {
        let (mut plan, mut next) = begun(ask(&[]), QUESTIONS.with(PASSWORD));
        for round in 0..MAX_TYPED {
            assert_eq!(
                next,
                Next::Try(Way::Questions {
                    stored: false,
                    again: round > 0
                })
            );
            next = plan.next(refused(QUESTIONS.with(PASSWORD)), true);
        }
        assert!(matches!(next, Next::Refused(Refusal::Refused { .. })));

        // It offers questions and has none.
        let (mut plan, _) = begun(ask(&[]), QUESTIONS.with(PASSWORD));
        let mut next = plan.next(refused(QUESTIONS.with(PASSWORD)), false);
        for round in 0..MAX_TYPED {
            assert_eq!(next, Next::Try(Way::TypedPassword { again: round > 0 }));
            next = plan.next(refused(PASSWORD), false);
        }
        assert!(matches!(next, Next::Refused(Refusal::Refused { .. })));
    }

    #[test]
    fn quick_connect_asks_after_the_keys() {
        let (mut plan, next) = begun(ask(&[Fake::Ed25519]), KEY.with(PASSWORD));
        assert_eq!(next, key(0, "ssh-ed25519"));
        assert_eq!(
            plan.next(refused(KEY.with(PASSWORD)), false),
            Next::Try(Way::TypedPassword { again: false })
        );
    }

    #[test]
    fn after_a_partial_success_the_user_is_asked_for_the_rest() {
        let (mut plan, _) = begun(password(), PASSWORD);
        let next = plan.next(partial(QUESTIONS.with(PASSWORD)), false);
        assert_eq!(
            next,
            Next::Try(Way::Questions {
                stored: false,
                again: false
            })
        );
        assert_eq!(plan.next(Tried::SignedIn, true), ALONE);

        let (mut plan, _) = begun(keys(&[Fake::Ed25519, Fake::Ed25519]), KEY);
        assert_eq!(plan.next(partial(KEY), true), key(1, "ssh-ed25519"));
        // Nothing is left that was not used.
        assert_eq!(
            plan.next(partial(KEY), true),
            Next::Refused(Refusal::OtherMethod { left: KEY })
        );
        // The first was right, so the key was asked for.
        let (mut plan, _) = begun(keys(&[Fake::Ed25519]), KEY);
        plan.next(partial(QUESTIONS), true);
        assert_eq!(plan.next(Tried::SignedIn, false), ALONE);
    }

    #[test]
    fn what_the_server_takes_and_is_not_there_is_told() {
        let (_, next) = begun(keys(&[Fake::Ed25519]), PASSWORD);
        assert_eq!(next, Next::Refused(Refusal::OtherMethod { left: PASSWORD }));
        let (_, next) = begun(password(), KEY);
        assert_eq!(next, Next::Refused(Refusal::OtherMethod { left: KEY }));
        let (_, next) = begun(ask(&[]), KEY);
        assert_eq!(next, Next::Refused(Refusal::OtherMethod { left: KEY }));
        let (_, next) = begun(keys(&[]), KEY);
        assert_eq!(next, Next::Refused(Refusal::NoKey));
        let (mut plan, _) = begun(password(), PASSWORD);
        assert_eq!(
            plan.next(Tried::NoAnswer, false),
            Next::Refused(Refusal::NoAnswer)
        );
    }

    fn answers() -> impl Strategy<Value = (Tried, bool)> {
        let left = (0u8..64).prop_map(|bits| MethodSet::try_from(bits).unwrap_or_default());
        (
            prop_oneof![
                10 => (any::<bool>(), left).prop_map(|(partial, left)| Tried::Refused { partial, left }),
                1 => Just(Tried::SignedIn),
                1 => Just(Tried::NoAnswer),
            ],
            any::<bool>(),
        )
    }

    proptest! {
        /// Whatever the server answers, it ends within its limits, and no key that was right is used twice.
        #[test]
        fn every_sign_in_ends(
            has in proptest::collection::vec(prop_oneof![Just(Fake::Ed25519), Just(Fake::Rsa)], 0..30),
            stored in any::<bool>(),
            may_ask in any::<bool>(),
            best in prop_oneof![
                Just(RsaBest::Unknown),
                Just(RsaBest::Sha512),
                Just(RsaBest::Sha256),
                Just(RsaBest::Sha1Only),
            ],
            answers in proptest::collection::vec(answers(), 100),
        ) {
            let mut plan = Plan::new(Means {
                keys: has,
                password: stored,
                ask: may_ask,
                named: None,
            });
            let mut next = plan.start();
            let mut tries = 0;
            let mut asked_rsa = false;
            let mut used = Vec::new();
            let mut sent = 0;
            for (answer, asked) in answers {
                let way = match next {
                    Next::AskRsaHash => {
                        prop_assert!(!asked_rsa);
                        asked_rsa = true;
                        next = plan.rsa(best);
                        continue;
                    }
                    Next::Try(way) => way,
                    Next::SignedIn { .. } | Next::Refused(_) => return Ok(()),
                };
                tries += 1;
                prop_assert!(tries <= MAX_STEPS);
                match way {
                    Way::Key { key, .. } => {
                        prop_assert!(key < MAX_KEYS);
                        prop_assert!(!used.contains(&key));
                        if matches!(answer, Tried::Refused { partial: true, .. }) {
                            used.push(key);
                        }
                    }
                    Way::StoredPassword | Way::Questions { stored: true, .. } => {
                        prop_assert!(stored);
                        sent += 1;
                        prop_assert_eq!(sent, 1);
                    }
                    Way::Nothing => prop_assert_eq!(tries, 1),
                    Way::TypedPassword { .. } | Way::Questions { .. } => {}
                }
                next = plan.next(answer, asked);
            }
            prop_assert!(!matches!(next, Next::Try(_)));
        }
    }
}
