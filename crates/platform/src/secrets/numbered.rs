//! Several entries for one secret, told apart by a number: the highest counts. So a new secret never
//! goes into an entry that was there before, and a crash leaves the old secret or the new one. Nothing
//! here depends on macOS, which uses it ([`super::sys`]), so it is tested everywhere.
//!
//! Others change the entries at the same time: another Asya Connect, or any program of the user. What
//! holds all the same:
//!
//! - An entry is removed only when a higher one is there, when the caller chose it, or when its number is
//!   [`NEVER_OURS`]. So two that store at once never remove each other's and leave nothing.
//! - Whoever was told that a secret was stored had the highest number then. A higher one that
//!   came in between is counted past; who does not get there in [`ROUNDS`] stored nothing.
//! - Everything with a number is shown by [`read_all`], so an older secret that is still there can be
//!   revoked before it is removed.

use zeroize::Zeroizing;

use super::SecretStoreError;
use super::blocking::Found;

/// The highest number there is. Counting from 1 does not get there, so another program made the entry
/// that has it, to keep any other from being added above. (Had that program taken the number below, this
/// one could be ours. Then a crash right after it was removed would lose the secret, which a program that
/// writes into the user's keychain can also simply delete.)
const NEVER_OURS: u64 = u64::MAX;

/// How often a store counts past somebody else who stores.
const ROUNDS: usize = 4;

/// How often it is looked what is there when it changes under our eyes.
const LOOKS: usize = 2;

/// The entries for one secret.
pub(super) trait Entries {
    /// The numbers that are there, in any order.
    fn list(&self) -> Result<Vec<u64>, SecretStoreError>;
    /// What one holds; `None` when it is gone.
    fn get(&self, number: u64) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError>;
    /// Adds one; `false`, and nothing changed, when the number is taken.
    fn add(&self, number: u64, secret: &[u8]) -> Result<bool, SecretStoreError>;
    /// Removes one; whether it was there.
    fn remove(&self, number: u64) -> Result<bool, SecretStoreError>;
    /// Asks the user nothing from now on.
    fn ask_no_more(&mut self) -> Result<(), SecretStoreError>;
}

/// The secret that counts.
pub(super) fn read(entries: &impl Entries) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
    for _ in 0..LOOKS {
        let Some(latest) = entries.list()?.into_iter().max() else {
            return Ok(None);
        };
        if let Some(secret) = entries.get(latest)? {
            return Ok(Some(secret));
        }
        // Gone since it was listed: a newer one took its place, or it was deleted.
    }
    Err(SecretStoreError::Busy)
}

/// Everything that is there, the secret that counts first. What the user did not let us read is
/// [`SecretStoreError::Dismissed`], and after the first of these nothing more is asked.
pub(super) fn read_all(entries: &mut impl Entries) -> Result<Found<u64>, SecretStoreError> {
    'look: for _ in 0..LOOKS {
        let mut numbers = entries.list()?;
        numbers.sort_unstable_by(|a, b| b.cmp(a));
        let mut found = Vec::with_capacity(numbers.len());
        for number in numbers {
            let secret = match entries.get(number) {
                Ok(Some(secret)) => Ok(secret),
                // As above. A newer one may be there that was not listed.
                Ok(None) => continue 'look,
                Err(error @ SecretStoreError::Dismissed) => {
                    entries.ask_no_more()?;
                    Err(error)
                }
                Err(error)
                    if matches!(error, SecretStoreError::Locked) || error.is_about_item() =>
                {
                    Err(error)
                }
                Err(error) => return Err(error),
            };
            found.push((number, secret));
        }
        return Ok(found);
    }
    Err(SecretStoreError::Busy)
}

/// Stores a secret in an entry of its own, above all others, and removes those below.
pub(super) fn write(entries: &impl Entries, secret: &[u8]) -> Result<(), SecretStoreError> {
    for _ in 0..ROUNDS {
        let mut numbers = entries.list()?;
        if numbers.contains(&NEVER_OURS) {
            entries.remove(NEVER_OURS)?;
            numbers.retain(|number| *number != NEVER_OURS);
        }
        let ours = numbers.into_iter().max().unwrap_or(0).saturating_add(1);
        if !entries.add(ours, secret)? {
            continue;
        }
        let remains = |error: SecretStoreError| SecretStoreError::OldRemains {
            source: error.into(),
        };
        // Once more, as somebody may have added one since.
        let numbers = entries.list().map_err(remains)?;
        if numbers.iter().any(|number| *number > ours) {
            // Ours does not count. It goes, and is added again above that one.
            entries.remove(ours)?;
            continue;
        }
        for number in numbers {
            if number < ours {
                entries.remove(number).map_err(remains)?;
            }
        }
        return Ok(());
    }
    Err(SecretStoreError::Busy)
}

/// Removes the chosen ones; whether one of them was there. All are tried; the first failure is told.
pub(super) fn remove(entries: &impl Entries, chosen: &[u64]) -> Result<bool, SecretStoreError> {
    let mut any = false;
    let mut failed = None;
    for number in chosen {
        match entries.remove(*number) {
            Ok(removed) => any |= removed,
            Err(error) => {
                failed.get_or_insert(error);
            }
        }
    }
    match failed {
        Some(error) => Err(error),
        None => Ok(any),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    use super::*;

    type TestResult = Result<(), SecretStoreError>;

    /// What somebody else does.
    type Deed = Box<dyn FnMut(&mut BTreeMap<u64, Vec<u8>>)>;

    /// Entries in memory, and somebody else who changes them right after they were listed.
    #[derive(Default)]
    struct Fake {
        held: RefCell<BTreeMap<u64, Vec<u8>>>,
        other: RefCell<Option<Deed>>,
        /// Those that only the user can open, and how often they were asked.
        foreign: Vec<u64>,
        asked: Cell<usize>,
        quiet: bool,
        /// One that cannot be removed.
        stuck: Option<u64>,
    }

    impl Fake {
        fn with(held: &[(u64, &str)]) -> Self {
            Self {
                held: RefCell::new(
                    held.iter()
                        .map(|(number, secret)| (*number, secret.as_bytes().to_vec()))
                        .collect(),
                ),
                ..Self::default()
            }
        }

        fn meanwhile(self, deed: impl FnMut(&mut BTreeMap<u64, Vec<u8>>) + 'static) -> Self {
            *self.other.borrow_mut() = Some(Box::new(deed));
            self
        }

        fn held(&self) -> Vec<(u64, String)> {
            let text = |secret: &Vec<u8>| String::from_utf8_lossy(secret).into_owned();
            self.held
                .borrow()
                .iter()
                .map(|(number, secret)| (*number, text(secret)))
                .collect()
        }
    }

    impl Entries for Fake {
        fn list(&self) -> Result<Vec<u64>, SecretStoreError> {
            let listed = self.held.borrow().keys().copied().collect();
            if let Some(deed) = &mut *self.other.borrow_mut() {
                deed(&mut self.held.borrow_mut());
            }
            Ok(listed)
        }

        fn get(&self, number: u64) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
            if self.foreign.contains(&number) {
                if self.quiet {
                    return Err(SecretStoreError::Locked);
                }
                self.asked.set(self.asked.get() + 1);
                return Err(SecretStoreError::Dismissed);
            }
            Ok(self.held.borrow().get(&number).cloned().map(Zeroizing::new))
        }

        fn add(&self, number: u64, secret: &[u8]) -> Result<bool, SecretStoreError> {
            let mut held = self.held.borrow_mut();
            if held.contains_key(&number) {
                return Ok(false);
            }
            held.insert(number, secret.to_vec());
            Ok(true)
        }

        fn remove(&self, number: u64) -> Result<bool, SecretStoreError> {
            if self.stuck == Some(number) {
                return Err(SecretStoreError::failed("stuck"));
            }
            Ok(self.held.borrow_mut().remove(&number).is_some())
        }

        fn ask_no_more(&mut self) -> Result<(), SecretStoreError> {
            self.quiet = true;
            Ok(())
        }
    }

    fn one(number: u64, secret: &str) -> Vec<(u64, String)> {
        vec![(number, secret.to_owned())]
    }

    fn counts(entries: &Fake) -> Result<Option<String>, SecretStoreError> {
        let secret = read(entries)?;
        Ok(secret.map(|secret| String::from_utf8_lossy(&secret).into_owned()))
    }

    #[test]
    fn a_secret_goes_above_all_others_and_they_go() -> TestResult {
        let entries = Fake::default();
        write(&entries, b"one")?;
        assert_eq!(entries.held(), one(1, "one"));
        write(&entries, b"two")?;
        assert_eq!(entries.held(), one(2, "two"));
        let entries = Fake::with(&[(3, "old"), (9, "bait")]);
        write(&entries, b"new")?;
        assert_eq!(entries.held(), one(10, "new"));
        Ok(())
    }

    #[test]
    fn everything_with_a_number_is_shown_the_newest_first() -> TestResult {
        let mut entries = Fake::with(&[(1, "older"), (2, "newer")]);
        assert_eq!(counts(&entries)?.as_deref(), Some("newer"));
        let found: Vec<(u64, Vec<u8>)> = read_all(&mut entries)?
            .into_iter()
            .map(|(number, secret)| secret.map(|secret| (number, secret.to_vec())))
            .collect::<Result<_, _>>()?;
        assert_eq!(found, [(2, b"newer".to_vec()), (1, b"older".to_vec())]);
        // Only the chosen one goes.
        assert!(remove(&entries, &[2])?);
        assert_eq!(entries.held(), one(1, "older"));
        assert!(!remove(&entries, &[2])?);
        assert!(!remove(&entries, &[])?);
        Ok(())
    }

    #[test]
    fn what_was_replaced_since_it_was_listed_is_looked_for_once_more() -> TestResult {
        let replaced = || {
            Fake::with(&[(1, "old")]).meanwhile(|held| {
                held.remove(&1);
                held.insert(2, b"new".to_vec());
            })
        };
        assert_eq!(counts(&replaced())?.as_deref(), Some("new"));
        let found = read_all(&mut replaced())?;
        assert!(matches!(&found[..], [(2, Ok(secret))] if secret.as_slice() == b"new"));

        let deleted = || Fake::with(&[(1, "old")]).meanwhile(BTreeMap::clear);
        assert_eq!(counts(&deleted())?, None);
        assert!(read_all(&mut deleted())?.is_empty());

        // It never stands still: that is no "there is none".
        let restless = || {
            Fake::with(&[(1, "x")]).meanwhile(|held| {
                let last = held.keys().copied().max().unwrap_or(0);
                held.clear();
                held.insert(last + 1, b"x".to_vec());
            })
        };
        assert!(matches!(read(&restless()), Err(SecretStoreError::Busy)));
        assert!(matches!(
            read_all(&mut restless()),
            Err(SecretStoreError::Busy)
        ));
        Ok(())
    }

    #[test]
    fn the_highest_number_there_is_keeps_nobody_from_storing() -> TestResult {
        let entries = Fake::with(&[(4, "ours"), (u64::MAX, "bait")]);
        write(&entries, b"new")?;
        assert_eq!(entries.held(), one(5, "new"));
        let entries = Fake::with(&[(u64::MAX, "bait")]);
        write(&entries, b"new")?;
        assert_eq!(entries.held(), one(1, "new"));
        // Right below it there is room for one, and then it starts again.
        let entries = Fake::with(&[(u64::MAX - 1, "bait")]);
        write(&entries, b"new")?;
        write(&entries, b"newer")?;
        assert_eq!(entries.held(), one(1, "newer"));
        Ok(())
    }

    #[test]
    fn a_higher_one_that_came_in_between_is_counted_past() -> TestResult {
        // Between the first look and the one after adding.
        let mut looks = 0;
        let entries = Fake::with(&[(1, "old")]).meanwhile(move |held| {
            looks += 1;
            if looks == 1 {
                held.insert(7, b"bait".to_vec());
            }
        });
        write(&entries, b"new")?;
        assert_eq!(entries.held(), one(8, "new"));
        assert_eq!(counts(&entries)?.as_deref(), Some("new"));

        // Somebody took the very number: theirs stays as it is until ours is above it.
        let mut looks = 0;
        let entries = Fake::default().meanwhile(move |held| {
            looks += 1;
            if looks == 1 {
                held.insert(1, b"bait".to_vec());
            }
        });
        write(&entries, b"new")?;
        assert_eq!(entries.held(), one(2, "new"));
        Ok(())
    }

    #[test]
    fn who_is_always_overtaken_stored_nothing_and_says_so() {
        let entries = Fake::with(&[(1, "old")]).meanwhile(|held| {
            let last = held.keys().copied().max().unwrap_or(0);
            held.insert(last + 2, b"theirs".to_vec());
        });
        let stored = write(&entries, b"ours");
        assert!(matches!(stored, Err(SecretStoreError::Busy)));
        let held = entries.held();
        assert!(held.iter().all(|(_, secret)| secret != "ours"), "{held:?}");
        assert!(held.iter().any(|(_, secret)| secret == "theirs"));
    }

    #[test]
    fn an_older_one_that_stays_is_told_and_the_new_one_counts() -> TestResult {
        let entries = Fake {
            stuck: Some(1),
            ..Fake::with(&[(1, "old"), (2, "older store")])
        };
        let stored = write(&entries, b"new");
        assert!(matches!(stored, Err(SecretStoreError::OldRemains { .. })));
        assert_eq!(counts(&entries)?.as_deref(), Some("new"));
        // One that cannot be removed does not keep the others.
        let removed = remove(&entries, &[1, 2, 3]);
        assert!(matches!(removed, Err(SecretStoreError::Failed { .. })));
        assert_eq!(entries.held(), one(1, "old"));
        Ok(())
    }

    #[test]
    fn a_user_who_said_no_is_not_asked_again() -> TestResult {
        let mut entries = Fake {
            foreign: vec![2, 3, 4],
            ..Fake::with(&[(1, "ours"), (2, "bait"), (3, "bait"), (4, "bait")])
        };
        let found = read_all(&mut entries)?;
        assert_eq!(entries.asked.get(), 1);
        assert!(matches!(
            &found[..],
            [
                (4, Err(SecretStoreError::Dismissed)),
                (3, Err(SecretStoreError::Locked)),
                (2, Err(SecretStoreError::Locked)),
                (1, Ok(_)),
            ]
        ));
        Ok(())
    }
}
