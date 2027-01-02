//! What Windows and macOS share: a store whose calls block. Here are the promises of
//! [`SecretStore`](super::SecretStore) that do not depend on the system, tested with a store made up
//! for it.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use super::{Prompting, SecretKey, SecretStoreError, StoredSecrets};

/// How long a call may take when the user is not asked anything.
const QUIET_LIMIT: Duration = Duration::from_secs(10);
/// How long the user may take to answer.
const PROMPT_LIMIT: Duration = Duration::from_secs(300);

/// One turn for every store of this process, however often it is opened. A call can go on after its
/// caller stopped waiting: with turns of its own, another store could delete a secret and this call put
/// it back, or put an older one over a newer. And on macOS whether the user may be asked is one
/// setting of the whole process.
static TURNS: LazyLock<Arc<Mutex<()>>> = LazyLock::new(Arc::default);

/// Secrets with what tells them apart in the store; or why one could not be read.
pub(super) type Found<E> = Vec<(E, Result<Zeroizing<Vec<u8>>, SecretStoreError>)>;

/// A system's store. Every call may block.
pub(super) trait Slots: Send + Sync + 'static {
    /// One of the secrets under a key.
    type Entry: Send + 'static;

    /// The secret under `key` that counts; an error that [`SecretStoreError::is_about_item`] when there is
    /// something else. Asks the user nothing with [`Prompting::Never`], here and below.
    fn read(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError>;

    /// Every secret under `key`, the one that counts first. The error of one is
    /// [`SecretStoreError::is_about_item`], [`SecretStoreError::Locked`] or
    /// [`SecretStoreError::Dismissed`]; any other is the store's.
    fn read_all(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Found<Self::Entry>, SecretStoreError>;

    /// Puts the secret in the place of what is under `key`. [`SecretStoreError::OldRemains`] when it
    /// is there and only the clearing up failed.
    fn write(&self, key: &SecretKey, label: &str, secret: &[u8]) -> Result<(), SecretStoreError>;

    /// Removes the `chosen` ones, and what is no whole secret any more; whether there was one of them.
    /// With none chosen there is no secret, and only such a rest goes.
    fn remove(
        &self,
        key: &SecretKey,
        chosen: Vec<Self::Entry>,
        prompting: Prompting,
    ) -> Result<bool, SecretStoreError>;

    /// Unlocks the place where `write` writes, asking the user if it has to.
    fn unlock(&self) -> Result<(), SecretStoreError>;
}

/// A store whose calls run one after the other on threads that may block.
#[derive(Debug)]
pub(super) struct Blocking<S> {
    slots: Arc<S>,
    /// Held during a call, also by one that nobody waits for any more: it can still be at a prompt,
    /// which no other call may come beside.
    busy: Arc<Mutex<()>>,
    quiet: Duration,
    prompt: Duration,
}

/// The turn of one caller.
struct Turn {
    guard: OwnedMutexGuard<()>,
    by: Instant,
}

impl<S: Slots> Blocking<S> {
    pub(super) fn new(slots: S) -> Self {
        Self {
            slots: Arc::new(slots),
            busy: Arc::clone(&TURNS),
            quiet: QUIET_LIMIT,
            prompt: PROMPT_LIMIT,
        }
    }

    async fn turn(&self, prompting: Prompting) -> Result<Turn, SecretStoreError> {
        let limit = match prompting {
            Prompting::Never => self.quiet,
            Prompting::Allowed => self.prompt,
        };
        let by = Instant::now() + limit;
        match timeout_at(by, Arc::clone(&self.busy).lock_owned()).await {
            Ok(guard) => Ok(Turn { guard, by }),
            // Nothing was done. Not `Locked`: whoever deletes takes that for an entry they may leave.
            Err(_elapsed) => Err(SecretStoreError::Busy),
        }
    }

    /// Takes the turn, as a call of this store that hangs.
    #[cfg(test)]
    pub(super) async fn occupy(&self) -> OwnedMutexGuard<()> {
        Arc::clone(&self.busy).lock_owned().await
    }

    /// Runs one call on a thread; the turn comes back with its answer.
    async fn run<T: Send + 'static>(
        &self,
        turn: Turn,
        work: impl FnOnce(&S) -> Result<T, SecretStoreError> + Send + 'static,
    ) -> Result<(Turn, Result<T, SecretStoreError>), SecretStoreError> {
        let Turn { guard, by } = turn;
        let slots = Arc::clone(&self.slots);
        let task = tokio::task::spawn_blocking(move || {
            let result = work(&slots);
            (guard, result)
        });
        match timeout_at(by, task).await {
            Ok(Ok((guard, result))) => Ok((Turn { guard, by }, result)),
            Ok(Err(stopped)) => Err(SecretStoreError::failed(stopped)),
            Err(_elapsed) => Err(SecretStoreError::TimedOut),
        }
    }

    pub(super) async fn store(
        &self,
        key: &SecretKey,
        label: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError> {
        let turn = self.turn(Prompting::Allowed).await?;
        let (key, secret) = (key.clone(), Zeroizing::new(secret.to_vec()));
        // A label can hold the name of a server that somebody else chose.
        let label = asya_connect_model::sanitize_line(label);
        let (_, result) = self
            .run(turn, move |slots| slots.write(&key, &label, &secret))
            .await
            .map_err(|error| match error {
                // The thread is still at it.
                SecretStoreError::TimedOut => SecretStoreError::StillStoring,
                other => other,
            })?;
        result
    }

    pub(super) async fn unlock_default(&self) -> Result<(), SecretStoreError> {
        let turn = self.turn(Prompting::Allowed).await?;
        self.run(turn, S::unlock).await?.1
    }

    pub(super) async fn load(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        let turn = self.turn(prompting).await?;
        let key = key.clone();
        self.run(turn, move |slots| slots.read(&key, prompting))
            .await?
            .1
    }

    pub(super) async fn load_all(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<StoredSecrets, SecretStoreError> {
        let turn = self.turn(prompting).await?;
        let key = key.clone();
        let (_, found) = self
            .run(turn, move |slots| slots.read_all(&key, prompting))
            .await?;
        let mut stored = StoredSecrets::default();
        let mut dismissed = false;
        match found {
            Ok(found) => {
                for (_, secret) in found {
                    match secret {
                        Ok(secret) => stored.secrets.push(secret),
                        Err(error) if error.is_about_item() => stored.unreadable.push(error),
                        Err(error) => {
                            dismissed |= matches!(error, SecretStoreError::Dismissed);
                            stored.locked += 1;
                        }
                    }
                }
            }
            Err(SecretStoreError::Locked) => stored.locked = 1,
            Err(error) => return Err(error),
        }
        if dismissed && stored.secrets.is_empty() && stored.unreadable.is_empty() {
            return Err(SecretStoreError::Dismissed);
        }
        Ok(stored)
    }

    pub(super) async fn delete(
        &self,
        key: &SecretKey,
        which: impl Fn(Result<&[u8], &SecretStoreError>) -> bool + Send + Sync,
        prompting: Prompting,
    ) -> Result<bool, SecretStoreError> {
        let turn = self.turn(prompting).await?;
        let reading = key.clone();
        let (turn, found) = self
            .run(turn, move |slots| slots.read_all(&reading, prompting))
            .await?;
        let (mut chosen, mut kept, mut failed) = (Vec::new(), false, None);
        for (entry, secret) in found? {
            let choose = match &secret {
                Ok(secret) => which(Ok(secret)),
                Err(error) => error.is_about_item() && which(Err(error)),
            };
            if choose {
                chosen.push(entry);
            } else {
                kept = true;
                if let Err(error) = secret {
                    failed.get_or_insert(error);
                }
            }
        }
        let mut removed = false;
        // When there is no secret there may be the rest of one, which is nobody's choice.
        if !chosen.is_empty() || !kept {
            // Still the same turn: nobody else of this process was at the store since it was read.
            let key = key.clone();
            removed = self
                .run(turn, move |slots| slots.remove(&key, chosen, prompting))
                .await?
                .1?;
        }
        match failed {
            Some(error) => Err(error),
            None => Ok(removed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Condvar, Mutex as StdMutex};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Held {
        Secret(Vec<u8>),
        Damaged,
        /// The user has to allow it, and never does.
        Foreign,
    }

    impl Held {
        fn read(&self) -> Result<Zeroizing<Vec<u8>>, SecretStoreError> {
            match self {
                Self::Secret(bytes) => Ok(Zeroizing::new(bytes.clone())),
                Self::Damaged => Err(SecretStoreError::Damaged),
                Self::Foreign => Err(SecretStoreError::Dismissed),
            }
        }
    }

    /// A store in memory that can be locked and can hang at a prompt.
    #[derive(Default)]
    struct Fake {
        /// Those under each key, the one that counts first.
        held: StdMutex<HashMap<String, Vec<Held>>>,
        locked: StdMutex<bool>,
        /// Labels as they came.
        labels: StdMutex<Vec<String>>,
        /// How often something was to be removed.
        removals: StdMutex<usize>,
        /// While `true`, whoever may ask the user waits.
        asking: StdMutex<bool>,
        answered: Condvar,
    }

    impl Fake {
        fn name(key: &SecretKey) -> String {
            format!("{} {:?}", key.schema(), key.attributes())
        }

        fn gate(&self, prompting: Prompting) -> Result<(), SecretStoreError> {
            if !*self.locked.lock().unwrap() {
                return Ok(());
            }
            if prompting == Prompting::Never {
                return Err(SecretStoreError::Locked);
            }
            let mut asking = self.asking.lock().unwrap();
            while *asking {
                asking = self.answered.wait(asking).unwrap();
            }
            *self.locked.lock().unwrap() = false;
            Ok(())
        }

        fn answer(&self) {
            *self.asking.lock().unwrap() = false;
            self.answered.notify_all();
        }

        fn put(&self, held: Vec<Held>) {
            self.held.lock().unwrap().insert(Self::name(&key()), held);
        }

        fn under(&self, key: &SecretKey) -> Vec<Held> {
            let held = self.held.lock().unwrap();
            held.get(&Self::name(key)).cloned().unwrap_or_default()
        }
    }

    impl Slots for Fake {
        /// What it holds.
        type Entry = Held;

        fn read(
            &self,
            key: &SecretKey,
            prompting: Prompting,
        ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
            self.gate(prompting)?;
            self.under(key).first().map(Held::read).transpose()
        }

        fn read_all(
            &self,
            key: &SecretKey,
            prompting: Prompting,
        ) -> Result<Found<Held>, SecretStoreError> {
            self.gate(prompting)?;
            let all = self.under(key).into_iter();
            Ok(all.map(|held| (held.clone(), held.read())).collect())
        }

        fn write(
            &self,
            key: &SecretKey,
            label: &str,
            secret: &[u8],
        ) -> Result<(), SecretStoreError> {
            self.gate(Prompting::Allowed)?;
            self.labels.lock().unwrap().push(label.to_owned());
            self.held
                .lock()
                .unwrap()
                .insert(Self::name(key), vec![Held::Secret(secret.to_vec())]);
            Ok(())
        }

        fn remove(
            &self,
            key: &SecretKey,
            chosen: Vec<Held>,
            prompting: Prompting,
        ) -> Result<bool, SecretStoreError> {
            self.gate(prompting)?;
            *self.removals.lock().unwrap() += 1;
            let mut held = self.held.lock().unwrap();
            let held = held.entry(Self::name(key)).or_default();
            let before = held.len();
            held.retain(|held| !chosen.contains(held));
            Ok(held.len() < before)
        }

        fn unlock(&self) -> Result<(), SecretStoreError> {
            self.gate(Prompting::Allowed)
        }
    }

    fn store() -> Blocking<Fake> {
        store_beside(Arc::default())
    }

    fn store_beside(busy: Arc<Mutex<()>>) -> Blocking<Fake> {
        Blocking {
            busy,
            quiet: Duration::from_millis(50),
            prompt: Duration::from_millis(200),
            ..Blocking::new(Fake::default())
        }
    }

    fn key() -> SecretKey {
        SecretKey::vault_token("https://vault.example:8200", None)
    }

    #[tokio::test]
    async fn a_secret_is_stored_replaced_and_read() -> TestResult {
        let store = store();
        assert!(store.load(&key(), Prompting::Never).await?.is_none());
        store.store(&key(), "Vault", b"one").await?;
        store.store(&key(), "Vault", b"two").await?;
        let read = store.load(&key(), Prompting::Never).await?;
        assert_eq!(read.as_deref().map(Vec::as_slice), Some(b"two".as_slice()));
        let other = SecretKey::vault_token("https://vault.example:8200", Some("team"));
        assert!(store.load(&other, Prompting::Never).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn a_label_loses_its_control_characters() -> TestResult {
        let store = store();
        store.store(&key(), "a\n\u{202e}b", b"x").await?;
        let labels = store.slots.labels.lock().unwrap().clone();
        assert_eq!(labels, ["a\u{fffd}\u{fffd}b"]);
        Ok(())
    }

    #[tokio::test]
    async fn only_the_chosen_secret_is_deleted() -> TestResult {
        let store = store();
        store.store(&key(), "Vault", b"kept").await?;
        let revoked = |item: Result<&[u8], &SecretStoreError>| item.is_ok_and(|s| s == b"old");
        assert!(!store.delete(&key(), revoked, Prompting::Never).await?);
        assert!(store.load(&key(), Prompting::Never).await?.is_some());
        store.store(&key(), "Vault", b"old").await?;
        assert!(store.delete(&key(), revoked, Prompting::Never).await?);
        assert!(store.load(&key(), Prompting::Never).await?.is_none());
        let removals = || *store.slots.removals.lock().unwrap();
        let before = removals();
        // Nothing to read: `which` is not asked, and the rest of an older secret goes all the same.
        assert!(!store.delete(&key(), |_| false, Prompting::Never).await?);
        assert_eq!(removals(), before + 1);
        Ok(())
    }

    #[tokio::test]
    async fn stores_that_share_their_turns_never_meet() -> TestResult {
        let busy = Arc::default();
        let (asking, quiet) = (store_beside(Arc::clone(&busy)), store_beside(busy));
        *asking.slots.locked.lock().unwrap() = true;
        *asking.slots.asking.lock().unwrap() = true;
        let stored = asking.store(&key(), "Vault", b"x").await;
        assert!(matches!(stored, Err(SecretStoreError::StillStoring)));
        // The other store is not locked, but somebody is being asked at the first one. A deletion that
        // waited in vain says that, and not "locked", which could be taken for done.
        quiet.slots.put(vec![Held::Secret(b"kept".to_vec())]);
        let read = quiet.load(&key(), Prompting::Never).await;
        assert!(matches!(read, Err(SecretStoreError::Busy)));
        let all = quiet.load_all(&key(), Prompting::Never).await;
        assert!(matches!(all, Err(SecretStoreError::Busy)));
        for prompting in [Prompting::Never, Prompting::Allowed] {
            let deleted = quiet.delete(&key(), |_| true, prompting).await;
            assert!(matches!(deleted, Err(SecretStoreError::Busy)));
        }
        asking.slots.answer();
        assert!(quiet.load(&key(), Prompting::Allowed).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn every_store_of_the_process_has_the_same_turn() {
        let (one, other) = (
            Blocking::new(Fake::default()),
            Blocking::new(Fake::default()),
        );
        let _turn = one.occupy().await;
        assert!(other.busy.try_lock().is_err());
    }

    #[tokio::test]
    async fn each_of_several_secrets_is_shown_and_chosen_by_itself() -> TestResult {
        let store = store();
        let secret = |text: &str| Held::Secret(text.as_bytes().to_vec());
        store.slots.put(vec![
            secret("new"),
            secret("old"),
            Held::Damaged,
            Held::Foreign,
        ]);
        let found = store.load_all(&key(), Prompting::Allowed).await?;
        let shown: Vec<&[u8]> = found.secrets.iter().map(|s| s.as_slice()).collect();
        assert_eq!(shown, [b"new", b"old"]);
        assert_eq!((found.unreadable.len(), found.locked), (1, 1));

        // Only the chosen one goes; that another one could not be looked at is told all the same.
        let old = |item: Result<&[u8], &SecretStoreError>| item.is_ok_and(|s| s == b"old");
        store
            .slots
            .put(vec![secret("new"), secret("old"), Held::Foreign]);
        let deleted = store.delete(&key(), old, Prompting::Allowed).await;
        assert!(matches!(deleted, Err(SecretStoreError::Dismissed)));
        assert_eq!(store.slots.under(&key()), [secret("new"), Held::Foreign]);

        // Nothing but what the user did not allow.
        store.slots.put(vec![Held::Foreign]);
        let found = store.load_all(&key(), Prompting::Allowed).await;
        assert!(matches!(found, Err(SecretStoreError::Dismissed)));
        Ok(())
    }

    #[tokio::test]
    async fn what_cannot_be_read_goes_only_when_chosen() -> TestResult {
        let store = store();
        store.slots.put(vec![Held::Damaged]);
        let found = store.load_all(&key(), Prompting::Never).await?;
        assert!(matches!(found.unreadable[..], [SecretStoreError::Damaged]));
        let kept = store.delete(&key(), |item| item.is_ok(), Prompting::Never);
        assert!(matches!(kept.await, Err(SecretStoreError::Damaged)));
        assert!(
            store
                .delete(&key(), |item| item.is_err(), Prompting::Never)
                .await?
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_background_never_asks() -> TestResult {
        let store = store();
        store.store(&key(), "Vault", b"x").await?;
        *store.slots.locked.lock().unwrap() = true;
        // Had it asked, it would hang here.
        *store.slots.asking.lock().unwrap() = true;
        let read = store.load(&key(), Prompting::Never).await;
        assert!(matches!(read, Err(SecretStoreError::Locked)));
        let found = store.load_all(&key(), Prompting::Never).await?;
        assert_eq!((found.locked, found.secrets.len()), (1, 0));
        let deleted = store.delete(&key(), |_| true, Prompting::Never).await;
        assert!(matches!(deleted, Err(SecretStoreError::Locked)));
        store.slots.answer();
        store.unlock_default().await?;
        assert!(store.load(&key(), Prompting::Never).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn an_unanswered_prompt_ends_the_wait_and_keeps_others_away() -> TestResult {
        let store = store();
        *store.slots.locked.lock().unwrap() = true;
        *store.slots.asking.lock().unwrap() = true;
        let stored = store.store(&key(), "Vault", b"x").await;
        // The caller is told that it may still come.
        assert!(matches!(stored, Err(SecretStoreError::StillStoring)));
        // The prompt is still there, so nobody else goes near the store.
        let read = store.load(&key(), Prompting::Never).await;
        assert!(matches!(read, Err(SecretStoreError::Busy)));
        store.slots.answer();
        // As documented: answered late, it is stored after all.
        let read = store.load(&key(), Prompting::Allowed).await?;
        assert_eq!(read.as_deref().map(Vec::as_slice), Some(b"x".as_slice()));
        Ok(())
    }
}
