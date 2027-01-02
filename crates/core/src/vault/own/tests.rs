//! The own vault with a keyring and security keys of the tests' own. The vault's file is a real one.

use std::fs;
use std::future::{pending, ready};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc as blocking;

use asya_connect_fido::{
    Cancel, Conversation, Credential, FidoError, PinAnswer, PinProblem, PinPrompt, Step,
};
use asya_connect_vault::{SecretBytes, SecurityKeySecret};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::keyring::Answer;
use super::keys::Made;
use super::*;

mod beside_damaged;
mod ways_out;

const PASSWORD: &str = "correct horse";
const PIN: &str = "pin-8264";
/// What the security key calls itself.
const MAKER: &str = "Maker Key 5";

/// A keyring that does what it is told.
#[derive(Default)]
struct Shelf {
    kept: Mutex<Option<Vec<u8>>>,
    /// It refuses everything.
    refuses: AtomicBool,
    /// It asks the user, who does not answer, when something is to be stored.
    asks: AtomicBool,
    stored: AtomicUsize,
}

impl Shelf {
    fn kept(&self) -> Option<Vec<u8>> {
        self.kept.lock().unwrap().clone()
    }

    fn check(&self) -> Result<(), SecretStoreError> {
        if self.refuses.load(Ordering::SeqCst) {
            return Err(SecretStoreError::Dismissed);
        }
        Ok(())
    }
}

impl Keyring for Arc<Shelf> {
    fn load(&self, _: VaultId, _: Prompting) -> Answer<'_, Option<Zeroizing<Vec<u8>>>> {
        Box::pin(async move {
            self.check()?;
            Ok(self.kept().map(Zeroizing::new))
        })
    }

    fn unlock(&self) -> Answer<'_, ()> {
        Box::pin(async move { self.check() })
    }

    fn store(&self, _: VaultId, key: Zeroizing<Vec<u8>>) -> Answer<'_, ()> {
        Box::pin(async move {
            self.stored.fetch_add(1, Ordering::SeqCst);
            if self.asks.load(Ordering::SeqCst) {
                pending::<()>().await;
            }
            self.check()?;
            *self.kept.lock().unwrap() = Some(key.to_vec());
            Ok(())
        })
    }

    fn delete(&self, _: VaultId) -> Answer<'_, ()> {
        Box::pin(async move {
            self.check()?;
            *self.kept.lock().unwrap() = None;
            Ok(())
        })
    }
}

/// Where a security key waits for the test.
struct Gate {
    here: blocking::Sender<()>,
    go_on: blocking::Receiver<()>,
}

/// The one security key that is plugged in.
#[derive(Default)]
struct Desk {
    /// Which key it is.
    key: Mutex<u8>,
    /// Nobody touches it.
    untouched: AtomicBool,
    /// It has its secret, and waits before it hands it over.
    gate: Mutex<Option<Gate>>,
    /// Nobody types its PIN for so long that it gives up.
    no_pin: AtomicBool,
    /// It keeps the credentials it makes.
    stores: AtomicBool,
    asked: AtomicUsize,
}

impl Desk {
    fn plug_in(&self, key: u8) {
        *self.key.lock().unwrap() = key;
    }

    /// The next answer waits: the first end hears that it is there, the second lets it go.
    fn gate(&self) -> (blocking::Receiver<()>, blocking::Sender<()>) {
        let (here, arrived) = blocking::channel();
        let (release, go_on) = blocking::channel();
        *self.gate.lock().unwrap() = Some(Gate { here, go_on });
        (arrived, release)
    }

    fn talk(
        &self,
        touch: Step,
        ask: &mut dyn Conversation,
        cancel: &Cancel,
    ) -> Result<u8, FidoError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        ask.show(touch);
        while self.untouched.load(Ordering::SeqCst) {
            if cancel.is_cancelled() {
                return Err(FidoError::Cancelled);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let mut problem = None;
        for tries_left in (1..=8).rev() {
            ask.ask_pin(PinPrompt {
                key: Some(MAKER.to_owned()),
                tries_left,
                problem,
            });
            if self.no_pin.load(Ordering::SeqCst) {
                return Err(FidoError::NoPinGiven);
            }
            loop {
                match ask.pin_answer(Duration::from_millis(2)) {
                    PinAnswer::Waiting => {}
                    PinAnswer::GivenUp => return Err(FidoError::Cancelled),
                    // What was typed cannot be read out of a `Pin`, so the first one counts as mistyped.
                    PinAnswer::Given(_) => break,
                }
            }
            if problem.is_some() {
                break;
            }
            problem = Some(PinProblem::Wrong);
        }
        let gate = self.gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.here.send(()).unwrap();
            let _ = gate.go_on.recv();
        }
        // A real key that was cancelled after its answer gives the answer.
        Ok(*self.key.lock().unwrap())
    }
}

fn secret_of(key: u8) -> SecurityKeySecret {
    SecurityKeySecret::copy_from(&[key; 32])
}

impl SecurityKeys for Arc<Desk> {
    fn is_present(&self) -> bool {
        true
    }

    fn add(
        &self,
        existing: &[Credential<'_>],
        _: Window,
        ask: &mut dyn Conversation,
        cancel: &Cancel,
    ) -> Result<Made, FidoError> {
        let key = self.talk(Step::TouchToAdd, ask, cancel)?;
        if let Some(at) = existing.iter().position(|old| old.id == [key; 16]) {
            return Err(FidoError::AlreadyAdded(Some(at)));
        }
        Ok(Made {
            credential_id: vec![key; 16],
            salt: [key; 32],
            secret: secret_of(key),
            stored: self.stores.load(Ordering::SeqCst),
        })
    }

    fn open(
        &self,
        credentials: &[Credential<'_>],
        _: Window,
        ask: &mut dyn Conversation,
        cancel: &Cancel,
    ) -> Result<(usize, SecurityKeySecret), FidoError> {
        let key = self.talk(Step::TouchForSecret(Some(0)), ask, cancel)?;
        let at = credentials.iter().position(|old| old.id == [key; 16]);
        Ok((at.ok_or(FidoError::NotThisKey)?, secret_of(key)))
    }
}

/// What [`OwnVaultEvent::Locked`] said.
struct Ended {
    reason: LockReason,
    unsaved: Option<VaultError>,
    copy: Option<OldCopy>,
    ways_in_differ: bool,
    kept_backup: Option<KeptBackup>,
    old_copies: OldCopies,
    keyring_lost: bool,
}

struct Room {
    dir: TempDir,
    vault: OwnVault,
    events: mpsc::UnboundedReceiver<OwnVaultEvent>,
    shelf: Arc<Shelf>,
    desk: Arc<Desk>,
}

fn pw(text: &str) -> SecretString {
    SecretString::from(text)
}

fn secret(text: &str) -> Secret {
    Secret::Password {
        user: Some("deploy".to_owned()),
        password: SecretBytes::copy_from(text.as_bytes()),
    }
}

impl Room {
    fn new(policy: LockPolicy) -> Self {
        Self::saving_with(policy, Vault::save_or_copy)
    }

    fn saving_with(policy: LockPolicy, save: LastSave) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (shelf, desk) = (Arc::<Shelf>::default(), Arc::<Desk>::default());
        desk.plug_in(1);
        let (vault, events) = OwnVault::with(
            dir.path().join("vault.asyc"),
            Box::new(Arc::clone(&shelf)),
            Box::new(Arc::clone(&desk)),
            || KdfParams::MINIMUM,
            save,
            policy,
            &Handle::current(),
        );
        Self {
            dir,
            vault,
            events,
            shelf,
            desk,
        }
    }

    /// With a new vault, which is open and has one credential.
    async fn open() -> Self {
        Self::open_with(LockPolicy::default()).await
    }

    async fn open_with(policy: LockPolicy) -> Self {
        Self::new(policy).with_a_vault().await
    }

    async fn with_a_vault(self) -> Self {
        let mut room = self;
        room.vault.create(pw(PASSWORD)).await.unwrap();
        assert!(matches!(
            room.events.recv().await,
            Some(OwnVaultEvent::Opened)
        ));
        let added = room
            .vault
            .add("web".to_owned(), secret("s3cret"), String::new());
        assert!(added.await.unwrap().keyring.is_none());
        room
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("vault.asyc")
    }

    fn backup(&self) -> PathBuf {
        self.dir.path().join("vault.asyc.bak")
    }

    async fn ended(&mut self) -> Ended {
        loop {
            if let OwnVaultEvent::Locked {
                reason,
                unsaved,
                copy,
                ways_in_differ,
                kept_backup,
                old_copies,
                keyring_lost,
            } = self.events.recv().await.unwrap()
            {
                return Ended {
                    reason,
                    unsaved,
                    copy,
                    ways_in_differ,
                    kept_backup,
                    old_copies,
                    keyring_lost,
                };
            }
        }
    }

    async fn locked(&mut self) -> (LockReason, Option<VaultError>) {
        let ended = self.ended().await;
        (ended.reason, ended.unsaved)
    }

    /// Adds `typed`, which the vault file does not take, as another program has written it. Returns what was
    /// in it.
    async fn type_in_vain(&self) -> Vec<u8> {
        let file = fs::read(self.path()).unwrap();
        fs::write(self.path(), b"somebody else's").unwrap();
        let added = self
            .vault
            .add("typed".to_owned(), secret("long"), String::new())
            .await;
        let Err(OwnVaultError::NotSaved(failed)) = added else {
            panic!("{added:?}");
        };
        assert!(matches!(failed.error, VaultError::ChangedOnDisk));
        file
    }

    async fn reopen(&self) {
        self.vault.open_with_password(pw(PASSWORD)).await.unwrap();
    }

    async fn names(&self) -> Vec<String> {
        let all = self.vault.credentials().await.unwrap();
        all.into_iter().map(|one| one.name).collect()
    }

    async fn key_names(&self) -> Vec<String> {
        let details = self.vault.details().await.unwrap();
        details
            .security_keys
            .into_iter()
            .map(|key| key.name)
            .collect()
    }

    fn adding(&self, name: &str) -> KeyConversation {
        self.vault
            .add_security_key(pw(PASSWORD), name.to_owned(), None)
    }

    async fn add_key(&self, name: &str) -> SecurityKeyId {
        match to_its_end(&mut self.adding(name)).await.unwrap() {
            KeyDone::Added(added) => added.value,
            other => panic!("{other:?}"),
        }
    }

    /// Returns when no conversation and no change is under way.
    async fn quiet(&self) {
        drop(self.vault.inner.key_turn.lock().await);
        drop(self.vault.inner.turn.lock().await);
        self.vault.inner.back().await;
    }
}

/// Answers every question for the PIN.
async fn to_its_end(talk: &mut KeyConversation) -> Result<KeyDone, OwnVaultError> {
    loop {
        match talk.next().await.unwrap() {
            KeyEvent::Step(_) => {}
            KeyEvent::Pin(question) => assert!(question.answer(pw(PIN))),
            KeyEvent::Done(done) => {
                assert!(talk.next().await.is_none(), "nothing comes after the end");
                return done;
            }
        }
    }
}

/// Waits for a gate without stopping the runtime.
async fn arrived(gate: blocking::Receiver<()>) {
    tokio::task::spawn_blocking(move || gate.recv().unwrap())
        .await
        .unwrap();
}

fn failed<T: fmt::Debug>(result: Result<T, OwnVaultError>) -> VaultError {
    match result.unwrap_err() {
        OwnVaultError::Vault(error) => error,
        other => panic!("{other:?}"),
    }
}

// ----- The vault's life -----

#[tokio::test]
async fn it_is_made_used_locked_and_closed() {
    let mut room = Room::new(LockPolicy::default());
    assert!(matches!(
        failed(room.vault.ways_in().await),
        VaultError::NotFound
    ));
    assert!(matches!(
        failed(room.vault.open_with_password(pw(PASSWORD)).await),
        VaultError::NotFound
    ));
    room.vault.create(pw(PASSWORD)).await.unwrap();
    assert!(room.vault.is_open());
    assert!(matches!(
        room.vault.open_with_password(pw(PASSWORD)).await,
        Err(OwnVaultError::AlreadyOpen)
    ));
    let vault = room.vault.clone();
    vault
        .add("web".to_owned(), secret("s3cret"), "note".to_owned())
        .await
        .unwrap();
    assert!(matches!(
        failed(
            vault
                .add("web".to_owned(), secret("x"), String::new())
                .await
        ),
        VaultError::Entry(EntryError::DuplicateName)
    ));

    vault.lock();
    assert!(!vault.is_open());
    assert!(matches!(room.locked().await, (LockReason::Asked, None)));
    assert!(matches!(
        vault.credentials().await,
        Err(OwnVaultError::Locked)
    ));
    assert!(matches!(vault.save().await, Err(OwnVaultError::Locked)));
    assert!(matches!(
        vault.with_credential("web", |_| ()).await,
        Err(OwnVaultError::Locked)
    ));

    assert!(matches!(
        failed(vault.open_with_password(pw("wrong")).await),
        VaultError::WrongPassword
    ));
    room.reopen().await;
    let listed = vault.credentials().await.unwrap();
    assert_eq!(listed[0].user.as_deref(), Some("deploy"));
    let taken = vault.with_credential("web", |entry| match entry.secret() {
        Secret::Password { password, .. } => password.expose_secret().to_vec(),
        _ => Vec::new(),
    });
    assert_eq!(taken.await.unwrap(), b"s3cret");

    vault
        .change_password(pw(PASSWORD), pw("another one"))
        .await
        .unwrap();
    vault.close().await;
    assert!(matches!(room.locked().await, (LockReason::Closing, None)));
    assert!(matches!(
        vault.open_with_password(pw("another one")).await,
        Err(OwnVaultError::Closed)
    ));
    let mut talk = vault.open_with_security_key(None);
    assert!(matches!(
        to_its_end(&mut talk).await,
        Err(OwnVaultError::Closed)
    ));
    drop(Vault::open_with_password(&room.path(), &pw("another one")).unwrap());
}

#[tokio::test]
async fn a_removed_credential_comes_back_until_the_lock() {
    let room = Room::open().await;
    let vault = &room.vault;
    let nothing = |error| matches!(error, VaultError::Entry(EntryError::NotFound));
    assert!(nothing(failed(vault.undo_remove().await)));
    vault.remove("web".to_owned()).await.unwrap();
    assert!(room.names().await.is_empty());
    // Its name is taken: it waits.
    vault
        .add("web".to_owned(), secret("x"), String::new())
        .await
        .unwrap();
    assert!(matches!(
        failed(vault.undo_remove().await),
        VaultError::Entry(EntryError::DuplicateName)
    ));
    vault
        .rename("web".to_owned(), "other".to_owned())
        .await
        .unwrap();
    vault.undo_remove().await.unwrap();
    assert_eq!(room.names().await, ["other", "web"]);

    vault.remove("web".to_owned()).await.unwrap();
    vault.forget_removed();
    assert!(nothing(failed(vault.undo_remove().await)));
    vault.remove("other".to_owned()).await.unwrap();
    vault.lock();
    assert!(vault.inner.state().removed.is_none());
    room.reopen().await;
    assert!(nothing(failed(vault.undo_remove().await)));
}

#[tokio::test]
async fn a_lock_wins_over_an_opening_under_way() {
    let room = Room::open().await;
    room.vault.lock();
    let (opened, ()) = tokio::join!(room.vault.open_with_password(pw(PASSWORD)), async {
        room.vault.lock();
    });
    assert!(matches!(opened, Err(OwnVaultError::Locked)));
    assert!(!room.vault.is_open());
    // Nothing is left that keeps the file.
    room.reopen().await;
}

#[tokio::test]
async fn a_lock_during_a_change_waits_for_no_other_word() {
    let mut room = Room::open().await;
    let (here, arrived_at) = blocking::channel();
    let (release, go_on) = blocking::channel::<()>();
    let vault = room.vault.clone();
    let change = tokio::spawn(async move {
        vault
            .edit(move |vault, _| {
                here.send(()).unwrap();
                go_on.recv().unwrap();
                Ok(vault.set_notes("web", "changed")?)
            })
            .await
    });
    arrived(arrived_at).await;
    room.vault.lock();
    assert!(!room.vault.is_open());
    // It is said at once, and once.
    assert!(matches!(
        room.events.recv().await,
        Some(OwnVaultEvent::Locking {
            reason: LockReason::Asked
        })
    ));
    room.vault.lock();
    assert!(room.events.try_recv().is_err());
    assert!(matches!(
        room.vault.credentials().await,
        Err(OwnVaultError::Locked)
    ));
    release.send(()).unwrap();
    // What was typed is saved all the same, and then it is locked.
    change.await.unwrap().unwrap();
    assert!(matches!(room.locked().await, (LockReason::Asked, None)));
    room.reopen().await;
    let notes = room
        .vault
        .with_credential("web", |entry| entry.notes().to_owned());
    assert_eq!(notes.await.unwrap(), "changed");
}

#[tokio::test]
async fn what_could_not_be_saved_is_kept_and_saved_by_the_lock() {
    for mended in [true, false] {
        let mut room = Room::open().await;
        let file = room.type_in_vain().await;
        let details = room.vault.details().await.unwrap();
        assert!(details.unsaved && details.changed_on_disk);
        assert_eq!(room.names().await, ["typed", "web"]);
        if mended {
            fs::write(room.path(), &file).unwrap();
        }
        room.vault.lock();
        assert!(!room.vault.is_open());
        let ended = room.ended().await;
        assert_eq!(ended.reason, LockReason::Asked);
        if mended {
            assert!(ended.unsaved.is_none(), "{:?}", ended.unsaved);
            assert!(ended.copy.is_none() && !ended.ways_in_differ);
            assert_eq!(ended.old_copies, OldCopies::default());
            room.reopen().await;
            assert_eq!(room.names().await, ["typed", "web"]);
        } else {
            assert!(matches!(ended.unsaved, Some(VaultError::ChangedOnDisk)));
            assert_eq!(fs::read(room.path()).unwrap(), b"somebody else's");
            // What was typed is beside it, and opens.
            let copy = ended.copy.unwrap();
            // The other version does not say what opens it.
            assert!(ended.ways_in_differ);
            let told = ended.old_copies.kept.iter().find(|old| old.copy == copy);
            let ways = told.unwrap().opens_with.as_ref().unwrap();
            assert!(ways.present_password && !ways.keyring && ways.security_keys.is_empty());
            let copy = Vault::open_with_password(&copy.path, &pw(PASSWORD)).unwrap();
            assert!(copy.vault.entry("typed").is_some());
        }
    }
}

/// Who changes only the user name types no secret again.
#[tokio::test]
async fn a_user_name_is_changed_and_saved_without_the_secret() {
    let room = Room::open().await;
    let seen = async || {
        let seen = room.vault.with_credential("web", |entry| {
            let Secret::Password { user, password } = entry.secret() else {
                panic!("no password");
            };
            (user.clone(), password.expose_secret().to_vec())
        });
        seen.await.unwrap()
    };
    for user in [Some("operator".to_owned()), None] {
        let changed = room.vault.set_user("web".to_owned(), user.clone()).await;
        assert!(changed.unwrap().unfinished.is_none());
        assert!(!room.vault.details().await.unwrap().unsaved);
        room.vault.lock();
        room.reopen().await;
        assert_eq!(seen().await, (user, b"s3cret".to_vec()));
    }

    // As with every change, what the file did not take stays in the open vault.
    let file = fs::read(room.path()).unwrap();
    fs::write(room.path(), b"somebody else's").unwrap();
    let user = Some("typed".to_owned());
    let changed = room.vault.set_user("web".to_owned(), user.clone()).await;
    assert!(matches!(changed, Err(OwnVaultError::NotSaved(_))));
    assert_eq!(seen().await.0, user);
    fs::write(room.path(), file).unwrap();
    room.vault.save().await.unwrap();

    room.vault.lock();
    let changed = room.vault.set_user("web".to_owned(), None).await;
    assert!(matches!(changed, Err(OwnVaultError::Locked)));
}

#[tokio::test]
async fn a_change_goes_on_when_nobody_waits_for_it() {
    let room = Room::open().await;
    tokio::select! {
        biased;
        _ = room.vault.add("left".to_owned(), secret("x"), String::new()) => panic!("too fast"),
        () = ready(()) => {}
    }
    // The change waits for its turn before this does.
    tokio::task::yield_now().await;
    room.quiet().await;
    assert_eq!(room.names().await, ["left", "web"]);
    assert!(!room.vault.details().await.unwrap().unsaved);
}

#[tokio::test]
async fn a_mistake_of_ours_locks_the_vault_and_harms_no_file() {
    let mut room = Room::open().await;
    let broken = room
        .vault
        .edit::<()>(|vault, _| {
            vault.set_notes("web", "half")?;
            panic!("a mistake")
        })
        .await;
    assert!(matches!(broken, Err(OwnVaultError::Interrupted)));
    assert!(matches!(room.locked().await, (LockReason::Failed, None)));
    room.reopen().await;
    let notes = room
        .vault
        .with_credential("web", |entry| entry.notes().to_owned());
    assert_eq!(notes.await.unwrap(), "");
}

// ----- By itself -----

fn after(minutes: u64) -> LockPolicy {
    LockPolicy {
        after: Some(Duration::from_secs(minutes * 60)),
        with_session: true,
    }
}

#[tokio::test(start_paused = true)]
async fn it_locks_itself_after_a_time_without_use() {
    let mut room = Room::open_with(after(1)).await;
    tokio::time::sleep(Duration::from_secs(50)).await;
    room.vault.used();
    tokio::time::sleep(Duration::from_secs(50)).await;
    assert!(room.vault.is_open());
    // To read is no use; a change is.
    room.vault.save().await.unwrap();
    tokio::time::sleep(Duration::from_secs(50)).await;
    assert!(room.vault.is_open());
    assert_eq!(room.names().await, ["web"]);
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(!room.vault.is_open());
    assert!(matches!(room.locked().await, (LockReason::Idle, None)));

    // And again after the next opening; a new policy counts at once.
    room.reopen().await;
    room.vault.set_policy(LockPolicy {
        after: None,
        with_session: true,
    });
    tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
    assert!(room.vault.is_open());
    room.vault.set_policy(after(5));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(matches!(room.locked().await, (LockReason::Idle, None)));
}

#[tokio::test(start_paused = true)]
async fn the_time_the_computer_slept_counts() {
    let mut room = Room::open_with(after(15)).await;
    // The timer stood still; the clock on the wall went on.
    let woken = SystemTime::now() - Duration::from_secs(3600);
    room.vault.inner.state().used.1 = woken;
    tokio::time::sleep(LOOK_EVERY + Duration::from_secs(1)).await;
    assert!(matches!(room.locked().await, (LockReason::Idle, None)));
}

#[tokio::test]
async fn it_locks_with_the_session_if_the_user_wants_it() {
    let mut room = Room::open().await;
    room.vault.session_locked();
    assert!(!room.vault.is_open());
    assert!(matches!(room.locked().await, (LockReason::Session, None)));
    room.reopen().await;
    room.vault.set_policy(LockPolicy {
        with_session: false,
        ..LockPolicy::default()
    });
    room.vault.session_locked();
    assert!(room.vault.is_open());
}

// ----- Security keys -----

#[tokio::test]
async fn a_security_key_is_added_opens_is_renamed_and_removed() {
    let mut room = Room::open().await;
    let mut talk = room.adding("Blue key");
    assert!(matches!(
        talk.next().await,
        Some(KeyEvent::Step(KeyStep::TouchToAdd))
    ));
    let Some(KeyEvent::Pin(question)) = talk.next().await else {
        panic!("no question");
    };
    assert_eq!((question.tries_left, question.trouble), (8, None));
    assert_eq!(question.key.as_deref(), Some(MAKER));
    assert!(question.answer(pw("mistyped")));
    let Some(KeyEvent::Pin(question)) = talk.next().await else {
        panic!("no second question");
    };
    assert_eq!(
        (question.tries_left, question.trouble),
        (7, Some(PinTrouble::Wrong))
    );
    assert!(question.answer(pw(PIN)));
    let Ok(KeyDone::Added(added)) = to_its_end(&mut talk).await else {
        panic!("not added");
    };
    let blue = added.value;
    assert_eq!(room.key_names().await, ["Blue key"]);
    assert!(matches!(
        to_its_end(&mut room.adding("Again")).await,
        Err(OwnVaultError::SecurityKey(SecurityKeyError::AddedAlready { name: Some(name) }))
            if name == "Blue key"
    ));

    room.vault.lock();
    let ways = room.vault.ways_in().await.unwrap();
    assert_eq!(ways.security_keys, ["Blue key"]);
    let mut talk = room.vault.open_with_security_key(None);
    assert!(matches!(
        talk.next().await,
        Some(KeyEvent::Step(KeyStep::Touch { key: Some(name) })) if name == "Blue key"
    ));
    assert!(matches!(
        to_its_end(&mut talk).await,
        Ok(KeyDone::Opened(_))
    ));
    assert_eq!(room.names().await, ["web"]);
    // It is open: no key is asked.
    let asked = room.desk.asked.load(Ordering::SeqCst);
    let mut talk = room.vault.open_with_security_key(None);
    assert!(matches!(
        to_its_end(&mut talk).await,
        Err(OwnVaultError::AlreadyOpen)
    ));
    assert_eq!(room.desk.asked.load(Ordering::SeqCst), asked);

    room.vault
        .rename_security_key(blue, "Mine".to_owned())
        .await
        .unwrap();
    // Two older versions beside it: one that has the key, and one that cannot be read.
    let beside = |name: &str| room.dir.path().join(format!("vault.asyc.{name}"));
    fs::copy(room.path(), beside("kept-1")).unwrap();
    fs::write(beside("damaged-2"), b"nothing").unwrap();
    assert!(matches!(
        failed(room.vault.remove_security_key(pw("wrong"), blue).await),
        VaultError::WrongPassword
    ));
    let removed = room
        .vault
        .remove_security_key(pw(PASSWORD), blue)
        .await
        .unwrap();
    let mut certain: Vec<_> = removed.value.iter().map(|old| old.certain).collect();
    certain.sort_unstable();
    assert_eq!(certain, [false, true]);
    let copies = removed.value.into_iter().map(|old| old.copy.path);
    // The vault file is no old copy, whoever asks.
    let paths: BTreeSet<_> = copies.chain([room.path()]).collect();
    assert_eq!(room.vault.remove_old_copies(paths).await.unwrap(), 2);
    assert_eq!(room.vault.old_copies().await.unwrap(), OldCopies::default());
    assert!(room.path().exists());

    room.vault.lock();
    let mut talk = room.vault.open_with_security_key(None);
    assert!(matches!(
        failed(to_its_end(&mut talk).await),
        VaultError::NoSecurityKeySlot
    ));
    assert!(matches!(room.locked().await.0, LockReason::Asked));
}

#[tokio::test]
async fn nobody_touches_a_key_for_nothing() {
    let room = Room::open().await;
    room.add_key("Blue key").await;
    let asked = room.desk.asked.load(Ordering::SeqCst);
    let mut wrong = room
        .vault
        .add_security_key(pw("wrong"), "Red key".to_owned(), None);
    assert!(matches!(
        failed(to_its_end(&mut wrong).await),
        VaultError::WrongPassword
    ));
    assert!(matches!(
        failed(to_its_end(&mut room.adding("Blue key")).await),
        VaultError::DuplicateSecurityKeyName
    ));
    room.vault.lock();
    assert!(matches!(
        to_its_end(&mut room.adding("Red key")).await,
        Err(OwnVaultError::Locked)
    ));
    assert_eq!(room.desk.asked.load(Ordering::SeqCst), asked);
    // A key of somebody else.
    room.desk.plug_in(9);
    let mut talk = room.vault.open_with_security_key(None);
    assert!(matches!(
        to_its_end(&mut talk).await,
        Err(OwnVaultError::SecurityKey(SecurityKeyError::NotOfThisVault))
    ));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Cancel,
    GoAway,
    Lock,
    Session,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// The key blinks.
    Touch,
    /// The question for the PIN is on the screen.
    Pin,
    /// The key has given its secret; nothing is written yet.
    Secret,
}

/// However a conversation is ended, and wherever it is: it ends at once, and the vault is as it was.
#[tokio::test]
async fn a_conversation_that_is_ended_leaves_nothing() {
    for end in [
        End::Cancel,
        End::GoAway,
        End::Lock,
        End::Session,
        End::Close,
    ] {
        for at in [At::Touch, At::Pin, At::Secret] {
            let why = format!("{end:?} at {at:?}");
            let room = Room::open().await;
            let file = fs::read(room.path()).unwrap();
            room.desk.untouched.store(at == At::Touch, Ordering::SeqCst);
            let gate = (at == At::Secret).then(|| room.desk.gate());
            let mut talk = room.adding("Blue key");
            let mut question = None;
            let mut release = None;
            match at {
                At::Touch => {
                    let step = talk.next().await;
                    assert!(matches!(step, Some(KeyEvent::Step(_))), "{why}");
                }
                At::Pin => {
                    while question.is_none() {
                        if let Some(KeyEvent::Pin(asked)) = talk.next().await {
                            question = Some(asked);
                        }
                    }
                }
                At::Secret => {
                    let (here, go_on) = gate.unwrap();
                    release = Some(go_on);
                    for _ in 0..2 {
                        loop {
                            if let Some(KeyEvent::Pin(asked)) = talk.next().await {
                                assert!(asked.answer(pw(PIN)), "{why}");
                                break;
                            }
                        }
                    }
                    arrived(here).await;
                }
            }
            let mut talk = Some(talk);
            match end {
                End::Cancel => talk.as_ref().unwrap().cancel(),
                End::GoAway => drop(talk.take()),
                End::Lock => room.vault.lock(),
                End::Session => room.vault.session_locked(),
                End::Close => {
                    let ((), ()) = tokio::join!(room.vault.close(), async {
                        drop(release.take());
                    });
                }
            }
            if let Some(mut question) = question {
                // The dialog goes, and what is typed into it after that reaches nobody.
                question.over().await;
                assert!(!question.answer(pw(PIN)), "{why}");
            }
            drop(release);
            if let Some(talk) = &mut talk {
                let done = to_its_end(talk).await;
                let right = match end {
                    End::Cancel | End::GoAway => matches!(done, Err(OwnVaultError::Cancelled)),
                    End::Lock | End::Session => matches!(done, Err(OwnVaultError::Locked)),
                    End::Close => matches!(done, Err(OwnVaultError::Closed)),
                };
                assert!(right, "{why}: {done:?}");
            }
            room.quiet().await;
            assert_eq!(fs::read(room.path()).unwrap(), file, "{why}");
            if matches!(end, End::Cancel | End::GoAway) {
                assert!(room.key_names().await.is_empty(), "{why}");
                assert!(!room.vault.details().await.unwrap().unsaved, "{why}");
            } else {
                assert!(!room.vault.is_open(), "{why}");
            }
            assert!(room.vault.inner.state().talk.is_none(), "{why}");
        }
    }
}

/// The key derivation of an addition takes a second: to cancel or to lock in it takes the key back.
#[tokio::test]
async fn an_addition_ended_before_its_save_is_taken_back() {
    for lock in [false, true] {
        let mut room = Room::open().await;
        let file = fs::read(room.path()).unwrap();
        let (stop, inner) = (Stop::new(), Arc::clone(&room.vault.inner));
        let (ending, at) = (stop.clone(), Arc::clone(&inner));
        let changed = inner
            .change_ways_in(room.vault.inner.epoch(), Some(stop), move |vault| {
                let id = vault.add_security_key(
                    &pw(PASSWORD),
                    &NewSecurityKey {
                        name: "Blue key",
                        salt: [1; 32],
                        credential_id: &[1; 16],
                        secret: &secret_of(1),
                    },
                )?;
                if lock {
                    at.lock(LockReason::Asked);
                } else {
                    ending.stop(Why::Cancelled);
                }
                Ok(id)
            })
            .await;
        if lock {
            assert!(matches!(changed, Err(OwnVaultError::Locked)), "{changed:?}");
            assert!(matches!(room.locked().await, (LockReason::Asked, None)));
            room.reopen().await;
        } else {
            assert!(
                matches!(changed, Err(OwnVaultError::Cancelled)),
                "{changed:?}"
            );
        }
        assert_eq!(fs::read(room.path()).unwrap(), file);
        assert!(room.key_names().await.is_empty());
    }
}

#[tokio::test]
async fn a_question_that_nobody_answers_ends_the_conversation() {
    let room = Room::open().await;
    let mut talk = room.adding("Blue key");
    loop {
        match talk.next().await.unwrap() {
            KeyEvent::Step(_) => {}
            KeyEvent::Pin(question) => drop(question),
            KeyEvent::Done(done) => {
                assert!(matches!(done, Err(OwnVaultError::Cancelled)), "{done:?}");
                break;
            }
        }
    }
    assert!(room.key_names().await.is_empty());
}

#[tokio::test]
async fn only_one_conversation_at_a_time() {
    let room = Room::open().await;
    room.add_key("Blue key").await;
    room.vault.lock();
    room.desk.untouched.store(true, Ordering::SeqCst);
    let mut first = room.vault.open_with_security_key(None);
    assert!(matches!(first.next().await, Some(KeyEvent::Step(_))));
    let mut second = room.vault.open_with_security_key(None);
    assert!(matches!(
        to_its_end(&mut first).await,
        Err(OwnVaultError::Cancelled)
    ));
    assert!(matches!(second.next().await, Some(KeyEvent::Step(_))));
    // The user types the password instead.
    room.reopen().await;
    assert!(matches!(
        to_its_end(&mut second).await,
        Err(OwnVaultError::Cancelled)
    ));
    assert!(room.vault.is_open());
}

#[tokio::test]
async fn a_lock_ends_an_opening_with_a_key_that_has_answered() {
    let room = Room::open().await;
    room.add_key("Blue key").await;
    room.vault.lock();
    let (here, release) = room.desk.gate();
    let mut talk = room.vault.open_with_security_key(None);
    let (done, ()) = tokio::join!(to_its_end(&mut talk), async {
        arrived(here).await;
        room.vault.lock();
        release.send(()).unwrap();
    });
    assert!(matches!(done, Err(OwnVaultError::Locked)), "{done:?}");
    assert!(!room.vault.is_open());
}

/// Between the questions and the save the vault is free: what happens to it then is not lost, and not
/// overwritten.
#[tokio::test]
async fn what_changes_while_the_key_is_touched_is_not_lost() {
    // Somebody else writes the file.
    let room = Room::open().await;
    let file = fs::read(room.path()).unwrap();
    let (here, release) = room.desk.gate();
    let mut talk = room.adding("Blue key");
    let (done, ()) = tokio::join!(to_its_end(&mut talk), async {
        arrived(here).await;
        fs::write(room.path(), b"somebody else's").unwrap();
        // And the user's own change cannot be saved over it.
        let typed = room
            .vault
            .add("typed".to_owned(), secret("x"), String::new());
        assert!(matches!(typed.await, Err(OwnVaultError::NotSaved(_))));
        release.send(()).unwrap();
    });
    assert!(matches!(failed(done), VaultError::ChangedOnDisk));
    assert_eq!(fs::read(room.path()).unwrap(), b"somebody else's");
    assert!(room.key_names().await.is_empty());
    assert_eq!(room.names().await, ["typed", "web"]);
    fs::write(room.path(), file).unwrap();
    room.vault.save().await.unwrap();

    // The user changes the vault, which is saved, and the key is added to what is there then.
    let (here, release) = room.desk.gate();
    let mut talk = room.adding("Blue key");
    let (done, ()) = tokio::join!(to_its_end(&mut talk), async {
        arrived(here).await;
        room.vault.remove("typed".to_owned()).await.unwrap();
        release.send(()).unwrap();
    });
    let Ok(KeyDone::Added(added)) = done else {
        panic!("{done:?}");
    };
    assert_eq!(room.names().await, ["web"]);

    // The name is given to another key meanwhile.
    room.desk.plug_in(2);
    let (here, release) = room.desk.gate();
    let mut talk = room.adding("Red key");
    let (done, ()) = tokio::join!(to_its_end(&mut talk), async {
        arrived(here).await;
        let renamed = room
            .vault
            .rename_security_key(added.value, "Red key".to_owned());
        renamed.await.unwrap();
        release.send(()).unwrap();
    });
    assert!(matches!(failed(done), VaultError::DuplicateSecurityKeyName));
    assert_eq!(room.key_names().await, ["Red key"]);
}

// ----- The keyring -----

#[tokio::test]
async fn the_keyring_follows_the_vault() {
    let room = Room::open().await;
    let vault = &room.vault;
    // No keyring: nothing is changed.
    room.shelf.refuses.store(true, Ordering::SeqCst);
    assert!(matches!(
        vault.turn_on_keyring(pw(PASSWORD)).await,
        Err(OwnVaultError::Keyring(SecretStoreError::Dismissed))
    ));
    assert!(!vault.details().await.unwrap().keyring);
    room.shelf.refuses.store(false, Ordering::SeqCst);
    assert!(
        vault
            .turn_on_keyring(pw(PASSWORD))
            .await
            .unwrap()
            .keyring
            .is_none()
    );
    let first = room.shelf.kept().unwrap();
    vault.lock();
    vault.open_with_keyring(Prompting::Never).await.unwrap();

    // A removed security key gives the vault a new key, and the keyring one too.
    let blue = room.add_key("Blue key").await;
    assert_eq!(room.shelf.kept().unwrap(), first);
    room.shelf.refuses.store(true, Ordering::SeqCst);
    let removed = vault.remove_security_key(pw(PASSWORD), blue).await.unwrap();
    assert!(matches!(
        removed.keyring,
        Some(OwnVaultError::Keyring(SecretStoreError::Dismissed))
    ));
    assert!(vault.details().await.unwrap().keyring_waits);
    assert!(matches!(
        vault.retry_keyring().await,
        Err(OwnVaultError::Keyring(SecretStoreError::Dismissed))
    ));
    // The next change asks again.
    room.shelf.refuses.store(false, Ordering::SeqCst);
    assert!(vault.save().await.unwrap().keyring.is_none());
    assert!(!vault.details().await.unwrap().keyring_waits);
    assert_ne!(room.shelf.kept().unwrap(), first);
    vault.retry_keyring().await.unwrap();
    vault.lock();
    vault.open_with_keyring(Prompting::Never).await.unwrap();

    // The keyring lost it.
    *room.shelf.kept.lock().unwrap() = None;
    vault.lock();
    assert!(matches!(
        vault.open_with_keyring(Prompting::Allowed).await,
        Err(OwnVaultError::KeyringHasNoKey)
    ));
    room.reopen().await;
    vault.set_up_keyring_again(pw(PASSWORD)).await.unwrap();
    vault.lock();
    vault.open_with_keyring(Prompting::Never).await.unwrap();

    assert!(vault.turn_off_keyring(pw(PASSWORD)).await.unwrap().value);
    assert!(room.shelf.kept().is_none());
    vault.lock();
    assert!(matches!(
        failed(vault.open_with_keyring(Prompting::Never).await),
        VaultError::NoKeyringSlot
    ));
}

#[tokio::test]
async fn a_keyring_that_asks_holds_up_nothing_and_the_lock_takes_its_key_away() {
    let mut room = Room::open().await;
    room.shelf.asks.store(true, Ordering::SeqCst);
    let vault = room.vault.clone();
    let turning_on = tokio::spawn(async move { vault.turn_on_keyring(pw(PASSWORD)).await });
    while room.shelf.stored.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let added = room
        .vault
        .add("meanwhile".to_owned(), secret("x"), String::new())
        .await
        .unwrap();
    assert!(added.keyring.is_none());
    assert_eq!(room.shelf.stored.load(Ordering::SeqCst), 1);

    room.vault.lock();
    assert!(matches!(room.locked().await, (LockReason::Asked, None)));
    let turned_on = turning_on.await.unwrap().unwrap();
    assert!(matches!(turned_on.keyring, Some(OwnVaultError::Locked)));
    assert!(room.shelf.kept().is_none());
    // The password opens it as before.
    room.reopen().await;
    assert_eq!(room.names().await, ["meanwhile", "web"]);
}

// ----- Nothing is told -----

#[tokio::test]
async fn nothing_secret_and_no_name_is_printed() {
    let mut room = Room::open().await;
    let mut printed = String::new();
    let mut talk = room.adding("Blue key");
    printed += &format!("{talk:?}{:?}", room.vault);
    loop {
        let event = talk.next().await.unwrap();
        printed += &format!("{event:?}");
        match event {
            KeyEvent::Pin(question) => assert!(question.answer(pw(PIN))),
            KeyEvent::Done(done) => {
                done.unwrap();
                break;
            }
            KeyEvent::Step(_) => {}
        }
    }
    let again = to_its_end(&mut room.adding("Again")).await.unwrap_err();
    printed += &format!("{again:?}{again}");
    printed += &format!("{:?}", room.vault.credentials().await.unwrap());
    printed += &format!("{:?}", room.vault.details().await.unwrap());
    printed += &format!("{:?}", room.vault.ways_in().await.unwrap());
    fs::copy(room.path(), room.dir.path().join("vault.asyc.kept-1")).unwrap();
    let copies = room.vault.old_copies().await.unwrap();
    let ways = copies.kept[0].opens_with.as_ref().unwrap();
    assert_eq!(ways.security_keys, ["Blue key"]);
    printed += &format!("{copies:?}");
    room.type_in_vain().await;
    printed += &format!("{:?}", room.vault.save_over().await.unwrap());
    fs::write(room.path(), b"somebody else's").unwrap();
    room.vault
        .add("more".to_owned(), secret("s3cret"), String::new())
        .await
        .unwrap_err();
    room.vault.lock();
    loop {
        let event = room.events.recv().await.unwrap();
        printed += &format!("{event:?}");
        if let OwnVaultEvent::Locked { copy, .. } = event {
            fs::copy(copy.unwrap().path, room.path()).unwrap();
            break;
        }
    }
    room.desk.plug_in(9);
    let mut talk = room.vault.open_with_security_key(None);
    let error = to_its_end(&mut talk).await.unwrap_err();
    printed += &format!("{error:?}{error}");
    let error = room
        .vault
        .open_with_password(pw("wrong-pass"))
        .await
        .unwrap_err();
    printed += &format!("{error:?}{error}");
    let folder = room.dir.path().to_str().unwrap();
    for secret in [
        PASSWORD,
        PIN,
        "s3cret",
        "wrong-pass",
        "deploy",
        "web",
        "Blue key",
        folder,
    ] {
        assert!(!printed.contains(secret), "{secret} is in {printed}");
    }
}
