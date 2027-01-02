//! What goes wrong around the own vault, and what the user has left then: after sleep, when a save or a lock
//! fails, without the password, without a credential store; and credentials taken elsewhere.

use asya_connect_vault::{KeptReason, PasswordStrength, Taken};

use super::*;

const NEW_PASSWORD: &str = "quiet marble";

/// The file of a vault that is not this one.
fn other_vault() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.asyc");
    drop(Vault::create(&path, &pw(NEW_PASSWORD), KdfParams::MINIMUM).unwrap());
    fs::read(path).unwrap()
}

/// Another Asya Connect at the vault of `room`.
fn another(
    room: &Room,
    keyring: Box<dyn Keyring>,
    params: fn() -> KdfParams,
) -> (OwnVault, mpsc::UnboundedReceiver<OwnVaultEvent>) {
    OwnVault::with(
        room.path(),
        keyring,
        Box::new(Arc::clone(&room.desk)),
        params,
        Vault::save_or_copy,
        LockPolicy::default(),
        &Handle::current(),
    )
}

// ----- The time limit -----

#[derive(Debug, Clone, Copy)]
enum Use {
    Key,
    Edit,
    Lend,
    List,
    Policy,
}

/// The timer is late, as after sleep: the first use comes before its next look.
#[tokio::test]
async fn whoever_comes_after_its_time_finds_it_locked() {
    for by_the_wall in [true, false] {
        for first in [Use::Key, Use::Edit, Use::Lend, Use::List, Use::Policy] {
            let why = format!("{first:?}, by the wall: {by_the_wall}");
            let mut room = Room::open_with(after(1)).await;
            let file = fs::read(room.path()).unwrap();
            {
                let mut state = room.vault.inner.state();
                if by_the_wall {
                    state.used.1 = SystemTime::now() - Duration::from_secs(3600);
                } else {
                    state.used.0 = Instant::now() - Duration::from_secs(61);
                }
            }
            match first {
                Use::Key => room.vault.used(),
                Use::Edit => {
                    let edited = room.vault.set_notes("web".to_owned(), "x".to_owned());
                    assert!(matches!(edited.await, Err(OwnVaultError::Locked)), "{why}");
                }
                Use::Lend => {
                    let lent = room.vault.with_credential("web", |_| ());
                    assert!(matches!(lent.await, Err(OwnVaultError::Locked)), "{why}");
                }
                Use::List => {
                    let listed = room.vault.credentials().await;
                    assert!(matches!(listed, Err(OwnVaultError::Locked)), "{why}");
                }
                Use::Policy => room.vault.set_policy(LockPolicy {
                    after: None,
                    with_session: true,
                }),
            }
            assert!(!room.vault.is_open(), "{why}");
            let ended = room.ended().await;
            assert_eq!(ended.reason, LockReason::Idle, "{why}");
            assert_eq!(fs::read(room.path()).unwrap(), file, "{why}");
            // The time does not begin anew for a vault that is locked.
            room.vault.used();
            assert!(!room.vault.is_open(), "{why}");
            room.reopen().await;
            assert!(room.vault.is_open(), "{why}");
        }
    }
}

// ----- Saves and locks that fail -----

#[tokio::test]
async fn what_the_keyring_did_not_get_is_told_with_a_save_that_fails() {
    let mut room = Room::open().await;
    room.vault.turn_on_keyring(pw(PASSWORD)).await.unwrap();
    let blue = room.add_key("Blue key").await;
    room.shelf.refuses.store(true, Ordering::SeqCst);
    let removed = room.vault.remove_security_key(pw(PASSWORD), blue).await;
    assert!(removed.unwrap().keyring.is_some());

    let file = room.type_in_vain().await;
    let Err(OwnVaultError::NotSaved(failed)) = room.vault.save().await else {
        panic!("saved");
    };
    assert!(matches!(
        failed.keyring,
        Some(OwnVaultError::Keyring(SecretStoreError::Dismissed))
    ));
    room.vault.lock();
    let ended = room.ended().await;
    assert!(ended.keyring_lost && ended.copy.is_some());

    // As it was said: the keyring opens it no more, until it is set up again.
    fs::write(room.path(), file).unwrap();
    room.shelf.refuses.store(false, Ordering::SeqCst);
    assert!(
        room.vault
            .open_with_keyring(Prompting::Never)
            .await
            .is_err()
    );
    room.reopen().await;
    room.vault.set_up_keyring_again(pw(PASSWORD)).await.unwrap();
    room.vault.lock();
    assert!(!room.ended().await.keyring_lost);
    room.vault
        .open_with_keyring(Prompting::Never)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_backup_that_was_moved_is_told_however_the_change_ends() {
    let mut room = Room::open().await;
    let is_told = |kept: Option<KeptBackup>| {
        let kept = kept.unwrap();
        assert_eq!(kept.reason, KeptReason::OtherVault);
        assert!(kept.path.exists());
    };
    // The save got as far as the backup.
    fs::write(room.backup(), other_vault()).unwrap();
    let inner = Arc::clone(&room.vault.inner);
    let epoch = inner.epoch();
    let changed = Arc::clone(&inner)
        .change::<()>(epoch, Talk::IfFree, |vault, _| {
            vault.set_notes("web", "one")?;
            let _ = vault.save()?;
            Err(not_saved(VaultError::ChangedOnDisk))
        })
        .await;
    let Err(OwnVaultError::NotSaved(failed)) = changed else {
        panic!("{changed:?}");
    };
    is_told(failed.kept_backup);

    // The change was taken back: its error says nothing of a backup.
    fs::write(room.backup(), other_vault()).unwrap();
    let changed = inner
        .change::<()>(epoch, Talk::IfFree, |vault, _| {
            vault.set_notes("web", "two")?;
            let _ = vault.save()?;
            Err(OwnVaultError::Cancelled)
        })
        .await;
    assert!(matches!(changed, Err(OwnVaultError::Cancelled)));
    let Some(OwnVaultEvent::KeptBackup(kept)) = room.events.recv().await else {
        panic!("nothing was told");
    };
    is_told(Some(kept));

    // The save of a lock.
    let file = room.type_in_vain().await;
    fs::write(room.path(), file).unwrap();
    fs::write(room.backup(), other_vault()).unwrap();
    room.vault.lock();
    let ended = room.ended().await;
    assert!(ended.unsaved.is_none(), "{:?}", ended.unsaved);
    is_told(ended.kept_backup);
}

#[tokio::test]
async fn a_change_that_may_count_is_told_with_what_it_made() {
    let room = Room::open().await;
    // The vault file is replaced, and then the backup cannot be.
    fs::remove_file(room.backup()).unwrap();
    fs::create_dir(room.backup()).unwrap();
    let changed = room
        .vault
        .change_password(pw(PASSWORD), pw(NEW_PASSWORD))
        .await
        .unwrap();
    assert!(
        matches!(changed.unfinished, Some(VaultError::NotAFile(_))),
        "{:?}",
        changed.unfinished
    );
    assert_eq!(changed.saved, Saved::Unconfirmed);
    assert!(room.vault.details().await.unwrap().unsaved);
    fs::remove_dir(room.backup()).unwrap();
    assert!(room.vault.save().await.unwrap().unfinished.is_none());
    room.vault.lock();
    assert!(matches!(
        failed(room.vault.open_with_password(pw(PASSWORD)).await),
        VaultError::WrongPassword
    ));
    room.vault
        .open_with_password(pw(NEW_PASSWORD))
        .await
        .unwrap();
}

#[tokio::test]
async fn the_user_can_choose_this_version() {
    let room = Room::open().await;
    let older = fs::read(room.path()).unwrap();
    let add = |name: &str| room.vault.add(name.to_owned(), secret("x"), String::new());
    add("second").await.unwrap();
    // Something that keeps folders in step puts the older file back.
    fs::write(room.path(), &older).unwrap();
    assert!(matches!(
        add("typed").await,
        Err(OwnVaultError::NotSaved(_))
    ));
    assert!(room.vault.details().await.unwrap().changed_on_disk);

    let over = room.vault.save_over().await.unwrap().value;
    let other = over.other.unwrap();
    assert_eq!(fs::read(&other.path).unwrap(), older);
    assert!(!over.ways_in_differ);
    let details = room.vault.details().await.unwrap();
    assert!(!details.changed_on_disk && !details.unsaved && !details.ways_in_differ);
    assert!(over.old_copies.kept.iter().any(|old| old.copy == other));
    assert_eq!(room.vault.old_copies().await.unwrap(), over.old_copies);
    room.vault.lock();
    room.reopen().await;
    assert_eq!(room.names().await, ["second", "typed", "web"]);
}

/// The other version has a new password: to save over it makes the old one count again, which is said before
/// and after, and what opens the copy that is kept too.
#[tokio::test]
async fn an_old_password_that_comes_back_is_told() {
    let mut room = Room::open().await;
    room.add_key("Blue key").await;
    let change_elsewhere = || {
        let elsewhere = tempfile::tempdir().unwrap();
        let file = elsewhere.path().join("vault.asyc");
        fs::copy(room.path(), &file).unwrap();
        let mut other = Vault::open_with_password(&file, &pw(PASSWORD))
            .unwrap()
            .vault;
        other
            .change_password(&pw(PASSWORD), &pw(NEW_PASSWORD), KdfParams::MINIMUM)
            .unwrap();
        other.save().unwrap();
        drop(other);
        fs::copy(&file, room.path()).unwrap();
    };
    let note = |text: &str| room.vault.set_notes("web".to_owned(), text.to_owned());
    change_elsewhere();
    assert!(!room.vault.details().await.unwrap().ways_in_differ);
    assert!(matches!(
        note("typed").await,
        Err(OwnVaultError::NotSaved(_))
    ));
    let details = room.vault.details().await.unwrap();
    assert!(details.changed_on_disk && details.ways_in_differ);
    let over = room.vault.save_over().await.unwrap().value;
    assert!(over.ways_in_differ);
    assert!(!room.vault.details().await.unwrap().ways_in_differ);
    let other = over.other.unwrap();
    let told = over.old_copies.kept.iter().find(|old| old.copy == other);
    let ways = told.unwrap().opens_with.clone().unwrap();
    assert_eq!(ways.security_keys, ["Blue key"]);
    assert!(!ways.present_password && !ways.removed_security_key);

    // A lock leaves the other version in its place, and what was typed beside it.
    change_elsewhere();
    assert!(matches!(
        note("more").await,
        Err(OwnVaultError::NotSaved(_))
    ));
    room.vault.lock();
    let ended = room.ended().await;
    assert!(ended.ways_in_differ);
    let copy = ended.copy.unwrap();
    assert!(ended.old_copies.kept.iter().any(|old| old.copy == copy));
    assert!(matches!(
        failed(room.vault.open_with_password(pw(PASSWORD)).await),
        VaultError::WrongPassword
    ));
}

#[tokio::test]
async fn a_mistake_in_the_last_save_leaves_nobody_waiting() {
    let mut room = Room::saving_with(LockPolicy::default(), |_| panic!("a mistake"))
        .with_a_vault()
        .await;
    let file = room.type_in_vain().await;
    fs::write(room.path(), file).unwrap();
    room.vault.lock();
    assert_eq!(room.ended().await.reason, LockReason::Failed);
    room.quiet().await;
    // It can be opened again, and is as it was last saved.
    room.reopen().await;
    assert_eq!(room.names().await, ["web"]);
}

#[tokio::test]
async fn closing_waits_for_a_slow_save_and_not_for_ever() {
    let slow: LastSave = |vault| {
        std::thread::sleep(Duration::from_millis(500));
        vault.save_or_copy()
    };
    let stuck: LastSave = |vault| {
        std::thread::sleep(CLOSING_SAVE + Duration::from_secs(2));
        vault.save_or_copy()
    };
    for (save, in_time) in [(slow, true), (stuck, false)] {
        let mut room = Room::saving_with(LockPolicy::default(), save)
            .with_a_vault()
            .await;
        let file = room.type_in_vain().await;
        fs::write(room.path(), file).unwrap();
        room.vault.close().await;
        assert!(matches!(
            room.events.try_recv(),
            Ok(OwnVaultEvent::Locking {
                reason: LockReason::Closing
            })
        ));
        if !in_time {
            assert!(room.events.try_recv().is_err(), "it is still saving");
        }
        let ended = room.ended().await;
        assert_eq!(ended.reason, LockReason::Closing);
        assert!(ended.unsaved.is_none());
        let opened = Vault::open_with_password(&room.path(), &pw(PASSWORD)).unwrap();
        assert!(opened.vault.entry("typed").is_some());
    }
}

// ----- The password -----

#[tokio::test]
async fn a_new_password_has_a_least_length_and_an_old_one_none() {
    let room = Room::new(LockPolicy::default());
    let too_short = |error| matches!(error, VaultError::PasswordTooShort { min: 8 });
    assert!(too_short(failed(room.vault.create(pw("seven77")).await)));
    assert!(!room.path().exists());
    let room = Room::open().await;
    let changed = room.vault.change_password(pw(PASSWORD), pw("seven77"));
    assert!(too_short(failed(changed.await)));
    room.vault.lock();
    assert!(matches!(
        failed(room.vault.open_with_password(pw("seven77")).await),
        VaultError::WrongPassword
    ));
    room.reopen().await;
    let advice = OwnVault::password_advice(&pw("password"));
    assert_eq!(advice.strength, PasswordStrength::Weak);
}

#[tokio::test]
async fn it_is_known_whether_the_password_was_given() {
    let room = Room::open().await;
    let vault = &room.vault;
    let confirmed = async || vault.details().await.unwrap().password_confirmed;
    assert!(confirmed().await, "it was just chosen");
    vault.turn_on_keyring(pw(PASSWORD)).await.unwrap();
    vault.lock();
    vault.open_with_keyring(Prompting::Never).await.unwrap();
    assert!(!confirmed().await);
    assert!(matches!(
        failed(vault.check_password(pw("wrong")).await),
        VaultError::WrongPassword
    ));
    assert!(!confirmed().await);
    vault.check_password(pw(PASSWORD)).await.unwrap();
    assert!(confirmed().await);

    vault.lock();
    assert!(!vault.inner.state().password_confirmed);
    vault.open_with_keyring(Prompting::Never).await.unwrap();
    room.add_key("Blue key").await;
    assert!(confirmed().await, "the addition asked for it");
}

#[tokio::test]
async fn a_forgotten_password_is_replaced_with_a_security_key_only() {
    let room = Room::open().await;
    let vault = &room.vault;
    let reset = async |new: &str| {
        let mut talk = vault.reset_password_with_security_key(pw(new), None);
        to_its_end(&mut talk).await
    };
    assert!(matches!(
        failed(reset(NEW_PASSWORD).await),
        VaultError::NoSecurityKeySlot
    ));
    room.add_key("Blue key").await;
    let asked = room.desk.asked.load(Ordering::SeqCst);
    assert!(matches!(
        failed(reset("seven77").await),
        VaultError::PasswordTooShort { .. }
    ));
    assert_eq!(room.desk.asked.load(Ordering::SeqCst), asked);
    let file = fs::read(room.path()).unwrap();
    room.desk.plug_in(9);
    assert!(matches!(
        reset(NEW_PASSWORD).await,
        Err(OwnVaultError::SecurityKey(SecurityKeyError::NotOfThisVault))
    ));
    assert_eq!(fs::read(room.path()).unwrap(), file);

    room.desk.plug_in(1);
    assert!(matches!(
        reset(NEW_PASSWORD).await,
        Ok(KeyDone::PasswordReset(Changed {
            unfinished: None,
            ..
        }))
    ));
    vault.lock();
    assert!(matches!(
        reset("one more of mine").await,
        Err(OwnVaultError::Locked)
    ));
    assert!(matches!(
        failed(vault.open_with_password(pw(PASSWORD)).await),
        VaultError::WrongPassword
    ));
    vault.open_with_password(pw(NEW_PASSWORD)).await.unwrap();
    vault.lock();
    let mut talk = vault.open_with_security_key(None);
    to_its_end(&mut talk).await.unwrap();
}

#[tokio::test]
async fn a_cheap_password_slot_is_raised_by_the_next_save() {
    const HIGHER_KIB: u32 = 128 * 1024;
    let room = Room::open().await;
    room.vault.close().await;
    let (vault, _events) = another(&room, Box::new(Arc::clone(&room.shelf)), || {
        KdfParams::new(HIGHER_KIB, 3).unwrap()
    });
    vault.open_with_password(pw(PASSWORD)).await.unwrap();
    let wanted = KdfParams::new(HIGHER_KIB, 3).unwrap();
    // The higher costs are worked out meanwhile.
    let raised = async {
        for count in 0_u32.. {
            vault
                .set_notes("web".to_owned(), count.to_string())
                .await
                .unwrap();
            let costs = vault.look(|vault| vault.password_kdf_params());
            if costs.await.unwrap() == wanted {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(120), raised)
        .await
        .unwrap();
    vault.lock();
    vault.open_with_password(pw(PASSWORD)).await.unwrap();
}

// ----- Security keys -----

#[tokio::test]
async fn what_is_left_on_a_key_is_told() {
    let room = Room::open().await;
    room.desk.stores.store(true, Ordering::SeqCst);
    let (here, release) = room.desk.gate();
    let mut talk = room.adding("Blue key");
    for _ in 0..2 {
        loop {
            if let Some(KeyEvent::Pin(question)) = talk.next().await {
                assert!(question.answer(pw(PIN)));
                break;
            }
        }
    }
    arrived(here).await;
    talk.cancel();
    release.send(()).unwrap();
    let Err(OwnVaultError::LeftOnKey(why)) = to_its_end(&mut talk).await else {
        panic!("not told");
    };
    assert!(matches!(*why, OwnVaultError::Cancelled));
    assert!(room.key_names().await.is_empty());
}

#[tokio::test]
async fn a_pin_that_is_not_typed_in_time_ends_the_question() {
    let room = Room::open().await;
    room.desk.no_pin.store(true, Ordering::SeqCst);
    let mut talk = room.adding("Blue key");
    let mut open = None;
    let done = loop {
        match talk.next().await.unwrap() {
            KeyEvent::Step(_) => {}
            KeyEvent::Pin(question) => open = Some(question),
            KeyEvent::Done(done) => break done,
        }
    };
    assert!(matches!(
        done,
        Err(OwnVaultError::SecurityKey(SecurityKeyError::NoPinGiven))
    ));
    let mut question = open.unwrap();
    question.over().await;
    assert!(!question.answer(pw(PIN)));
}

/// A key that was removed and added again has another slot; the copy from before opens with it all the same.
#[tokio::test]
async fn an_old_copy_may_open_with_a_key_that_was_added_again() {
    let room = Room::open().await;
    let first = room.add_key("Blue key").await;
    let copy = room.dir.path().join("vault.asyc.kept-1");
    fs::copy(room.path(), &copy).unwrap();
    let remove = |id| room.vault.remove_security_key(pw(PASSWORD), id);
    let still = remove(first).await.unwrap().value;
    let of_copy = |still: &[StillOpens]| {
        let found = still.iter().find(|one| one.copy.path == copy);
        found.map(|one| one.certain)
    };
    assert_eq!(of_copy(&still), Some(true));
    let second = room.add_key("Blue key").await;
    assert_ne!(first, second);
    let still = remove(second).await.unwrap().value;
    assert_eq!(of_copy(&still), Some(false));
}

// ----- The keyring -----

#[tokio::test]
async fn the_keyring_keeps_a_key_that_the_vault_file_still_asks_for() {
    let room = Room::open().await;
    let vault = &room.vault;
    vault.turn_on_keyring(pw(PASSWORD)).await.unwrap();
    let with_slot = fs::read(room.path()).unwrap();
    room.shelf.refuses.store(true, Ordering::SeqCst);
    let off = vault.turn_off_keyring(pw(PASSWORD)).await.unwrap();
    assert!(off.value && off.keyring.is_some());
    room.shelf.refuses.store(false, Ordering::SeqCst);

    // The older file is put back: that key opens it.
    let without_slot = fs::read(room.path()).unwrap();
    fs::write(room.path(), &with_slot).unwrap();
    assert!(matches!(
        failed(vault.retry_keyring().await),
        VaultError::ChangedOnDisk
    ));
    assert!(room.shelf.kept().is_some());

    // Otherwise it goes, at the latest after the lock.
    fs::write(room.path(), &without_slot).unwrap();
    vault.lock();
    let gone = async {
        while room.shelf.kept().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), gone)
        .await
        .unwrap();
}

/// A way in that lasts is added by who knows the password, not by who finds the vault open.
#[tokio::test]
async fn the_keyring_is_turned_on_with_the_password() {
    let room = Room::open().await;
    let file = fs::read(room.path()).unwrap();
    assert!(matches!(
        failed(room.vault.turn_on_keyring(pw("wrong")).await),
        VaultError::WrongPassword
    ));
    assert_eq!(fs::read(room.path()).unwrap(), file);
    assert_eq!(room.shelf.stored.load(Ordering::SeqCst), 0);
    assert!(!room.vault.details().await.unwrap().keyring);

    // A new vault's was typed just now.
    for refuses in [false, true] {
        let room = Room::new(LockPolicy::default());
        room.shelf.refuses.store(refuses, Ordering::SeqCst);
        let made = room.vault.create_with_keyring(pw(PASSWORD)).await.unwrap();
        assert_eq!(made.keyring.is_err(), refuses);
        assert_eq!(room.shelf.kept().is_some(), !refuses);
        let details = room.vault.details().await.unwrap();
        assert_eq!(details.keyring, !refuses);
        assert!(details.password_confirmed && !details.unsaved);
    }
}

#[tokio::test]
async fn without_a_credential_store_everything_else_works() {
    // As the application makes it.
    let dir = tempfile::tempdir().unwrap();
    let (vault, _events) = OwnVault::new(
        dir.path().join("vault.asyc"),
        None,
        LockPolicy::default(),
        &Handle::current(),
    );
    assert!(!vault.has_credential_store());
    assert!(matches!(
        failed(vault.ways_in().await),
        VaultError::NotFound
    ));

    // A vault that was set up with a keyring elsewhere.
    let room = Room::open().await;
    assert!(room.vault.has_credential_store());
    room.vault.turn_on_keyring(pw(PASSWORD)).await.unwrap();
    room.add_key("Blue key").await;
    room.vault.close().await;
    let (vault, _events) = another(&room, Box::new(NoKeyring), || KdfParams::MINIMUM);
    let none = |error| matches!(error, OwnVaultError::Keyring(SecretStoreError::Unavailable));
    assert!(vault.ways_in().await.unwrap().keyring);
    assert!(none(
        vault
            .open_with_keyring(Prompting::Allowed)
            .await
            .unwrap_err()
    ));
    let mut talk = vault.open_with_security_key(None);
    to_its_end(&mut talk).await.unwrap();
    vault.lock();
    vault.open_with_password(pw(PASSWORD)).await.unwrap();
    let file = fs::read(room.path()).unwrap();
    assert!(none(
        vault.set_up_keyring_again(pw(PASSWORD)).await.unwrap_err()
    ));
    assert_eq!(fs::read(room.path()).unwrap(), file);

    // It can be turned off. That no key was deleted is said once.
    let off = vault.turn_off_keyring(pw(PASSWORD)).await.unwrap();
    assert!(off.value && none(off.keyring.unwrap()));
    assert!(!vault.details().await.unwrap().keyring_waits);
    let noted = vault.set_notes("web".to_owned(), "x".to_owned()).await;
    assert!(noted.unwrap().keyring.is_none());
    assert!(!vault.ways_in().await.unwrap().keyring);
    assert!(none(vault.turn_on_keyring(pw(PASSWORD)).await.unwrap_err()));
    assert!(!vault.details().await.unwrap().keyring);
}

// ----- Exports -----

#[tokio::test]
async fn credentials_go_to_an_export_and_come_back() {
    const EXPORTS: &str = "voyage of cactus";
    let room = Room::open().await;
    let vault = &room.vault;
    let to = room.dir.path().join("taken along.asycx");
    let export = |own: &str, its: &str, only| vault.export(pw(own), only, pw(its), to.clone());
    assert!(matches!(
        failed(export("wrong", EXPORTS, None).await),
        VaultError::WrongPassword
    ));
    assert!(matches!(
        failed(export(PASSWORD, "seven77", None).await),
        VaultError::PasswordTooShort { .. }
    ));
    assert!(!to.exists());
    vault
        .add("db".to_owned(), secret("other"), String::new())
        .await
        .unwrap();
    let all = vault.credentials().await.unwrap();
    let web = all.iter().find(|one| one.name == "web").unwrap().id;
    let only = Some(BTreeSet::from([web]));
    let exported = export(PASSWORD, EXPORTS, only).await.unwrap();
    assert!(exported.entries == 1 && exported.private);

    let read = |password: &str| vault.read_export(to.clone(), pw(password));
    assert!(matches!(
        read(PASSWORD).await,
        Err(OwnVaultError::Export(ExportError::WrongPassword))
    ));
    let ReadExport { id, items } = read(EXPORTS).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "web");
    assert_eq!(items[0].taken, Taken::Same);
    assert!(!format!("{items:?}").contains("web"));
    // A name that is taken: nothing happens, and it can be tried again.
    assert!(matches!(
        failed(vault.import(id, vec![Take::As("db".to_owned())]).await),
        VaultError::Entry(EntryError::DuplicateName)
    ));
    let free = items[0].free_name.clone();
    let imported = vault.import(id, vec![Take::As(free.clone())]);
    let imported = imported.await.unwrap();
    assert_eq!(imported.value.added, 1);
    assert_eq!(room.names().await, ["db", "web", free.as_str()]);

    // It is taken over once, and a lock forgets it.
    let nothing = |error| matches!(error, VaultError::Entry(EntryError::NotFound));
    let leave = |id| vault.import(id, vec![Take::Leave]);
    assert!(nothing(failed(leave(id).await)));
    let id = read(EXPORTS).await.unwrap().id;
    vault.forget_import();
    assert!(nothing(failed(leave(id).await)));
    let id = read(EXPORTS).await.unwrap().id;
    vault.lock();
    assert!(vault.inner.state().import.is_none());
    assert!(matches!(read(EXPORTS).await, Err(OwnVaultError::Locked)));
    room.reopen().await;
    assert!(nothing(failed(leave(id).await)));
}

const EXPORT_PASSWORD: &str = "voyage of cactus";

/// An export in the folder of `room`, with these credentials and this secret.
fn an_export(room: &Room, file: &str, names: &[&str], text: &str) -> PathBuf {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.asyc");
    let mut vault = Vault::create(&path, &pw(NEW_PASSWORD), KdfParams::MINIMUM).unwrap();
    for name in names {
        vault.add(name, secret(text), "theirs").unwrap();
    }
    let to = room.dir.path().join(file);
    vault
        .export(
            &pw(NEW_PASSWORD),
            None,
            &pw(EXPORT_PASSWORD),
            KdfParams::MINIMUM,
            &to,
        )
        .unwrap();
    to
}

async fn secret_in(vault: &OwnVault, name: &str) -> Vec<u8> {
    vault
        .with_credential(name, |entry| match entry.secret() {
            Secret::Password { password, .. } => password.expose_secret().to_vec(),
            other => panic!("{other:?}"),
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn answers_for_one_export_are_never_taken_for_another() {
    let room = Room::open().await;
    let vault = &room.vault;
    let first = an_export(&room, "first", &["a"], "first");
    let second = an_export(&room, "second", &["a"], "second");
    let read = |path: &PathBuf| vault.read_export(path.clone(), pw(EXPORT_PASSWORD));
    let take = || vec![Take::As("a".to_owned())];
    let nothing = |error| matches!(error, VaultError::Entry(EntryError::NotFound));

    let old = read(&first).await.unwrap().id;
    let new = read(&second).await.unwrap().id;
    assert!(nothing(failed(vault.import(old, take()).await)));
    // The one that waits still does.
    vault.import(new, take()).await.unwrap();
    assert_eq!(secret_in(vault, "a").await, b"second");

    // One that cannot be read leaves nothing of the one before it.
    let old = read(&first).await.unwrap().id;
    let wrong = vault.read_export(second.clone(), pw("not this one"));
    assert!(wrong.await.is_err());
    assert!(vault.inner.state().import.is_none());
    assert!(nothing(failed(vault.import(old, take()).await)));

    // Of two at the same time, the later one waits, whichever is done first.
    let (one, two) = tokio::join!(read(&first), read(&second));
    let waiting = vault.inner.state().import.as_ref().map(|(id, _)| *id);
    let later = one
        .iter()
        .chain(&two)
        .map(|read| read.id)
        .max_by_key(|id| id.0);
    assert!(waiting.is_some() && waiting == later);

    // It is forgotten while it is read. Without its turn it does not get to its end.
    let turn = vault.inner.turn.lock().await;
    let before = vault.inner.state().imports;
    let reading = tokio::spawn({
        let (vault, first) = (vault.clone(), first.clone());
        async move { vault.read_export(first, pw(EXPORT_PASSWORD)).await }
    });
    while vault.inner.state().imports == before {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    vault.forget_import();
    drop(turn);
    assert!(matches!(
        reading.await.unwrap(),
        Err(OwnVaultError::Cancelled)
    ));
    assert!(vault.inner.state().import.is_none());
}

#[tokio::test]
async fn what_an_import_replaced_comes_back_once() {
    let room = Room::open().await;
    let vault = &room.vault;
    for name in ["db", "ftp"] {
        vault
            .add(name.to_owned(), secret("mine"), "mine".to_owned())
            .await
            .unwrap();
    }
    let file = an_export(&room, "file", &["db", "ftp", "web"], "theirs");
    let replace = async || {
        let read = vault.read_export(file.clone(), pw(EXPORT_PASSWORD));
        let ReadExport { id, items } = read.await.unwrap();
        let takes = vec![Take::Replace, Take::Replace, Take::Replace];
        let imported = vault.import(id, takes).await.unwrap();
        assert_eq!(imported.value.replaced, 3);
        items.into_iter().map(|item| item.taken).collect::<Vec<_>>()
    };
    let nothing = |error| matches!(error, VaultError::Entry(EntryError::NotFound));
    assert!(nothing(failed(vault.undo_replace().await)));
    let other = Taken::Other {
        user: false,
        secret: true,
        notes: true,
    };
    assert_eq!(replace().await, [other; 3]);
    assert_eq!(secret_in(vault, "db").await, b"theirs");
    assert_eq!(vault.undo_replace().await.unwrap().value, 3);
    assert_eq!(secret_in(vault, "db").await, b"mine");
    assert_eq!(secret_in(vault, "web").await, b"s3cret");
    assert!(nothing(failed(vault.undo_replace().await)));

    // What was changed or removed since is the user's own.
    replace().await;
    vault
        .replace_secret("db".to_owned(), secret("newer"))
        .await
        .unwrap();
    vault.remove("ftp".to_owned()).await.unwrap();
    assert_eq!(vault.undo_replace().await.unwrap().value, 1);
    assert_eq!(room.names().await, ["db", "web"]);
    assert_eq!(secret_in(vault, "db").await, b"newer");
    assert_eq!(secret_in(vault, "web").await, b"s3cret");
    vault.undo_remove().await.unwrap();

    // So is one that has another user name since.
    replace().await;
    let user = Some("operator".to_owned());
    vault.set_user("db".to_owned(), user).await.unwrap();
    assert_eq!(vault.undo_replace().await.unwrap().value, 2);
    assert_eq!(secret_in(vault, "db").await, b"theirs");

    // It is in the file, and forgotten when the screen or the vault goes.
    replace().await;
    vault.forget_replaced();
    assert!(nothing(failed(vault.undo_replace().await)));
    replace().await;
    vault.lock();
    assert!(vault.inner.state().replaced.is_empty());
    room.reopen().await;
    assert!(nothing(failed(vault.undo_replace().await)));
    assert_eq!(secret_in(vault, "db").await, b"theirs");
}
