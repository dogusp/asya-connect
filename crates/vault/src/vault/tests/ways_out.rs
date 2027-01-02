//! What is left when the vault file is not the one that was opened, or cannot be written; higher costs for
//! the password; a forgotten password.

use super::security_keys::add;
use super::*;

/// The vault in `path` as another program leaves it: saved `saves` more times, each with one entry more.
/// The vault that is open here does not know of it. Returns the bytes.
fn changed_elsewhere(dir: &Path, path: &Path, saves: usize) -> Vec<u8> {
    let elsewhere = snapshot(dir);
    let file = elsewhere.path().join(path.file_name().unwrap());
    let mut vault = reopen(&file);
    for number in 0..saves {
        vault
            .add(&format!("theirs-{number}"), password(b"other"), "")
            .unwrap();
        vault.save().unwrap();
    }
    drop(vault);
    let bytes = fs::read(&file).unwrap();
    fs::write(path, &bytes).unwrap();
    bytes
}

/// Opens bytes as a vault of their own.
fn passwords_in(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.asyc");
    fs::write(&path, bytes).unwrap();
    passwords(&reopen(&path))
}

fn kept_bytes(vault: &Vault) -> Vec<Vec<u8>> {
    let copies = vault.kept_copies().unwrap();
    copies
        .iter()
        .map(|copy| fs::read(&copy.path).unwrap())
        .collect()
}

#[test]
fn saving_over_another_version_keeps_that_one() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = prepared(dir.path(), false);
    let theirs = changed_elsewhere(dir.path(), &path, 5);
    vault.add("mine", password(b"typed"), "").unwrap();
    assert!(!vault.is_changed_on_disk());
    assert!(matches!(vault.save(), Err(VaultError::ChangedOnDisk)));
    assert!(vault.is_changed_on_disk() && vault.is_dirty());

    let over = vault.save_over().unwrap();
    assert!(!vault.is_changed_on_disk() && !vault.is_dirty());
    let other = over.other.unwrap();
    assert_eq!(fs::read(&other.path).unwrap(), theirs);
    assert_eq!(other.size, theirs.len() as u64);
    assert!(!over.ways_in_differ, "only entries changed");
    assert_eq!(kept_bytes(&vault), [theirs.clone()]);
    // Whoever compares the two sees that this one is the later.
    let number = format::inspect_with(&theirs, Policy::TestVectors)
        .unwrap()
        .generation;
    assert!(vault.generation() > number);
    // The next saves are ordinary ones.
    vault.set_notes("mine", "n").unwrap();
    vault.save().unwrap();
    drop(vault);
    let mine = model(&[("a", "pa"), ("mine", "typed")]);
    assert_eq!(passwords(&reopen(&path)), mine);
    assert!(passwords_in(&theirs).contains_key("theirs-4"));
}

#[test]
fn saving_over_works_whatever_is_there() {
    type Change = fn(&Path);
    let changes: [(&str, Change, bool); 4] = [
        ("garbage", |path| fs::write(path, b"by hand").unwrap(), true),
        ("nothing", |path| fs::remove_file(path).unwrap(), false),
        (
            "too large",
            |path| {
                let file = fs::File::create(path).unwrap();
                file.set_len(MAX_FILE_BYTES as u64 + 1).unwrap();
            },
            false,
        ),
        ("its own version", |_| (), false),
    ];
    for (name, change, has_other) in changes {
        for dirty in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (path, mut vault) = prepared(dir.path(), false);
            change(&path);
            let mut expected = model(&[("a", "pa")]);
            if dirty {
                vault.add("mine", password(b"typed"), "").unwrap();
                expected.insert("mine".to_owned(), b"typed".to_vec());
            }
            let over = vault.save_over().unwrap();
            assert_eq!(over.other.is_some(), has_other, "{name}");
            // What does not say what opens it may open with anything.
            let unknown = ["garbage", "too large"].contains(&name);
            assert_eq!(over.ways_in_differ, unknown, "{name}");
            let damaged = vault.damaged_copies().unwrap();
            assert_eq!(damaged.len(), usize::from(name == "too large"), "{name}");
            drop(vault);
            assert_eq!(passwords(&reopen(&path)), expected, "{name}");
        }
    }
}

type VaultChange = fn(&mut Vault);

/// As [`changed_elsewhere`], with `change` made there.
fn changed_by(dir: &Path, path: &Path, change: VaultChange) {
    let elsewhere = snapshot(dir);
    let file = elsewhere.path().join(path.file_name().unwrap());
    let mut vault = reopen(&file);
    change(&mut vault);
    vault.save().unwrap();
    drop(vault);
    fs::copy(&file, path).unwrap();
}

/// A password that was changed elsewhere, or a security key that was removed there, comes back when this
/// version wins: that is said before the choice, after it, and of a copy.
#[test]
fn it_is_said_when_the_other_version_opens_otherwise() {
    let changes: [(&str, VaultChange, bool); 5] = [
        (
            "a credential",
            |vault| vault.set_notes("a", "n").unwrap(),
            false,
        ),
        (
            "the password",
            |vault| {
                vault
                    .change_password(&pw(PASSWORD), &pw("another one"), PARAMS)
                    .unwrap();
            },
            true,
        ),
        (
            "a key removed",
            |vault| {
                let id = vault.security_keys().next().unwrap().id();
                vault.remove_security_key(&pw(PASSWORD), id).unwrap();
            },
            true,
        ),
        (
            "a key renamed",
            |vault| {
                let id = vault.security_keys().next().unwrap().id();
                vault.rename_security_key(id, "Other").unwrap();
            },
            false,
        ),
        (
            "the keyring",
            |vault| vault.add_keyring_slot().unwrap(),
            true,
        ),
    ];
    for (name, change, differs) in changes {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = prepared(dir.path(), false);
        add(&mut vault, "Blue", 1).unwrap();
        vault.save().unwrap();
        changed_by(dir.path(), &path, change);
        vault.add("mine", password(b"typed"), "").unwrap();
        assert!(!vault.ways_in_differ());
        assert!(matches!(vault.save(), Err(VaultError::ChangedOnDisk)));
        assert_eq!(vault.ways_in_differ(), differs, "{name}");
        let unsaved = vault.save_or_copy().unwrap_err();
        assert!(unsaved.copy.is_some(), "{name}");
        assert_eq!(unsaved.ways_in_differ, differs, "{name}");
        let over = vault.save_over().unwrap();
        assert_eq!(over.ways_in_differ, differs, "{name}");
        assert!(!vault.ways_in_differ(), "{name}");
        drop(vault);
        // This one's password and key are the vault's again.
        assert_eq!(reopen(&path).security_keys().len(), 1, "{name}");
    }
}

#[test]
fn a_copy_says_what_opens_it() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = prepared(dir.path(), false);
    let blue = add(&mut vault, "Blue", 1).unwrap().id;
    vault.add_keyring_slot().unwrap();
    vault.save().unwrap();
    let mut with_all = path.clone().into_os_string();
    with_all.push(".kept-1");
    fs::copy(&path, &with_all).unwrap();
    let ways = |vault: &Vault| {
        let copies = vault.kept_copies().unwrap();
        let [copy] = &copies[..] else {
            panic!("{copies:?}");
        };
        vault.copy_ways_in(copy)
    };
    let now = ways(&vault).unwrap();
    assert!(now.present_password && now.keyring && !now.removed_security_key);
    assert_eq!(now.security_keys[0].name(), "Blue");

    vault.remove_security_key(&pw(PASSWORD), blue).unwrap();
    vault
        .change_password(&pw(PASSWORD), &pw("another one"), PARAMS)
        .unwrap();
    vault.save().unwrap();
    let then = ways(&vault).unwrap();
    assert!(!then.present_password && then.keyring && then.removed_security_key);
    assert!(!format!("{then:?}").contains("Blue"));

    fs::write(&with_all, b"by hand").unwrap();
    assert!(ways(&vault).is_none());
    // A file that is no copy of the vault's is not looked at.
    let stray = OldCopy {
        path: backup(&path),
        size: 1,
    };
    assert!(vault.copy_ways_in(&stray).is_none());
}

/// A file that claims the highest number there is leaves numbers for the versions after it.
#[test]
fn a_version_with_an_absurd_number_is_not_believed() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = prepared(dir.path(), false);
    let mut theirs = fs::read(&path).unwrap();
    set_generation(&mut theirs, u64::MAX);
    fs::write(&path, &theirs).unwrap();
    let before = vault.generation();
    let _ = vault.save_over().unwrap();
    assert_eq!(vault.generation(), before + 1);
}

#[test]
fn a_crash_while_saving_over_loses_neither_version() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = prepared(dir.path(), false);
    let theirs = changed_elsewhere(dir.path(), &path, 1);
    vault.add("mine", password(b"typed"), "").unwrap();
    let mut snapshots = Vec::new();
    let _ = vault
        .save_over_with(&mut |step| {
            snapshots.push((step, snapshot(dir.path())));
            Ok(())
        })
        .unwrap();
    snapshots.push((IoStep::SyncFolder, snapshot(dir.path())));
    drop(vault);
    assert!(snapshots.len() >= 10);
    let (mut was_theirs, mut was_mine) = (false, false);
    for (step, snapshot) in &snapshots {
        let file = snapshot.path().join(path.file_name().unwrap());
        let now = fs::read(&file).unwrap();
        let vault = reopen(&file);
        let kept = kept_bytes(&vault);
        if now == theirs {
            was_theirs = true;
        } else {
            was_mine = true;
            assert!(vault.entry("mine").is_some(), "{step:?}");
            assert_eq!(kept, [theirs.clone()], "{step:?}");
        }
    }
    assert!(was_theirs && was_mine);
}

#[test]
fn a_failure_while_saving_over_can_be_tried_again() {
    let steps = {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = prepared(dir.path(), false);
        changed_elsewhere(dir.path(), &path, 1);
        let mut steps = 0;
        let _ = vault
            .save_over_with(&mut |_| {
                steps += 1;
                Ok(())
            })
            .unwrap();
        steps
    };
    for failing in 0..steps {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = prepared(dir.path(), false);
        let theirs = changed_elsewhere(dir.path(), &path, 1);
        vault.add("mine", password(b"typed"), "").unwrap();
        let mut step = 0;
        let failed = vault.save_over_with(&mut |_| {
            step += 1;
            if step == failing + 1 {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            Ok(())
        });
        assert!(failed.is_err(), "step {failing}");
        assert!(vault.is_dirty());
        let there = fs::read(&path).unwrap() == theirs;
        assert!(there || kept_bytes(&vault) == [theirs.clone()], "{failing}");
        let _ = vault.save_over().unwrap();
        // The same version is kept once, however often it is tried.
        assert_eq!(kept_bytes(&vault), [theirs], "step {failing}");
        drop(vault);
        let vault = reopen(&path);
        assert!(vault.entry("mine").is_some());
        assert!(temporaries(dir.path()).is_empty());
    }
}

#[test]
fn a_last_save_that_fails_writes_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = prepared(dir.path(), false);
    // Nothing to do, and an ordinary save: no copy.
    vault.save_or_copy().unwrap();
    vault.add("first", password(b"1"), "").unwrap();
    vault.save_or_copy().unwrap();
    assert!(vault.kept_copies().unwrap().is_empty());

    let theirs = changed_elsewhere(dir.path(), &path, 1);
    vault.add("mine", password(b"typed"), "").unwrap();
    let unsaved = vault.save_or_copy().unwrap_err();
    assert!(matches!(unsaved.error, VaultError::ChangedOnDisk) && !unsaved.in_file);
    assert_eq!(fs::read(&path).unwrap(), theirs);
    drop(vault);
    let copy = unsaved.copy.unwrap();
    assert_eq!(
        passwords(&reopen(&copy.path)),
        model(&[("a", "pa"), ("first", "1"), ("mine", "typed")])
    );

    // No disk takes anything: the error says so, and there is no copy.
    let mut vault = reopen(&path);
    vault.add("lost", password(b"x"), "").unwrap();
    let unsaved = vault
        .save_or_copy_with(&mut |_| Err(io::Error::from(io::ErrorKind::StorageFull)))
        .unwrap_err();
    assert!(unsaved.copy.is_none() && !unsaved.in_file);
    // The file has it, and only the folder's flush after it failed: no copy is needed.
    let mut renamed = false;
    let unsaved = vault
        .save_or_copy_with(&mut |step| {
            renamed |= step == IoStep::RenameVault;
            if renamed && step == IoStep::SyncFolder {
                return Err(io::Error::from(io::ErrorKind::Other));
            }
            Ok(())
        })
        .unwrap_err();
    assert!(unsaved.in_file && unsaved.copy.is_none());
    drop(vault);
    assert!(reopen(&path).entry("lost").is_some());
}

// ----- What the password costs -----

fn costs(bytes: &[u8]) -> KdfParams {
    format::inspect_with(bytes, Policy::TestVectors)
        .unwrap()
        .password_kdf
}

fn raised(vault: &Vault, params: KdfParams) -> RaisedCosts {
    assert!(matches!(
        vault
            .costs_to_raise(params)
            .unwrap()
            .derive(&pw("wrong"), || true),
        Err(VaultError::WrongPassword)
    ));
    let costs = vault.costs_to_raise(params).unwrap();
    costs.derive(&pw(PASSWORD), || true).unwrap().unwrap()
}

/// A vault that is locked meanwhile keeps the password no longer than the derivation that is under way.
#[test]
fn raising_the_costs_stops_between_the_derivations() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, vault) = prepared(dir.path(), false);
    for yes in 0..2 {
        let asked = std::cell::Cell::new(0);
        let costs = vault.costs_to_raise(KdfParams::test(128, 2)).unwrap();
        // Before the first derivation nobody knows yet that the password is wrong.
        let typed = if yes == 0 { "wrong" } else { PASSWORD };
        let raised = costs.derive(&pw(typed), || {
            asked.set(asked.get() + 1);
            asked.get() <= yes
        });
        assert!(raised.unwrap().is_none());
        assert_eq!(asked.get(), yes + 1);
    }
}

#[test]
fn the_passwords_costs_are_raised_by_the_next_save() {
    let higher = KdfParams::test(128, 2);
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = prepared(dir.path(), false);
    let id = vault.vault_id();
    let key = vault.vault_key_for_tests();
    assert!(vault.costs_to_raise(PARAMS).is_none());
    assert!(vault.costs_to_raise(KdfParams::test(32, 1)).is_none());
    vault.raise_costs(raised(&vault, higher));
    // It is no change of its own.
    assert!(!vault.is_dirty());
    vault.save().unwrap();
    assert_eq!(costs(&fs::read(&path).unwrap()), PARAMS);

    // A save that fails keeps it for the next.
    vault.add("b", password(b"pb"), "").unwrap();
    vault
        .save_with(&mut |_| Err(io::Error::from(io::ErrorKind::StorageFull)))
        .unwrap_err();
    assert_eq!(vault.password_kdf_params(), PARAMS);
    vault.save().unwrap();
    assert_eq!(vault.password_kdf_params(), higher);
    assert!(vault.costs_to_raise(higher).is_none());
    for file in [path.clone(), backup(&path)] {
        assert_eq!(costs(&fs::read(&file).unwrap()), higher, "{file:?}");
    }
    assert_eq!(vault.vault_key_for_tests(), key);
    drop(vault);
    let vault = reopen(&path);
    assert_eq!(vault.vault_id(), id);
    assert_eq!(passwords(&vault), model(&[("a", "pa"), ("b", "pb")]));
}

#[test]
fn what_is_higher_already_stays_and_a_new_password_wins() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault
        .change_password(&pw(PASSWORD), &pw(PASSWORD), KdfParams::test(64, 3))
        .unwrap();
    vault.save().unwrap();
    vault.raise_costs(raised(&vault, KdfParams::test(128, 1)));
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    assert_eq!(vault.password_kdf_params(), KdfParams::test(128, 3));

    // The password is changed between the derivation and the save: the old one must not come back.
    for raise_first in [true, false] {
        let mut old = Some(raised(&vault, KdfParams::test(256, 3)));
        if raise_first {
            vault.raise_costs(old.take().unwrap());
        }
        vault
            .change_password(&pw(PASSWORD), &pw("another one"), KdfParams::test(128, 3))
            .unwrap();
        if let Some(old) = old {
            vault.raise_costs(old);
        }
        vault.save().unwrap();
        assert!(matches!(
            vault.check_password(&pw(PASSWORD)),
            Err(VaultError::WrongPassword)
        ));
        vault
            .change_password(&pw("another one"), &pw(PASSWORD), KdfParams::test(128, 3))
            .unwrap();
        vault.save().unwrap();
    }
    drop(vault);
    reopen(&path);
}

// ----- A forgotten password -----

#[test]
fn a_security_key_stands_in_for_a_forgotten_password() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    let red = add(&mut vault, "Red key", 2).unwrap();
    vault.save().unwrap();
    let old = fs::read(&path).unwrap();
    fs::write(dir.path().join("vault.asyc.kept-1"), &old).unwrap();
    let key = vault.vault_key_for_tests();

    // Another key's answer, a slot that is not there, no password, a cheaper one.
    type Refused = fn(&VaultError) -> bool;
    let refusals: [(SecurityKeyId, &SecurityKeySecret, &str, KdfParams, Refused); 5] = [
        (blue.id, &red.secret, "long enough", PARAMS, |error| {
            matches!(error, VaultError::WrongSecurityKey)
        }),
        (
            SecurityKeyId::from_bytes([9; 16]),
            &blue.secret,
            "long enough",
            PARAMS,
            |error| matches!(error, VaultError::NoSecurityKeySlot),
        ),
        (blue.id, &blue.secret, "", PARAMS, |error| {
            matches!(error, VaultError::EmptyPassword)
        }),
        (blue.id, &blue.secret, "seven77", PARAMS, |error| {
            matches!(error, VaultError::PasswordTooShort { .. })
        }),
        (
            blue.id,
            &blue.secret,
            "long enough",
            KdfParams::test(32, 1),
            |error| matches!(error, VaultError::WeakerKdfParams),
        ),
    ];
    for (id, secret, text, params, is_right) in refusals {
        let error = vault
            .reset_password(id, secret, &pw(text), params)
            .unwrap_err();
        assert!(is_right(&error), "{error:?}");
        assert!(!vault.is_dirty());
    }

    let copies = vault
        .reset_password(blue.id, &blue.secret, &pw("remembered"), PARAMS)
        .unwrap();
    assert_eq!(copies.len(), 1);
    vault.save().unwrap();
    assert_ne!(vault.vault_key_for_tests(), key);
    drop(vault);
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::WrongPassword)
    ));
    assert_eq!(files_opening_with(dir.path(), PASSWORD).len(), 1);
    // Every other way in goes on.
    for key in [&blue, &red] {
        let unlock = Unlock::SecurityKey(key.id, &key.secret);
        drop(Vault::open_impl(&path, &unlock, Policy::TestVectors).unwrap());
    }
    let opened = open(&path, "remembered").unwrap();
    assert_eq!(passwords(&opened.vault), model(&[("a", "pa")]));
}
