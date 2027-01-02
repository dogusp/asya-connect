//! Security keys as a way into the vault: adding, renaming, removing, what a password change does to
//! them, crashes at every step, and slots that were changed or taken from another vault.

use super::*;
use crate::security_key::{MAX_SECURITY_KEY_NAME_CHARS, SECURITY_KEY_SALT_LEN};

/// What a security key gave when it was added: enough to open the vault with it.
pub(super) struct Key {
    pub(super) id: SecurityKeyId,
    pub(super) secret: SecurityKeySecret,
}

/// Adds a security key whose answer, salt and credential are made of `byte`.
pub(super) fn add(vault: &mut Vault, name: &str, byte: u8) -> Result<Key, VaultError> {
    let secret = SecurityKeySecret::copy_from(&[byte; 32]);
    let id = vault.add_security_key(
        &pw(PASSWORD),
        &NewSecurityKey {
            name,
            salt: [byte; SECURITY_KEY_SALT_LEN],
            credential_id: &[byte; 64],
            secret: &secret,
        },
    )?;
    Ok(Key { id, secret })
}

fn open_with(path: &Path, key: &Key) -> Result<Opened, VaultError> {
    Vault::open_impl(
        path,
        &Unlock::SecurityKey(key.id, &key.secret),
        Policy::TestVectors,
    )
}

fn names(vault: &Vault) -> Vec<&str> {
    vault.security_keys().map(SecurityKeySlot::name).collect()
}

/// The vault key every file of `dir` gives to `key`, read as an attacker would: without the checksum or
/// the contents.
fn files_opening_with_key(dir: &Path, key: &Key) -> Vec<(String, [u8; 32])> {
    let mut found = Vec::new();
    for item in fs::read_dir(dir).unwrap() {
        let item = item.unwrap();
        let mut bytes = fs::read(item.path()).unwrap();
        if bytes.len() <= crypto::CHECKSUM_LEN {
            continue;
        }
        reseal(&mut bytes);
        let Ok(parsed) = crate::format::parse(&bytes, Policy::TestVectors) else {
            continue;
        };
        for SecuritySlot { slot, sealed } in &parsed.header.security_keys {
            let info = parsed.header.security_key_info(slot).unwrap();
            if let Ok(vault_key) = crypto::open_key(key.secret.key(), &info, sealed) {
                let name = item.file_name().into_string().unwrap();
                found.push((name, *vault_key.expose()));
            }
        }
    }
    found
}

#[test]
fn a_security_key_opens_the_vault_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    let before = vault.vault_key_for_tests();

    // Adding needs the password, and changes nothing without it.
    let secret = SecurityKeySecret::copy_from(&[1; 32]);
    let new = NewSecurityKey {
        name: "Blue key",
        salt: [1; 32],
        credential_id: &[1; 64],
        secret: &secret,
    };
    assert!(matches!(
        vault.add_security_key(&pw("wrong"), &new),
        Err(VaultError::WrongPassword)
    ));
    assert!(matches!(
        vault.check_password(&pw("wrong")),
        Err(VaultError::WrongPassword)
    ));
    vault.check_password(&pw(PASSWORD)).unwrap();
    assert!(!vault.is_dirty());
    assert_eq!(vault.security_keys().len(), 0);

    let blue = add(&mut vault, "Blue key", 1).unwrap();
    let red = add(&mut vault, "Red key", 2).unwrap();
    assert!(vault.is_dirty());
    assert_eq!(names(&vault), ["Blue key", "Red key"]);
    assert!(vault.security_key_added(blue.id).unwrap() > 0);
    // Not before the save: the file has no such slot yet.
    assert!(
        Vault::info_impl(&path, Policy::TestVectors)
            .unwrap()
            .security_keys
            .is_empty()
    );
    vault.save().unwrap();
    // Adding keeps the vault key, and the previous version as the backup.
    assert_eq!(vault.vault_key_for_tests(), before);
    assert_ne!(fs::read(&path).unwrap(), fs::read(backup(&path)).unwrap());
    drop(vault);

    // What a locked vault says is enough to ask a key.
    let info = Vault::info_impl(&path, Policy::TestVectors).unwrap();
    assert_eq!(info.security_keys.len(), 2);
    assert_eq!(info.security_keys[0].id(), blue.id);
    assert_eq!(info.security_keys[0].name(), "Blue key");
    assert_eq!(info.security_keys[0].salt(), &[1; 32]);
    assert_eq!(info.security_keys[0].credential_id(), [1; 64]);

    for key in [&blue, &red] {
        let opened = open_with(&path, key).unwrap();
        assert!(opened.recovery.is_none() && opened.retire_error.is_none());
        assert_eq!(passwords(&opened.vault), model(&[("a", "pa")]));
        assert!(!opened.vault.is_dirty());
    }
    // The password keeps working.
    assert_eq!(names(&reopen(&path)), ["Blue key", "Red key"]);

    // Another key's answer, and a slot that is not there.
    let crossed = Key {
        id: blue.id,
        secret: SecurityKeySecret::copy_from(&[2; 32]),
    };
    assert!(matches!(
        open_with(&path, &crossed),
        Err(VaultError::WrongSecurityKey)
    ));
    let unknown = Key {
        id: SecurityKeyId::from_bytes([9; 16]),
        secret: SecurityKeySecret::copy_from(&[1; 32]),
    };
    assert!(matches!(
        open_with(&path, &unknown),
        Err(VaultError::NoSecurityKeySlot)
    ));

    // A vault opened with a key is a vault like any other: it can be changed and saved.
    let mut vault = open_with(&path, &red).unwrap().vault;
    vault.add("b", password(b"pb"), "").unwrap();
    vault.save().unwrap();
    drop(vault);
    assert_eq!(
        passwords(&open_with(&path, &blue).unwrap().vault),
        model(&[("a", "pa"), ("b", "pb")])
    );
}

#[test]
fn what_cannot_be_added() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, mut vault) = create(dir.path());
    add(&mut vault, "Blue key", 1).unwrap();
    assert!(matches!(
        add(&mut vault, "Blue key", 2),
        Err(VaultError::DuplicateSecurityKeyName)
    ));
    assert!(matches!(
        add(&mut vault, "Blue again", 1),
        Err(VaultError::SecurityKeyPresent)
    ));
    let long = "x".repeat(MAX_SECURITY_KEY_NAME_CHARS + 1);
    for name in ["", " a", "a\nb", "a\u{202e}b", "a\u{200b}b", &long] {
        assert!(
            matches!(
                add(&mut vault, name, 2),
                Err(VaultError::InvalidSecurityKeyName)
            ),
            "{name:?}"
        );
    }
    let secret = SecurityKeySecret::copy_from(&[3; 32]);
    for len in [0, MAX_CREDENTIAL_ID_BYTES + 1] {
        assert!(matches!(
            vault.add_security_key(
                &pw(PASSWORD),
                &NewSecurityKey {
                    name: "c",
                    salt: [0; 32],
                    credential_id: &vec![0; len],
                    secret: &secret,
                }
            ),
            Err(VaultError::InvalidCredential)
        ));
    }
    for i in 2..=8 {
        add(&mut vault, &format!("Key {i}"), i).unwrap();
    }
    assert!(matches!(
        vault.check_new_security_key("Key 9"),
        Err(VaultError::TooManySecurityKeys { max: 8 })
    ));
    assert!(matches!(
        add(&mut vault, "Key 9", 9),
        Err(VaultError::TooManySecurityKeys { max: 8 })
    ));
    assert_eq!(vault.security_keys().len(), 8);
    vault.save().unwrap();
}

#[test]
fn renaming_is_a_save_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    add(&mut vault, "Red key", 2).unwrap();
    vault.save().unwrap();
    let before = vault.vault_key_for_tests();

    vault.rename_security_key(blue.id, "Blue key").unwrap();
    assert!(!vault.is_dirty());
    assert!(matches!(
        vault.rename_security_key(blue.id, "Red key"),
        Err(VaultError::DuplicateSecurityKeyName)
    ));
    assert!(matches!(
        vault.rename_security_key(blue.id, "a\nb"),
        Err(VaultError::InvalidSecurityKeyName)
    ));
    assert!(matches!(
        vault.rename_security_key(SecurityKeyId::from_bytes([9; 16]), "x"),
        Err(VaultError::NoSecurityKeySlot)
    ));
    vault.rename_security_key(blue.id, "Keyring key").unwrap();
    vault.save().unwrap();
    assert_eq!(vault.vault_key_for_tests(), before);
    drop(vault);
    let vault = open_with(&path, &blue).unwrap().vault;
    assert_eq!(names(&vault), ["Keyring key", "Red key"]);
}

/// The keys that stay open every later version without being there when the vault key changes.
#[test]
fn security_keys_outlive_every_change_of_the_vault_key() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.add_keyring_slot().unwrap();
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    let red = add(&mut vault, "Red key", 2).unwrap();
    vault.save().unwrap();
    let keyring = stored_keyring_key(&mut vault);
    let old = fs::read(&path).unwrap();
    let old_key = vault.vault_key_for_tests();

    vault
        .change_password(&pw(PASSWORD), &pw("a new one"), PARAMS)
        .unwrap();
    vault.save().unwrap();
    drop(stored_keyring_key(&mut vault));
    let current = vault.vault_key_for_tests();
    assert_ne!(current, old_key);
    drop(vault);
    for key in [&blue, &red] {
        let opened = open_with(&path, key).unwrap();
        assert_eq!(passwords(&opened.vault), model(&[("a", "pa")]));
        assert_eq!(opened.vault.vault_key_for_tests(), current);
        drop(opened);
        // Both files of the folder are the new version.
        let opening = files_opening_with_key(dir.path(), key);
        assert_eq!(opening.len(), 2, "{opening:?}");
        assert!(opening.iter().all(|(_, k)| *k == current));
    }
    // An old copy opens with the old password, to its own key only.
    assert_eq!(slot_key(&old, PASSWORD), Some(old_key));
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::WrongPassword)
    ));

    let mut vault = open(&path, "a new one").unwrap().vault;
    vault.rotate_vault_key(&pw("a new one")).unwrap();
    vault.replace_keyring_slot(&pw("a new one")).unwrap();
    assert!(vault.remove_keyring_slot(&pw("a new one")).unwrap());
    vault.save().unwrap();
    drop(vault);
    drop(open_with(&path, &blue).unwrap());
    drop(open_with(&path, &red).unwrap());
    assert!(matches!(
        open_key(&path, &keyring),
        Err(VaultError::NoKeyringSlot)
    ));
}

#[test]
fn a_removed_security_key_opens_nothing_written_since() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.add_keyring_slot().unwrap();
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    let red = add(&mut vault, "Red key", 2).unwrap();
    vault.save().unwrap();
    drop(stored_keyring_key(&mut vault));

    assert!(matches!(
        vault.remove_security_key(&pw("wrong"), blue.id),
        Err(VaultError::WrongPassword)
    ));
    assert!(matches!(
        vault.remove_security_key(&pw(PASSWORD), SecurityKeyId::from_bytes([9; 16])),
        Err(VaultError::NoSecurityKeySlot)
    ));
    assert!(!vault.is_dirty());
    assert_eq!(vault.security_keys().len(), 2);

    let before = vault.vault_key_for_tests();
    assert!(
        vault
            .remove_security_key(&pw(PASSWORD), blue.id)
            .unwrap()
            .is_empty()
    );
    vault.save().unwrap();
    assert_eq!(names(&vault), ["Red key"]);
    assert!(vault.security_key_added(blue.id).is_none());
    assert_ne!(vault.vault_key_for_tests(), before);
    let keyring = stored_keyring_key(&mut vault);
    drop(vault);

    assert!(matches!(
        open_with(&path, &blue),
        Err(VaultError::NoSecurityKeySlot)
    ));
    assert!(files_opening_with_key(dir.path(), &blue).is_empty());
    drop(open_with(&path, &red).unwrap());
    drop(open_key(&path, &keyring).unwrap());

    // It can be added again, and the last one removed.
    let mut vault = reopen(&path);
    add(&mut vault, "Blue key", 1).unwrap();
    vault.remove_security_key(&pw(PASSWORD), red.id).unwrap();
    vault.save().unwrap();
    drop(vault);
    assert_eq!(names(&reopen(&path)), ["Blue key"]);
}

/// A crash at any point of saving the addition or the removal of a key: the vault opens with what the
/// file on disk has, and once the removal is on disk no file opens with the removed key to the current
/// vault key.
#[test]
fn a_crash_while_adding_or_removing_a_security_key() {
    for removing in [false, true] {
        for recovered in [false, true] {
            crash_while_changing(removing, recovered);
        }
    }
}

fn crash_while_changing(removing: bool, recovered: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = prepared(dir.path(), recovered);
    let red = add(&mut vault, "Red key", 2).unwrap();
    let blue = if removing {
        let blue = add(&mut vault, "Blue key", 1).unwrap();
        vault.save().unwrap();
        vault.remove_security_key(&pw(PASSWORD), blue.id).unwrap();
        blue
    } else {
        vault.save().unwrap();
        add(&mut vault, "Blue key", 1).unwrap()
    };
    let mut snapshots = Vec::new();
    let mut steps = Vec::new();
    vault
        .save_with(&mut |step| {
            snapshots.push(snapshot(dir.path()));
            steps.push(step);
            Ok(())
        })
        .unwrap();
    snapshots.push(snapshot(dir.path()));
    steps.push(IoStep::SyncFolder);
    drop(vault);

    let (mut saw_with, mut saw_without) = (false, false);
    for (snapshot, step) in snapshots.iter().zip(&steps) {
        let file = snapshot.path().join(path.file_name().unwrap());
        let why = format!("removing {removing}, recovered {recovered}, crash before {step:?}");
        let opened = open(&file, PASSWORD).unwrap();
        assert!(opened.recovery.is_none(), "{why}");
        assert!(opened.retire_error.is_none(), "{why}");
        assert_eq!(passwords(&opened.vault), model(&[("a", "pa")]), "{why}");
        let has_blue = names(&opened.vault).contains(&"Blue key");
        let current = opened.vault.vault_key_for_tests();
        drop(opened);
        drop(open_with(&file, &red).unwrap());
        if has_blue {
            saw_with = true;
            drop(open_with(&file, &blue).unwrap());
        } else {
            saw_without = true;
            assert!(
                matches!(open_with(&file, &blue), Err(VaultError::NoSecurityKeySlot)),
                "{why}"
            );
            for (name, key) in files_opening_with_key(snapshot.path(), &blue) {
                assert_ne!(key, current, "{why}: {name}");
            }
            if removing {
                assert!(
                    files_opening_with_key(snapshot.path(), &blue).is_empty(),
                    "{why}"
                );
            }
        }
        assert!(temporaries(snapshot.path()).is_empty(), "{why}");
    }
    assert!(saw_with && saw_without, "{removing} {recovered}");
}

/// A failed save keeps the change for the next one.
#[test]
fn a_failed_save_keeps_the_new_security_key() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    let result = vault.save_with(&mut |step| {
        if step == IoStep::WriteTemp {
            Err(io::Error::from(io::ErrorKind::StorageFull))
        } else {
            Ok(())
        }
    });
    assert!(matches!(result, Err(VaultError::Io { .. })));
    assert!(vault.is_dirty());
    assert_eq!(vault.security_keys().len(), 1);
    vault.save().unwrap();
    drop(vault);
    drop(open_with(&path, &blue).unwrap());
}

#[test]
fn a_damaged_vault_is_recovered_with_a_security_key() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    vault.save().unwrap();
    vault.add("b", password(b"pb"), "").unwrap();
    vault.save().unwrap();
    drop(vault);

    // The vault file's header cannot be believed any more, so the backup says which keys to ask.
    flip(&path, 250);
    let info = Vault::info_impl(&path, Policy::TestVectors).unwrap();
    assert_eq!(info.security_keys[0].id(), blue.id);
    let opened = open_with(&path, &blue).unwrap();
    assert!(opened.recovery.is_some());
    assert_eq!(passwords(&opened.vault), model(&[("a", "pa")]));
    drop(opened);

    fs::remove_file(&path).unwrap();
    assert!(Vault::info_impl(&path, Policy::TestVectors).is_ok());
    flip(&backup(&path), 250);
    assert!(matches!(
        Vault::info_impl(&path, Policy::TestVectors),
        Err(VaultError::Damaged {
            damage: Damage::Missing,
            backup: BackupOutcome::Failed(_),
        })
    ));
    fs::remove_file(backup(&path)).unwrap();
    assert!(matches!(
        Vault::info_impl(&path, Policy::TestVectors),
        Err(VaultError::NotFound)
    ));
    assert!(matches!(
        Vault::info(&dir.path().join("none").join("vault.asyc")),
        Err(VaultError::NotFound)
    ));
}

/// An older vault file put back beside its newer backup, asked with a key only the newer one has.
#[test]
fn an_older_vault_file_says_that_the_backup_is_newer() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    let older = fs::read(&path).unwrap();
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    vault.save().unwrap();
    drop(vault);
    fs::rename(&path, backup(&path)).unwrap();
    fs::write(&path, older).unwrap();
    match open_with(&path, &blue) {
        Err(VaultError::OlderThanBackup { error, .. }) => {
            assert!(matches!(*error, VaultError::NoSecurityKeySlot));
        }
        other => panic!("{other:?}"),
    }
}

/// Every byte of a slot changed on purpose (the checksum made right again) is refused, with the key and
/// with the password.
#[test]
fn every_changed_byte_of_a_slot_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    vault.save().unwrap();
    drop(vault);
    let good = fs::read(&path).unwrap();
    // The slot follows the password slot, which ends at 141.
    let slot = 141..141 + 133 + 64 + "Blue key".len();
    let password = pw(PASSWORD);
    let by_key = Unlock::SecurityKey(blue.id, &blue.secret);
    let by_password = Unlock::Password(&password);
    unlock_bytes(&good, &by_key, Policy::TestVectors).unwrap();
    for at in slot {
        let mut bytes = good.clone();
        bytes[at] ^= 0x01;
        reseal(&mut bytes);
        let error = unlock_bytes(&bytes, &by_key, Policy::TestVectors).err();
        assert!(
            matches!(
                &error,
                Some(
                    VaultError::WrongSecurityKey
                        | VaultError::NoSecurityKeySlot
                        | VaultError::Damaged { .. }
                )
            ),
            "byte {at}: {error:?}"
        );
        let error = unlock_bytes(&bytes, &by_password, Policy::TestVectors).err();
        assert!(
            matches!(&error, Some(VaultError::Damaged { .. })),
            "byte {at}: {error:?}"
        );
    }
}

/// A slot of another vault, or of an earlier version, in this vault's header: the key may open its slot,
/// but never to this vault's contents.
#[test]
fn a_slot_from_elsewhere_opens_nothing() {
    let header = |bytes: &[u8]| {
        crate::format::parse(bytes, Policy::TestVectors)
            .unwrap()
            .header
    };
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    vault.save().unwrap();
    let old = fs::read(&path).unwrap();
    vault.rotate_vault_key(&pw(PASSWORD)).unwrap();
    vault.save().unwrap();
    drop(vault);
    let current = fs::read(&path).unwrap();
    let other_dir = tempfile::tempdir().unwrap();
    let (other_path, mut other) = create(other_dir.path());
    add(&mut other, "Blue key", 1).unwrap();
    other.save().unwrap();
    drop(other);
    let foreign = fs::read(&other_path).unwrap();

    let start = 141;
    let len = 133 + 64 + "Blue key".len();
    let with_slot_of = |from: &[u8]| {
        let mut bytes = current.clone();
        bytes[start..start + len].copy_from_slice(&from[start..start + len]);
        reseal(&mut bytes);
        bytes
    };
    // The earlier version's slot opens, to the earlier vault key, which opens nothing here.
    let error = unlock_bytes(
        &with_slot_of(&old),
        &Unlock::SecurityKey(blue.id, &blue.secret),
        Policy::TestVectors,
    )
    .err();
    assert!(
        matches!(
            error,
            Some(VaultError::Damaged {
                damage: Damage::AuthenticationFailed,
                ..
            })
        ),
        "{error:?}"
    );
    // The other vault's slot is bound to that vault.
    let id = header(&foreign).security_keys[0].slot.id();
    let error = unlock_bytes(
        &with_slot_of(&foreign),
        &Unlock::SecurityKey(id, &blue.secret),
        Policy::TestVectors,
    )
    .err();
    assert!(
        matches!(error, Some(VaultError::WrongSecurityKey)),
        "{error:?}"
    );
}

/// The entries' limit leaves room for every security key.
#[test]
fn a_full_vault_still_takes_security_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    // Secrets of the largest size until no more fits, then smaller ones.
    let mut count = 0;
    let mut size = crate::contents::MAX_SECRET_BYTES;
    while size > 0 {
        match vault.add(&format!("e{count:05}"), password(&vec![1; size]), "") {
            Ok(_) => count += 1,
            Err(VaultError::TooLarge) => size /= 2,
            Err(error) => panic!("{error:?}"),
        }
    }
    vault.add_keyring_slot().unwrap();
    let name = |i: u8| {
        let last = char::from_u32(0x1F511 + u32::from(i)).unwrap();
        let mut name = "\u{1F511}".repeat(MAX_SECURITY_KEY_NAME_CHARS - 1);
        name.push(last);
        name
    };
    for i in 1..=8 {
        let secret = SecurityKeySecret::copy_from(&[i; 32]);
        vault
            .add_security_key(
                &pw(PASSWORD),
                &NewSecurityKey {
                    name: &name(i),
                    salt: [i; 32],
                    credential_id: &[i; MAX_CREDENTIAL_ID_BYTES],
                    secret: &secret,
                },
            )
            .unwrap();
    }
    vault.save().unwrap();
    assert!(fs::read(&path).unwrap().len() <= MAX_FILE_BYTES);
    drop(vault);
    assert_eq!(reopen(&path).security_keys().len(), 8);
}

#[test]
fn nothing_secret_is_printed_or_written() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let blue = add(&mut vault, "Blue key", 0x41).unwrap();
    vault.save().unwrap();
    let printed = format!(
        "{vault:?} {:?} {:?}",
        vault.security_keys().collect::<Vec<_>>(),
        blue.secret
    );
    assert!(!printed.contains("Blue key"), "{printed}");
    assert!(!printed.contains("65, 65"), "{printed}");
    let public_key = crypto::public_key(blue.secret.key());
    drop(vault);
    let bytes = fs::read(&path).unwrap();
    // The public key is in the contents only, so that a stranger can seal nothing to it.
    assert!(!bytes.windows(32).any(|w| w == public_key));
}

proptest! {
    /// Any order of adding, renaming, removing, password changes and saves keeps the keys that should
    /// open the vault opening it, and the others not.
    #[test]
    fn any_sequence_keeps_the_right_keys(ops in proptest::collection::vec((0u8..5, 0u8..4), 1..20)) {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = create(dir.path());
        vault.add("a", password(b"pa"), "").unwrap();
        let mut keys: BTreeMap<u8, (Key, String)> = BTreeMap::new();
        let mut removed: Vec<Key> = Vec::new();
        for (step, (op, n)) in ops.into_iter().enumerate() {
            match op {
                0 => {
                    let name = format!("Key {n} {step}");
                    let result = add(&mut vault, &name, n + 1);
                    if let btree_map::Entry::Vacant(slot) = keys.entry(n) {
                        slot.insert((result.unwrap(), name));
                    } else {
                        prop_assert!(matches!(result, Err(VaultError::SecurityKeyPresent)));
                    }
                }
                1 => {
                    if let Some((key, _)) = keys.remove(&n) {
                        vault.remove_security_key(&pw(PASSWORD), key.id).unwrap();
                        removed.push(key);
                    }
                }
                2 => {
                    if let Some((key, name)) = keys.get_mut(&n) {
                        *name = format!("Renamed {n} {step}");
                        vault.rename_security_key(key.id, name).unwrap();
                    }
                }
                3 => vault.rotate_vault_key(&pw(PASSWORD)).unwrap(),
                _ => {
                    vault.save().unwrap();
                }
            }
        }
        vault.save().unwrap();
        drop(vault);
        for (key, name) in keys.values() {
            let opened = open_with(&path, key).unwrap();
            prop_assert!(names(&opened.vault).contains(&name.as_str()));
            prop_assert_eq!(opened.vault.security_keys().len(), keys.len());
        }
        for key in &removed {
            prop_assert!(matches!(open_with(&path, key), Err(VaultError::NoSecurityKeySlot)));
        }
    }
}

/// Each way a change of the ways in can fail before the vault file has it: this vault is then what the
/// file is, and an entry that was not saved yet is still there.
#[test]
fn a_change_of_the_ways_in_is_made_whole_or_not_at_all() {
    type Change = fn(&mut Vault, SecurityKeyId) -> Result<(), VaultError>;
    let changes: [(&str, Change); 5] = [
        ("add", |vault, _| add(vault, "Red key", 2).map(drop)),
        ("remove", |vault, id| {
            vault.remove_security_key(&pw(PASSWORD), id).map(drop)
        }),
        ("rename", |vault, id| vault.rename_security_key(id, "Mine")),
        ("keyring", |vault, _| vault.add_keyring_slot()),
        ("password", |vault, _| {
            vault
                .change_password(&pw(PASSWORD), &pw("another one"), PARAMS)
                .map(drop)
        }),
    ];
    for (name, change) in changes {
        for fail_at in 0.. {
            let dir = tempfile::tempdir().unwrap();
            let (path, mut vault) = create(dir.path());
            let blue = add(&mut vault, "Blue key", 1).unwrap();
            vault.save().unwrap();
            vault.add("not saved", password(b"yet"), "").unwrap();
            let (key, file) = (vault.vault_key_for_tests(), fs::read(&path).unwrap());
            let (mut step_number, mut failed_step) = (0, None);
            let changed = vault.change_ways_in_with(|vault| change(vault, blue.id), &mut |step| {
                step_number += 1;
                if step_number - 1 == fail_at {
                    failed_step = Some(step);
                    return Err(io::ErrorKind::StorageFull.into());
                }
                Ok(())
            });
            let Some(step) = failed_step else {
                changed.unwrap();
                break;
            };
            let why = format!("{name}, {step:?}");
            let failed = changed.unwrap_err();
            assert_eq!(failed.kept, fs::read(&path).unwrap() != file, "{why}");
            assert!(vault.is_dirty(), "{why}");
            assert!(vault.entry("not saved").is_some(), "{why}");
            if !failed.kept {
                assert_eq!(names(&vault), ["Blue key"], "{why}");
                assert_eq!(vault.vault_key_for_tests(), key, "{why}");
                assert!(!vault.has_keyring_slot(), "{why}");
                assert!(vault.keyring_update().is_none(), "{why}");
                vault.check_password(&pw(PASSWORD)).unwrap();
            }
            // What is saved next has the change only if it was kept.
            vault.save().unwrap();
            drop(vault);
            let old = open_with(&path, &blue).map(|opened| names(&opened.vault).join(","));
            match (name, failed.kept) {
                (_, false) => assert_eq!(old.unwrap(), "Blue key", "{why}"),
                ("remove", true) => {
                    assert!(matches!(old, Err(VaultError::NoSecurityKeySlot)), "{why}")
                }
                ("add", true) => assert_eq!(old.unwrap(), "Blue key,Red key", "{why}"),
                ("rename", true) => assert_eq!(old.unwrap(), "Mine", "{why}"),
                (_, true) => assert_eq!(old.unwrap(), "Blue key", "{why}"),
            }
        }
    }
}

#[test]
fn a_change_that_gives_up_or_meets_another_file_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let gives_up = |vault: &mut Vault| {
        add(vault, "Blue key", 1)?;
        Err::<(), _>(VaultError::InUse)
    };
    let failed = vault.change_ways_in(gives_up).unwrap_err();
    assert!(matches!(failed.error, VaultError::InUse) && !failed.kept);
    assert!(names(&vault).is_empty() && !vault.is_dirty());
    // Somebody else wrote the file while the key was being touched.
    let mine = fs::read(&path).unwrap();
    fs::write(&path, b"replaced by hand").unwrap();
    let failed = vault
        .change_ways_in(|vault| add(vault, "Blue key", 1))
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(failed.error, VaultError::ChangedOnDisk) && !failed.kept);
    assert!(names(&vault).is_empty() && !vault.is_dirty());
    assert_eq!(fs::read(&path).unwrap(), b"replaced by hand");
    fs::write(&path, mine).unwrap();
    vault
        .change_ways_in(|vault| add(vault, "Blue key", 1))
        .map(|_| ())
        .unwrap();
}

#[test]
fn an_old_copy_says_which_security_keys_it_has() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let blue = add(&mut vault, "Blue key", 1).unwrap();
    vault.save().unwrap();
    let beside = |name: &str| dir.path().join(format!("vault.asyc.{name}"));
    fs::copy(&path, beside("kept-1")).unwrap();
    let red = add(&mut vault, "Red key", 2).unwrap();
    fs::write(beside("damaged-2"), b"nothing that can be read").unwrap();
    let copies = vault.remove_security_key(&pw(PASSWORD), blue.id).unwrap();
    assert_eq!(copies.len(), 2);
    let says = |id| -> Vec<Option<bool>> {
        copies
            .iter()
            .map(|copy| vault.copy_has_security_key(copy, id))
            .collect()
    };
    assert_eq!(says(blue.id), [Some(true), None]);
    // It has a slot the vault has no more: whose key that is, nobody knows.
    assert_eq!(says(red.id), [None, None]);
    vault.save().unwrap();
    fs::copy(&path, beside("kept-3")).unwrap();
    let green = add(&mut vault, "Green key", 3).unwrap();
    let copies = vault.remove_security_key(&pw(PASSWORD), green.id).unwrap();
    let newest = copies.iter().find(|copy| copy.path == beside("kept-3"));
    assert_eq!(
        vault.copy_has_security_key(newest.unwrap(), green.id),
        Some(false)
    );
    // The blue key again: it has another slot now, and the oldest copy opens with it as before.
    let again = add(&mut vault, "Blue key", 1).unwrap();
    assert_ne!(again.id, blue.id);
    let copies = vault.remove_security_key(&pw(PASSWORD), again.id).unwrap();
    let oldest = copies.iter().find(|copy| copy.path == beside("kept-1"));
    assert_eq!(vault.copy_has_security_key(oldest.unwrap(), again.id), None);
    // The vault file is no old copy, and is not looked at.
    let other = OldCopy { path, size: 1 };
    assert_eq!(vault.copy_has_security_key(&other, red.id), None);
}
