//! Exports: written, read, taken over, and everything that must not happen with them.

use std::fs;
use std::path::PathBuf;

use proptest::prelude::*;

use super::*;
use crate::contents::Secret;
use crate::contents::tests::{assert_same_secret, sample, sample_record};
use crate::secret::SecretBytes;

const PARAMS: KdfParams = KdfParams::test(64, 1);
const PASSWORD: &str = "the vault's";
const EXPORT_PASSWORD: &str = "the export's";

fn pw(text: &str) -> SecretString {
    SecretString::from(text)
}

fn password(text: &str) -> Secret {
    Secret::Password {
        user: None,
        password: SecretBytes::copy_from(text.as_bytes()),
    }
}

/// A vault in a folder of its own with these entries.
fn vault(entries: Vec<Entry>) -> (tempfile::TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.asyc");
    let mut vault = Vault::create_impl(&path, &pw(PASSWORD), PARAMS, Policy::TestVectors).unwrap();
    for entry in entries {
        vault.restore(entry).unwrap();
    }
    vault.save().unwrap();
    (dir, vault)
}

fn named(pairs: &[(&str, &str)]) -> (tempfile::TempDir, Vault) {
    let (dir, mut vault) = vault(Vec::new());
    for (name, secret) in pairs {
        vault.add(name, password(secret), "").unwrap();
    }
    vault.save().unwrap();
    (dir, vault)
}

fn export(vault: &Vault, only: Option<&BTreeSet<EntryId>>, to: &Path) -> Exported {
    vault
        .export(&pw(PASSWORD), only, &pw(EXPORT_PASSWORD), PARAMS, to)
        .unwrap()
}

fn read(path: &Path, text: &str) -> Result<Import, ExportError> {
    Import::open_impl(path, &pw(text), Policy::TestVectors)
}

/// An export with these entries, read again.
fn import_of(entries: &[Entry]) -> Import {
    let bytes = bytes_of(entries);
    let entries = open(&bytes, &pw(EXPORT_PASSWORD), Policy::TestVectors).unwrap();
    Import { entries }
}

fn bytes_of(entries: &[Entry]) -> Vec<u8> {
    let entries: Vec<&Entry> = entries.iter().collect();
    seal(&mut contents::encode_entries(&entries).unwrap())
}

fn seal(plaintext: &mut SecretBuf) -> Vec<u8> {
    let header = ExportHeader {
        params: PARAMS,
        salt: [3; SALT_LEN],
        nonce: [4; NONCE_LEN],
    };
    encode(EXPORT_PASSWORD.as_bytes(), &header, plaintext).unwrap()
}

fn reseal(bytes: &mut [u8]) {
    let covered = bytes.len() - CHECKSUM_LEN;
    let checksum = crypto::checksum(&bytes[..covered]);
    bytes[covered..].copy_from_slice(&checksum);
}

fn entry(name: &str, secret: &str) -> Entry {
    Entry {
        id: EntryId::random().unwrap(),
        name: name.to_owned(),
        notes: String::new(),
        secret: password(secret),
        created: 7,
        modified: 8,
    }
}

fn secret_of<'a>(vault: &'a Vault, name: &str) -> &'a [u8] {
    match vault.entry(name).unwrap().secret() {
        Secret::Password { password, .. } => password.expose_secret(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_kind_goes_out_and_comes_in() {
    let (dir, full) = vault(sample().entries);
    let file = dir.path().join("credentials.asycx");
    let exported = export(&full, None, &file);
    assert_eq!(exported.entries, sample().entries.len());
    assert!(!full.is_dirty());

    let (_other, mut empty) = vault(Vec::new());
    let mut import = read(&file, EXPORT_PASSWORD).unwrap();
    let items = import.items(&empty);
    assert!(items.iter().all(|item| {
        item.taken == Taken::No && item.problem.is_none() && item.name == item.free_name
    }));
    let takes: Vec<Take> = items
        .iter()
        .map(|item| Take::As(item.free_name.clone()))
        .collect();
    let imported = empty.import(&mut import, &takes).unwrap();
    assert_eq!((imported.added, imported.replaced), (takes.len(), 0));
    assert!(import.entries.is_empty() && empty.is_dirty());
    empty.save().unwrap();
    for (got, want) in empty.entries().zip(full.entries()) {
        assert_eq!((got.name(), got.notes()), (want.name(), want.notes()));
        assert_eq!(
            (got.created(), got.modified()),
            (want.created(), want.modified())
        );
        assert_same_secret(got.secret(), want.secret());
        assert_ne!(got.id(), want.id(), "ids are the vault's own");
    }
    // The size that is kept beside them is right.
    let encoded = contents::encode(&empty.contents).unwrap();
    assert_eq!(
        crate::vault::contents_len(empty.entries_len, empty.entries().len()),
        encoded.as_slice().len()
    );
}

#[test]
fn only_what_was_chosen_goes_out() {
    let (dir, vault) = named(&[("a", "sa"), ("b", "sb"), ("c", "sc")]);
    let file = dir.path().join("two");
    let id = |name: &str| vault.entry(name).unwrap().id();
    let only = BTreeSet::from([id("a"), id("c")]);
    assert_eq!(export(&vault, Some(&only), &file).entries, 2);
    let import = read(&file, EXPORT_PASSWORD).unwrap();
    let names: Vec<_> = import.items(&vault).into_iter().map(|i| i.name).collect();
    assert_eq!(names, ["a", "c"]);

    // None, and one that is gone: no file.
    type Right = fn(&ExportError) -> bool;
    let refused: [(BTreeSet<EntryId>, Right); 2] = [
        (BTreeSet::new(), |error| {
            matches!(error, ExportError::Nothing)
        }),
        (
            BTreeSet::from([id("a"), EntryId::from_bytes([9; 16])]),
            |error| {
                matches!(
                    error,
                    ExportError::Vault(VaultError::Entry(EntryError::NotFound))
                )
            },
        ),
    ];
    let none = dir.path().join("none");
    for (only, is_right) in refused {
        let error = vault
            .export(
                &pw(PASSWORD),
                Some(&only),
                &pw("long enough"),
                PARAMS,
                &none,
            )
            .unwrap_err();
        assert!(is_right(&error), "{error:?}");
        assert!(!none.exists());
    }
}

/// An open vault alone gives no export, and no export is without a password.
#[test]
fn an_export_needs_both_passwords() {
    let (dir, vault) = named(&[("a", "sa")]);
    let file = dir.path().join("out");
    fs::write(&file, b"somebody's letter").unwrap();
    let short = vault.export(&pw(PASSWORD), None, &pw("seven77"), PARAMS, &file);
    assert!(matches!(
        short,
        Err(ExportError::Vault(VaultError::PasswordTooShort { .. }))
    ));
    let wrong = vault.export(&pw("guess"), None, &pw("long enough"), PARAMS, &file);
    assert!(matches!(
        wrong,
        Err(ExportError::Vault(VaultError::WrongPassword))
    ));
    for (own, its) in [("", EXPORT_PASSWORD), (PASSWORD, "")] {
        let empty = vault.export(&pw(own), None, &pw(its), PARAMS, &file);
        assert!(matches!(
            empty,
            Err(ExportError::Vault(VaultError::EmptyPassword))
        ));
    }
    assert_eq!(fs::read(&file).unwrap(), b"somebody's letter");
    let _ = export(&vault, None, &file);
    assert!(matches!(
        read(&file, PASSWORD),
        Err(ExportError::WrongPassword)
    ));
    assert!(matches!(
        read(&file, ""),
        Err(ExportError::Vault(VaultError::EmptyPassword))
    ));
}

#[test]
fn the_vaults_own_files_are_never_written_over() {
    let (dir, vault) = named(&[("a", "sa")]);
    for name in [
        "vault.asyc",
        "vault.asyc.bak",
        "vault.asyc.kept-1",
        "VAULT.ASYC",
    ] {
        let to = dir.path().join(name);
        let before = fs::read(&to).ok();
        let result = vault.export(&pw(PASSWORD), None, &pw("long enough"), PARAMS, &to);
        assert!(matches!(result, Err(ExportError::VaultsPlace)), "{name}");
        assert_eq!(fs::read(&to).ok(), before, "{name}");
    }
    // Another folder has room for any name.
    let other = tempfile::tempdir().unwrap();
    let _ = export(&vault, None, &other.path().join("vault.asyc"));
    let missing = other.path().join("no folder").join("x");
    assert!(matches!(
        vault.export(&pw(PASSWORD), None, &pw("long enough"), PARAMS, &missing),
        Err(ExportError::File { writing: true, .. })
    ));
}

#[test]
fn an_export_is_no_vault_and_a_vault_no_export() {
    let (dir, vault) = named(&[("a", "sa")]);
    let file = dir.path().join("out");
    let _ = export(&vault, None, &file);
    let exported = fs::read(&file).unwrap();
    assert!(matches!(
        format::inspect_with(&exported, Policy::TestVectors),
        Err(VaultError::Damaged {
            damage: Damage::NotAVault,
            ..
        })
    ));
    for other in [
        fs::read(vault.path()).unwrap(),
        b"PK\x03\x04 and more".to_vec(),
    ] {
        fs::write(&file, other).unwrap();
        assert!(matches!(
            read(&file, PASSWORD),
            Err(ExportError::NotAnExport)
        ));
    }
    assert!(matches!(
        read(&dir.path().join("gone"), PASSWORD),
        Err(ExportError::File { writing: false, .. })
    ));
}

#[test]
fn nothing_is_in_it_in_the_clear_nor_printed() {
    let (dir, vault) = named(&[("a-name-of-a-host", "hunter2-secret")]);
    let file = dir.path().join("out");
    let _ = export(&vault, None, &file);
    let bytes = fs::read(&file).unwrap();
    let id = *vault.vault_id().as_bytes();
    let hidden: [&[u8]; 4] = [b"hunter2-secret", b"a-name-of-a-host", b"entries", &id];
    for hidden in hidden {
        assert!(!bytes.windows(hidden.len()).any(|window| window == hidden));
    }
    let import = read(&file, EXPORT_PASSWORD).unwrap();
    let printed = format!(
        "{import:?}{:?}{:?}{:?}",
        import.items(&vault),
        Take::As("a-name-of-a-host".to_owned()),
        read(&file, "wrong-guess").unwrap_err(),
    );
    for hidden in ["hunter2-secret", "a-name-of-a-host", "wrong-guess"] {
        assert!(!printed.contains(hidden), "{printed}");
    }
}

#[test]
fn every_changed_byte_and_every_length_is_refused() {
    let good = bytes_of(&[entry("a", "sa")]);
    let try_it = |bytes: &[u8]| open(bytes, &pw(EXPORT_PASSWORD), Policy::TestVectors);
    assert_eq!(try_it(&good).unwrap().len(), 1);
    for length in 0..good.len() {
        let result = try_it(&good[..length]);
        assert!(
            matches!(
                result,
                Err(ExportError::Damaged(
                    Damage::Truncated | Damage::ChecksumMismatch
                ))
            ),
            "{length}"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert!(try_it(&longer).is_err());
    for at in 0..good.len() {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        assert!(try_it(&bytes).is_err(), "{at}");
        if at < good.len() - CHECKSUM_LEN {
            // Changed on purpose, with the checksum made right.
            reseal(&mut bytes);
            assert!(try_it(&bytes).is_err(), "{at}, resealed");
        }
    }
    let mut newer = good.clone();
    newer[9] = 2;
    reseal(&mut newer);
    assert!(matches!(
        try_it(&newer),
        Err(ExportError::UnsupportedVersion { found: 2 })
    ));
    // The costs of the tests are below what the product reads, before it derives anything.
    assert!(matches!(
        open(&good, &pw(EXPORT_PASSWORD), Policy::Production),
        Err(ExportError::Vault(VaultError::KdfParamsRejected { .. }))
    ));
    // And no cheaper one is written.
    let (dir, vault) = named(&[("a", "sa")]);
    let to = dir.path().join("x");
    assert!(matches!(
        vault.export(
            &pw(PASSWORD),
            None,
            &pw("long enough"),
            KdfParams::test(8, 1),
            &to
        ),
        Err(ExportError::Vault(VaultError::KdfParamsRejected { .. }))
    ));
    assert!(!to.exists());
}

#[test]
fn an_export_with_security_keys_in_it_is_refused() {
    let contents = Contents {
        entries: vec![entry("a", "sa")],
        security_keys: vec![sample_record(1)],
    };
    let bytes = seal(&mut contents::encode(&contents).unwrap());
    assert!(matches!(
        open(&bytes, &pw(EXPORT_PASSWORD), Policy::TestVectors),
        Err(ExportError::Damaged(Damage::InvalidContents(_)))
    ));
}

#[test]
fn names_that_are_taken_are_the_users_choice() {
    let (_dir, mut vault) = named(&[("same", "1"), ("web", "old"), ("web (2)", "x")]);
    vault.set_notes("web", "mine").unwrap();
    let web = vault.entry("web").unwrap().id();
    let entries = [
        entry("new", "n"),
        entry("same", "1"),
        entry("web", "theirs"),
        entry("web (3)", "y"),
    ];
    let mut import = import_of(&entries);
    let items = import.items(&vault);
    let found: Vec<_> = items
        .iter()
        .map(|item| (item.taken, item.free_name.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            (Taken::No, "new"),
            (Taken::Same, "same (2)"),
            (Taken::Other, "web (4)"),
            (Taken::No, "web (3)"),
        ]
    );
    let takes = [
        Take::As("renamed".to_owned()),
        Take::Leave,
        Take::Replace,
        Take::As("web (3)".to_owned()),
    ];
    let imported = vault.import(&mut import, &takes).unwrap();
    assert_eq!((imported.added, imported.replaced), (2, 1));
    let names: Vec<_> = vault.entries().map(Entry::name).collect();
    assert_eq!(names, ["renamed", "same", "web", "web (2)", "web (3)"]);
    assert_eq!(secret_of(&vault, "web"), b"theirs");
    let replaced = vault.entry("web").unwrap();
    assert_eq!((replaced.id(), replaced.notes()), (web, ""));
    assert!(replaced.modified() > 8);

    // Nothing taken is no change.
    vault.save().unwrap();
    let mut import = import_of(&entries);
    let nothing = [const { Take::Leave }; 4];
    assert_eq!(
        vault.import(&mut import, &nothing).unwrap(),
        Imported::default()
    );
    assert!(!vault.is_dirty());
}

#[test]
fn an_import_is_done_whole_or_not_at_all() {
    let (_dir, mut vault) = named(&[("web", "old")]);
    let invisible = Entry {
        notes: "a\u{200b}b".to_owned(),
        ..entry("odd", "o")
    };
    let entries = [entry("new", "n"), invisible, entry("other", "x")];
    let mut import = import_of(&entries);
    assert!(import.items(&vault)[1].problem.is_some());
    let take = |name: &str| Take::As(name.to_owned());
    let refused = [
        vec![take("fine"), Take::Leave],
        vec![take("fine"), Take::Leave, take("web")],
        vec![take("fine"), Take::Leave, take("fine")],
        vec![take("fine"), Take::Leave, take(" x")],
        vec![take("fine"), Take::Leave, take("")],
        vec![take("fine"), Take::Leave, Take::Replace],
        vec![take("fine"), take("odd"), Take::Leave],
    ];
    for takes in refused {
        let error = vault.import(&mut import, &takes).unwrap_err();
        assert!(matches!(error, VaultError::Entry(_)), "{error:?}");
        assert_eq!(vault.entries().len(), 1, "{takes:?}");
        assert_eq!(import.entries.len(), 3, "it can be tried again");
        assert!(!vault.is_dirty());
    }
    let takes = [take("fine"), Take::Leave, take("x")];
    vault.import(&mut import, &takes).unwrap();
    assert_eq!(vault.entries().len(), 3);
}

#[test]
fn no_import_makes_a_vault_too_large() {
    let (_dir, mut vault) = vault(Vec::new());
    for number in 0..MAX_ENTRIES - 1 {
        vault
            .add(&format!("e{number:05}"), password("p"), "")
            .unwrap();
    }
    let mut import = import_of(&[entry("x", "x"), entry("y", "y")]);
    let both = [Take::As("x".to_owned()), Take::As("y".to_owned())];
    assert!(matches!(
        vault.import(&mut import, &both),
        Err(VaultError::Entry(EntryError::TooManyEntries { .. }))
    ));
    let one = [Take::As("x".to_owned()), Take::Leave];
    vault.import(&mut import, &one).unwrap();
    assert_eq!(vault.entries().len(), MAX_ENTRIES);

    vault.entries_len = MAX_FILE_BYTES - crate::vault::MAX_OVERHEAD - 20;
    vault.contents.entries.truncate(1);
    let mut import = import_of(&[entry("y", "y")]);
    assert!(matches!(
        vault.import(&mut import, &[Take::As("y".to_owned())]),
        Err(VaultError::TooLarge)
    ));
}

#[test]
fn a_free_name_is_a_name() {
    let long = "n".repeat(MAX_NAME_CHARS);
    // A space is where it is cut off.
    let spaced = format!("{} {}", "n".repeat(MAX_NAME_CHARS - 5), "n".repeat(4));
    let names = BTreeSet::from([long.clone(), spaced.clone()]);
    for name in [&long, &spaced] {
        let free = free_name(name, &names);
        validate_name(&free).unwrap();
        assert!(!names.contains(&free));
    }
    let taken = BTreeSet::from(["a".to_owned(), "a (2)".to_owned()]);
    assert_eq!(free_name("a", &taken), "a (3)");
}

/// A file with the export where the user wants it, and nothing beside it.
#[test]
fn an_export_leaves_no_other_file() {
    let (_dir, vault) = named(&[("a", "sa")]);
    let out = tempfile::tempdir().unwrap();
    let file: PathBuf = out.path().join("out");
    let _ = export(&vault, None, &file);
    let _ = export(&vault, None, &file);
    let files: Vec<_> = fs::read_dir(out.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(files, [file]);
}

proptest! {
    #[test]
    fn hostile_bytes_are_no_export(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let mut named = EXPORT_MAGIC.to_vec();
        named.extend_from_slice(&bytes);
        let mut resealed = named.clone();
        if resealed.len() > CHECKSUM_LEN {
            reseal(&mut resealed);
        }
        for bytes in [&bytes, &named, &resealed] {
            prop_assert!(read_header(bytes, Policy::Production).is_err());
            prop_assert!(read_contents(bytes).is_err());
        }
    }
}
