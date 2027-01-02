//! Linux and macOS: who may write to the vault's folder, by its mode.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::store::ByOthers;

#[test]
fn a_new_vault_gets_a_private_folder_and_a_shared_one_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("data").join("asya-connect");
    let path = nested.join("vault.asyc");
    drop(Vault::create_impl(&path, &pw(PASSWORD), PARAMS, Policy::TestVectors).unwrap());
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&nested), 0o700);
    assert_eq!(mode(&dir.path().join("data")), 0o700);

    for (shared, refused) in [(0o777, true), (0o770, true), (0o720, true), (0o755, false)] {
        fs::set_permissions(&nested, Permissions::from_mode(shared)).unwrap();
        let result = open(&path, PASSWORD);
        assert_eq!(
            matches!(result, Err(VaultError::UnsafeFolder(_))),
            refused,
            "{shared:o}: {result:?}"
        );
        drop(result);
        let other = nested.join("other.asyc");
        let created = Vault::create_impl(&other, &pw(PASSWORD), PARAMS, Policy::TestVectors);
        assert_eq!(
            matches!(created, Err(VaultError::UnsafeFolder(_))),
            refused,
            "{shared:o}"
        );
        drop(created);
        for name in ["other.asyc", "other.asyc.lock"] {
            let _ = fs::remove_file(nested.join(name));
        }
    }
}

/// A copy made with an ordinary umask lets others read it. What others could write is this vault's all
/// the same, as the key proves, so it opens; the user is told.
#[test]
fn a_vault_file_others_could_open_is_closed_and_told() {
    for (bits, others) in [(0o644, ByOthers::Read), (0o666, ByOthers::Write)] {
        let dir = tempfile::tempdir().unwrap();
        let (path, vault) = create(dir.path());
        drop(vault);
        fs::set_permissions(&path, Permissions::from_mode(bits)).unwrap();
        // A wrong password says nothing about it, so nothing is changed yet either.
        assert!(open(&path, "wrong").is_err());
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), bits);
        let opened = open(&path, PASSWORD).unwrap();
        let [found] = opened.exposed[..] else {
            panic!("{:?}", opened.exposed);
        };
        assert_eq!(
            (found.file, found.others, found.closed),
            (VaultFile::Vault, others, true)
        );
        assert_eq!(mode(), 0o600);
        drop(opened);
        assert!(open(&path, PASSWORD).unwrap().exposed.is_empty());
    }
}

/// A sound vault opens also when its temporary files cannot be removed.
#[test]
fn leftovers_that_cannot_be_removed_do_not_keep_the_vault_closed() {
    for recovered in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (path, vault) = prepared(dir.path(), recovered);
        drop(vault);
        let leftover = dir.path().join(".vault.asyc.0123456789abcdef.tmp");
        fs::write(&leftover, b"half written").unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o500)).unwrap();
        // (Root may change every folder.)
        let is_kept_out = fs::write(dir.path().join("probe"), b"").is_err();
        let opened = open(&path, PASSWORD).unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        assert_eq!(opened.recovery.is_some(), recovered);
        if is_kept_out {
            assert!(
                matches!(
                    opened.cleanup_error,
                    Some(VaultError::Io {
                        step: IoStep::RemoveStale,
                        ..
                    })
                ),
                "{:?}",
                opened.cleanup_error
            );
            assert!(leftover.exists());
        }
        assert_eq!(passwords(&opened.vault), model(&[("a", "pa")]));
        drop(opened);
        assert!(open(&path, PASSWORD).unwrap().cleanup_error.is_none());
        assert!(!leftover.exists());
    }
}

#[test]
fn a_backup_that_cannot_be_replaced_in_a_read_only_folder_is_replaced_later() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = create(dir.path());
    drop(vault);
    let bak = backup(&path);
    fs::write(&bak, b"not this vault's").unwrap();
    // The save cannot create its temporary file.
    fs::set_permissions(dir.path(), Permissions::from_mode(0o500)).unwrap();
    let opened = open(&path, PASSWORD).unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(opened.retire_error, Some(VaultError::Io { .. })),
        "{:?}",
        opened.retire_error
    );
    let mut vault = opened.vault;
    assert!(vault.is_dirty());
    vault.save().unwrap();
    assert_eq!(fs::read(&bak).unwrap(), fs::read(&path).unwrap());
}

/// An export in a folder of the user's own is the user's alone; in one that others may write to, they may
/// take it, and the user is told.
#[test]
fn an_export_others_may_read_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    for (bits, private) in [(0o700, true), (0o777, false)] {
        let out = dir.path().join(format!("{bits:o}"));
        fs::create_dir(&out).unwrap();
        fs::set_permissions(&out, Permissions::from_mode(bits)).unwrap();
        let file = out.join("credentials");
        let exported = vault
            .export(&pw(PASSWORD), None, &pw("long enough"), PARAMS, &file)
            .unwrap();
        assert_eq!(exported.private, private, "{bits:o}");
        if private {
            let mode = fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
    }
}
