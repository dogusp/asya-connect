//! A new vault where a damaged one is.

use asya_connect_vault::Damage;

use super::*;

const NEW: &str = "another horse";

/// Every file in the vault's folder but its lock, by name.
fn files(room: &Room) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<_> = fs::read_dir(room.dir.path())
        .unwrap()
        .map(|entry| entry.unwrap())
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (name, entry.path())
        })
        .filter(|(name, _)| name != "vault.asyc.lock")
        .map(|(name, path)| (name, fs::read(path).unwrap()))
        .collect();
    all.sort();
    all
}

fn aside(room: &Room) -> Vec<Vec<u8>> {
    files(room)
        .into_iter()
        .filter(|(name, _)| name.starts_with("vault.asyc.damaged-"))
        .map(|(_, bytes)| bytes)
        .collect()
}

#[tokio::test]
async fn both_damaged_files_are_kept_beside_the_new_vault() {
    let room = Room::new(LockPolicy::default());
    fs::write(room.path(), b"damaged").unwrap();
    fs::write(room.backup(), b"its backup").unwrap();
    let opened = room.vault.open_with_password(pw(PASSWORD)).await;
    assert!(matches!(
        failed(opened),
        VaultError::Damaged {
            damage: Damage::NotAVault | Damage::Truncated,
            ..
        }
    ));
    assert!(matches!(
        failed(room.vault.create(pw(NEW)).await),
        VaultError::AlreadyExists
    ));

    room.vault.create_beside_damaged(pw(NEW)).await.unwrap();
    assert!(room.vault.is_open());
    assert!(room.names().await.is_empty());
    let mut kept = aside(&room);
    kept.sort();
    assert_eq!(kept, [b"damaged".to_vec(), b"its backup".to_vec()]);
    // The user finds them where old copies are shown, and may delete them there.
    let old = room.vault.old_copies().await.unwrap();
    assert_ne!(old, OldCopies::default());

    room.vault.lock();
    room.vault.open_with_password(pw(NEW)).await.unwrap();
}

#[tokio::test]
async fn a_sound_vault_is_never_moved() {
    let mut room = Room::open().await;
    room.vault.lock();
    room.locked().await;
    let before = files(&room);
    assert!(matches!(
        failed(room.vault.create_beside_damaged(pw(NEW)).await),
        VaultError::AlreadyExists
    ));
    assert_eq!(files(&room), before);

    // Nor one whose backup is sound: opening it brings that back.
    fs::write(room.path(), b"damaged").unwrap();
    let sound = before
        .iter()
        .find(|(name, _)| name == "vault.asyc")
        .map(|(_, bytes)| bytes.clone())
        .unwrap();
    fs::write(room.backup(), sound).unwrap();
    let before = files(&room);
    assert!(matches!(
        failed(room.vault.create_beside_damaged(pw(NEW)).await),
        VaultError::AlreadyExists
    ));
    assert_eq!(files(&room), before);
    room.reopen().await;
    assert_eq!(room.names().await, ["web"]);
}

/// Contents that were changed, under a checksum that was made to fit, are seen only with the key.
#[tokio::test]
async fn damage_that_only_opening_sees_counts_for_that_file_alone() {
    let mut room = Room::open().await;
    room.vault.lock();
    room.locked().await;
    let _ = fs::remove_file(room.backup());
    let found = aside::version(&room.path());
    assert!(found.is_some());
    room.vault.inner.state().damaged = found;
    // Another version took its place: what was said of the first is not true of it.
    let sound = fs::read(room.path()).unwrap();
    fs::remove_file(room.path()).unwrap();
    fs::write(room.path(), [&sound[..], b""].concat()).unwrap();
    if aside::version(&room.path()) != found {
        assert!(matches!(
            failed(room.vault.create_beside_damaged(pw(NEW)).await),
            VaultError::AlreadyExists
        ));
        assert_eq!(fs::read(room.path()).unwrap(), sound);
    }
    room.vault.inner.state().damaged = aside::version(&room.path());
    room.vault.create_beside_damaged(pw(NEW)).await.unwrap();
    assert_eq!(aside(&room), [sound]);
}

#[tokio::test]
async fn nothing_is_moved_for_a_vault_that_will_not_be_made() {
    let room = Room::new(LockPolicy::default());
    fs::write(room.path(), b"damaged").unwrap();
    assert!(matches!(
        failed(room.vault.create_beside_damaged(pw("short")).await),
        VaultError::PasswordTooShort { .. }
    ));
    assert_eq!(
        files(&room),
        [("vault.asyc".to_owned(), b"damaged".to_vec())]
    );
}

#[tokio::test]
async fn it_goes_on_where_it_was_interrupted() {
    let room = Room::new(LockPolicy::default());
    // The vault was moved already, its backup not.
    fs::write(room.backup(), b"its backup").unwrap();
    let made = room
        .vault
        .create_beside_damaged_with_keyring(pw(NEW))
        .await
        .unwrap();
    assert!(made.keyring.is_ok());
    assert!(room.shelf.kept().is_some());
    assert_eq!(aside(&room), [b"its backup".to_vec()]);

    // Both were moved, and the new one was not made.
    let room = Room::new(LockPolicy::default());
    room.vault.create_beside_damaged(pw(NEW)).await.unwrap();
    assert!(aside(&room).is_empty());
}
