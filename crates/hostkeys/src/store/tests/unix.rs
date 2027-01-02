//! Linux and macOS: modes, symbolic links, pipes.

use std::fs::Permissions;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;

use super::*;

/// A folder with our file in it, which knows [`ED`] for `a.example.org`.
fn with_our_file(root: &Path) -> (PathBuf, KnownHosts, Target) {
    let folder = root.join("asya-connect");
    let store = KnownHosts::new(folder.join("known_hosts"), vec![], vec![]);
    let target = Target::new("a.example.org", 22).unwrap();
    let key = PublicKey::from_openssh(ED).unwrap();
    store.trust(&target, &key, SystemTime::now()).unwrap();
    (folder, store, target)
}

#[test]
fn our_file_and_its_folder_are_private() {
    let dir = tempfile::tempdir().unwrap();
    let (folder, store, target) = with_our_file(dir.path());
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&folder), 0o700);
    assert_eq!(mode(store.own_path()), 0o600);
    // One that others could read is private again after the next change.
    fs::set_permissions(store.own_path(), Permissions::from_mode(0o644)).unwrap();
    assert_eq!(store.forget(&target).unwrap().removed, 1);
    assert_eq!(mode(store.own_path()), 0o600);
}

/// Whoever can write to the folder can put a file with a key of theirs in our file's place.
#[test]
fn our_file_is_not_used_in_a_folder_others_can_change() {
    let dir = tempfile::tempdir().unwrap();
    let (folder, store, target) = with_our_file(dir.path());
    let before = fs::read(store.own_path()).unwrap();
    let names = || {
        let mut names: Vec<_> = fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let there = names();
    let other = PublicKey::from_openssh(EC).unwrap();
    for (unsafe_folder, mode) in [
        (folder.as_path(), 0o770),
        (folder.as_path(), 0o702),
        (folder.as_path(), 0o1777),
        (dir.path(), 0o770),
    ] {
        fs::set_permissions(unsafe_folder, Permissions::from_mode(mode)).unwrap();
        let now = SystemTime::now();
        let errors = [
            store.check(&target, &offered(ED), now).unwrap_err(),
            store.trust(&target, &other, now).unwrap_err(),
            store.replace(&target, &other, now).unwrap_err(),
            store.forget(&target).unwrap_err(),
        ];
        for error in errors {
            match &error {
                KnownHostsError::UnsafeFolder(found) => {
                    assert_eq!(found.path, unsafe_folder.canonicalize().unwrap());
                }
                other => panic!("{mode:o}: {other:?}"),
            }
            // It says what to do. Which folder it is, is in the value.
            let text = error.to_string();
            assert!(
                text.contains("let only yourself change that folder"),
                "{text}"
            );
        }
        fs::set_permissions(unsafe_folder, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(names(), there);
        assert_eq!(fs::read(store.own_path()).unwrap(), before);
    }
    // The way out the message gives: with the rights taken away, everything is as before.
    assert!(matches!(
        store
            .check(&target, &offered(ED), SystemTime::now())
            .unwrap()
            .verdict,
        Verdict::Known(_)
    ));
}

/// Others could have put a key of theirs in, or taken out the one that no longer fits.
#[test]
fn our_file_is_not_used_when_others_could_write_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let (_, store, target) = with_our_file(dir.path());
    let before = fs::read(store.own_path()).unwrap();
    let other = PublicKey::from_openssh(EC).unwrap();
    let now = SystemTime::now();
    let set = |mode| fs::set_permissions(store.own_path(), Permissions::from_mode(mode)).unwrap();
    for mode in [0o620, 0o666] {
        set(mode);
        for error in [
            store.check(&target, &offered(ED), now).unwrap_err(),
            store.trust(&target, &other, now).unwrap_err(),
            store.replace(&target, &other, now).unwrap_err(),
            store.forget(&target).unwrap_err(),
        ] {
            assert!(
                matches!(&error, KnownHostsError::UnsafeFile(found)
                    if found.path == store.own_path().canonicalize().unwrap()),
                "{mode:o}: {error:?}"
            );
        }
        // Nor is it made to look sound.
        let now = fs::metadata(store.own_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(now, mode);
        assert_eq!(fs::read(store.own_path()).unwrap(), before);
    }
    // One that others can read is no danger.
    set(0o644);
    assert!(matches!(
        store.check(&target, &offered(ED), now).unwrap().verdict,
        Verdict::Known(_)
    ));
}

/// The disk a folder's link leads to may not be there now: the keys are not gone, and a changed one
/// must not look new.
#[test]
fn our_file_behind_a_folder_link_that_leads_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    symlink(dir.path().join("unplugged"), dir.path().join("link")).unwrap();
    let target = Target::new("a.example.org", 22).unwrap();
    let key = PublicKey::from_openssh(ED).unwrap();
    for below in ["known_hosts", "asya-connect/known_hosts"] {
        let store = KnownHosts::new(dir.path().join("link").join(below), vec![], vec![]);
        assert!(
            matches!(store.snapshot(), Err(KnownHostsError::Read { .. })),
            "{below}"
        );
        assert!(store.trust(&target, &key, SystemTime::now()).is_err());
        assert!(store.forget(&target).is_err());
    }
    assert!(!dir.path().join("unplugged").exists());
}

/// A folder others can only read is no danger: known hosts are no secret.
#[test]
fn our_file_is_used_in_a_folder_others_can_read() {
    let dir = tempfile::tempdir().unwrap();
    let (folder, store, target) = with_our_file(dir.path());
    fs::set_permissions(&folder, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(store.forget(&target).unwrap().removed, 1);
}

/// The user's own OpenSSH files are believed as `ssh` believes them: it does not look at their
/// folder.
#[test]
fn the_users_files_are_read_wherever_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let shared = dir.path().join("shared");
    fs::create_dir(&shared).unwrap();
    let file = shared.join("known_hosts");
    fs::write(&file, format!("a.example.org {ED}\n")).unwrap();
    fs::set_permissions(&shared, Permissions::from_mode(0o777)).unwrap();
    let link = dir.path().join("link");
    symlink(&file, &link).unwrap();
    let store = KnownHosts::new(dir.path().join("own"), vec![link], vec![]);
    let target = Target::new("a.example.org", 22).unwrap();
    assert!(matches!(
        store
            .check(&target, &offered(ED), SystemTime::now())
            .unwrap()
            .verdict,
        Verdict::Known(_)
    ));
}

#[test]
fn a_link_with_a_leftovers_name_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (folder, store, target) = with_our_file(dir.path());
    let outside = dir.path().join("outside");
    fs::write(&outside, "keep").unwrap();
    let link = folder.join(".known_hosts.0123456789abcdef.tmp");
    symlink(&outside, &link).unwrap();
    store.forget(&target).unwrap();
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
}

#[test]
fn our_file_behind_a_symbolic_link() {
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("known_hosts");
    let ed = PublicKey::from_openssh(ED).unwrap();
    let target = Target::new("a.example.org", 22).unwrap();
    // A link to nothing fails closed: it is not "no keys saved".
    symlink(dir.path().join("elsewhere"), &link).unwrap();
    let store = KnownHosts::new(link.clone(), vec![], vec![]);
    assert!(matches!(
        store.snapshot(),
        Err(KnownHostsError::Read { .. })
    ));
    assert!(store.trust(&target, &ed, SystemTime::now()).is_err());
    assert!(!dir.path().join("elsewhere").exists());
    // A link to a file: read and written through, and kept a link.
    fs::write(dir.path().join("elsewhere"), "").unwrap();
    store.trust(&target, &ed, SystemTime::now()).unwrap();
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::read_to_string(dir.path().join("elsewhere"))
            .unwrap()
            .starts_with("a.example.org ssh-ed25519 ")
    );
    assert!(matches!(
        store
            .check(&target, &offered(ED), SystemTime::now())
            .unwrap()
            .verdict,
        Verdict::Known(_)
    ));
}

#[test]
fn a_fifo_is_never_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    // As a user file: reported, not waited for.
    let store = KnownHosts::new(dir.path().join("own"), vec![fifo.clone()], vec![]);
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.unread().len(), 1);
    // As the system's: too.
    let store = KnownHosts::new(dir.path().join("own"), vec![], vec![fifo.clone()]);
    assert_eq!(store.snapshot().unwrap().unread().len(), 1);
    // As our own file: an error.
    let store = KnownHosts::new(fifo, vec![], vec![]);
    assert!(store.snapshot().is_err());
}
