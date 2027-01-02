//! Linux and macOS: modes, links, pipes, folders others can change.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

mod common;

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use asya_connect_fs::{
    EntryKind, FileName, Folder, FsError, Others, Privacy, Replace, Unsafe, UnsafeWhy,
    check_program, place_of, read_file,
};
use common::{MAX, name, names, private, text};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn why(error: FsError) -> UnsafeWhy {
    match error {
        FsError::Unsafe(Unsafe { why, .. }) => why,
        other => panic!("{other:?}"),
    }
}

#[test]
fn links_are_never_followed() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("file"), b"outside").unwrap();
    symlink(outside.path().join("file"), root.path().join("link")).unwrap();
    symlink(outside.path(), root.path().join("folder")).unwrap();
    symlink("nowhere", root.path().join("dangling")).unwrap();
    let folder = private(root.path());
    for link in ["link", "folder", "dangling"] {
        let link = name(link);
        assert_eq!(folder.look(&link).unwrap().unwrap().kind, EntryKind::Link);
        assert!(matches!(folder.read(&link, MAX), Err(FsError::Link)));
        assert!(matches!(folder.sub(&link), Err(FsError::Link)));
        assert!(matches!(folder.secure(&link), Err(FsError::Link)));
        assert!(matches!(folder.lock(&link), Err(FsError::Link)));
        assert!(matches!(
            folder.create_file(&link),
            Err(FsError::AlreadyExists)
        ));
    }
    // Replaced or removed is the link, and not what it points to.
    let _ = folder
        .write(&name("link"), b"inside", Replace::Existing)
        .unwrap();
    assert_eq!(text(&folder, &name("link")).unwrap(), "inside");
    assert!(folder.remove_all(&name("folder")).unwrap());
    assert!(folder.remove_file(&name("dangling")).unwrap());
    assert_eq!(fs::read(outside.path().join("file")).unwrap(), b"outside");
    assert_eq!(names(&folder), ["link"]);
}

#[test]
fn removing_a_folder_leaves_what_its_links_point_to() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("file"), b"outside").unwrap();
    fs::create_dir(root.path().join("folder")).unwrap();
    symlink(outside.path(), root.path().join("folder/link")).unwrap();
    let folder = private(root.path());
    assert!(folder.remove_all(&name("folder")).unwrap());
    assert!(outside.path().join("file").exists());
}

#[test]
fn a_pipe_is_no_file_and_nobody_waits_for_it() {
    let root = tempfile::tempdir().unwrap();
    let pipe = root.path().join("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let folder = private(root.path());
    let found = folder.look(&name("pipe")).unwrap().unwrap();
    assert_eq!(found.kind, EntryKind::Other);
    assert!(matches!(
        folder.read(&name("pipe"), MAX),
        Err(FsError::NotAFile)
    ));
    assert!(matches!(folder.lock(&name("pipe")), Err(FsError::NotAFile)));
    assert!(matches!(read_file(&pipe, MAX), Err(FsError::NotAFile)));
}

/// Opening a socket fails with the number that also means "the disk is gone". One name that anybody
/// can put in a shared folder must not make the whole folder look out of reach.
#[test]
fn a_socket_is_no_file_and_not_a_disk_that_is_gone() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("socket");
    let _socket = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let folder = private(root.path());
    let socket = name("socket");
    assert_eq!(
        folder.look(&socket).unwrap().unwrap().kind,
        EntryKind::Other
    );
    assert!(matches!(folder.read(&socket, MAX), Err(FsError::NotAFile)));
    assert!(matches!(folder.sub(&socket), Err(FsError::NotAFolder)));
    assert!(matches!(folder.lock(&socket), Err(FsError::NotAFile)));
    assert!(matches!(read_file(&path, MAX), Err(FsError::NotAFile)));
    assert!(matches!(check_program(&path), Err(FsError::NotAFile)));
}

/// A file with an access list: its group bits are the most the list gives, and not what its group may
/// do. The list goes along.
#[cfg(target_os = "linux")]
#[test]
fn a_shared_file_keeps_its_access_list_when_it_is_replaced() {
    use rustix::fs::{XattrFlags, fgetxattr, fgetxattr_query, fsetxattr};

    const LIST: &str = "system.posix_acl_access";
    /// `posix_acl_xattr_entry` of `linux/posix_acl_xattr.h`: what it is for, rights, who.
    const ENTRIES: [(u16, u16, u32); 5] = [
        (0x01, 6, u32::MAX), // the owner
        (0x02, 6, 1),        // the user with number 1
        (0x04, 0, u32::MAX), // the file's group: nothing
        (0x10, 6, u32::MAX), // the mask, which the mode shows
        (0x20, 0, u32::MAX), // everybody else
    ];
    let mut list = 2_u32.to_le_bytes().to_vec();
    for (what, rights, who) in ENTRIES {
        list.extend(what.to_le_bytes());
        list.extend(rights.to_le_bytes());
        list.extend(who.to_le_bytes());
    }
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    let folder = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    let old = fs::File::create(&path).unwrap();
    fsetxattr(&old, LIST, &list, XattrFlags::empty()).unwrap();
    assert_eq!(mode(&path), 0o660);
    let _ = folder
        .write(&name("file"), b"new", Replace::Existing)
        .unwrap();
    let new = fs::File::open(&path).unwrap();
    let mut found = vec![0; fgetxattr_query(&new, LIST).unwrap()];
    fgetxattr(&new, LIST, found.as_mut_slice()).unwrap();
    assert_eq!(found, list);
    assert_eq!(mode(&path), 0o660);
}

/// Everybody may add to the folder for temporary files, and nobody may touch what others have there:
/// as with `C:\` on Windows that is no reason against a program further down.
#[test]
fn a_program_is_judged_by_its_own_folder_and_less_by_those_above() {
    let root = tempfile::tempdir().unwrap();
    let above = root.path().join("above");
    let own = above.join("own");
    fs::create_dir_all(&own).unwrap();
    let program = own.join("program");
    fs::write(&program, b"").unwrap();
    set_mode(&program, 0o755);
    for (above_mode, own_mode, fine) in [
        (0o755, 0o755, true),
        (0o1777, 0o755, true),
        (0o777, 0o755, false),
        (0o755, 0o1777, false),
    ] {
        set_mode(&above, above_mode);
        set_mode(&own, own_mode);
        let result = check_program(&program);
        assert_eq!(result.is_ok(), fine, "{above_mode:o} {own_mode:o}");
    }
}

#[test]
fn what_is_private_has_private_modes() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("made/below");
    let folder = Folder::create(&path, Privacy::Private).unwrap();
    folder.make(&name("folder")).unwrap();
    let _ = folder.write(&name("file"), b"", Replace::New).unwrap();
    let _lock = folder.lock(&name("lock")).unwrap();
    assert_eq!(mode(&root.path().join("made")), 0o700);
    assert_eq!(mode(&path), 0o700);
    assert_eq!(mode(&path.join("folder")), 0o700);
    assert_eq!(mode(&path.join("file")), 0o600);
    assert_eq!(mode(&path.join("lock")), 0o600);
    // A private file replaces one that was open to others.
    set_mode(&path.join("file"), 0o644);
    let _ = folder.write(&name("file"), b"", Replace::Existing).unwrap();
    assert_eq!(mode(&path.join("file")), 0o600);
}

#[test]
fn a_shared_file_keeps_its_mode_when_it_is_replaced() {
    let root = tempfile::tempdir().unwrap();
    let folder = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    for wanted in [0o640, 0o664, 0o600] {
        fs::write(root.path().join("file"), b"old").unwrap();
        set_mode(&root.path().join("file"), wanted);
        let _ = folder
            .write(&name("file"), b"new", Replace::Existing)
            .unwrap();
        assert_eq!(mode(&root.path().join("file")), wanted);
    }
}

#[test]
fn a_folder_others_can_change_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("folder");
    fs::create_dir(&path).unwrap();
    for (bits, fine) in [
        (0o700, true),
        (0o755, true),
        (0o775, false),
        (0o707, false),
        (0o1777, false),
    ] {
        set_mode(&path, bits);
        match Folder::open(&path, Privacy::Private) {
            Ok(_) => assert!(fine, "{bits:o}"),
            Err(error) => {
                assert!(!fine, "{bits:o}");
                assert_eq!(why(error), UnsafeWhy::OthersMayWrite);
            }
        }
        // Who shares a folder decides who writes to it.
        Folder::open(&path, Privacy::AsTheFolder).unwrap();
    }
}

#[test]
fn a_folder_above_that_others_can_change_is_refused_by_name() {
    let root = tempfile::tempdir().unwrap();
    let above = root.path().join("above");
    let path = above.join("between/folder");
    fs::create_dir_all(&path).unwrap();
    set_mode(&path, 0o700);
    set_mode(&above, 0o777);
    let Err(FsError::Unsafe(found)) = Folder::open(&path, Privacy::Private) else {
        panic!("it was opened");
    };
    assert_eq!(found.why, UnsafeWhy::OthersMayWrite);
    assert_eq!(found.path, above.canonicalize().unwrap());
    // As in /tmp: others can add files there, and not touch ours.
    set_mode(&above, 0o1777);
    private(&path);
    // Below an open folder a new one is checked in the same way.
    private(&path).make(&name("sub")).unwrap();
    set_mode(&path.join("sub"), 0o770);
    assert!(matches!(
        private(&path).sub(&name("sub")),
        Err(FsError::Unsafe(_))
    ));
}

#[test]
fn claiming_takes_rights_away_and_gives_none() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("folder");
    fs::create_dir(&path).unwrap();
    for (before, after) in [
        (0o777, 0o700),
        (0o755, 0o700),
        (0o700, 0o700),
        (0o555, 0o500),
    ] {
        set_mode(&path, before);
        Folder::claim(&path).unwrap();
        assert_eq!(mode(&path), after, "{before:o}");
    }
    set_mode(&path, 0o700);
}

#[test]
fn securing_makes_a_file_private() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    fs::write(&file, b"").unwrap();
    let folder = private(root.path());
    for before in [0o644, 0o666, 0o400, 0o000] {
        set_mode(&file, before);
        assert!(folder.secure(&name("file")).unwrap());
        assert_eq!(mode(&file), 0o600, "{before:o}");
    }
}

#[test]
fn what_others_could_do_with_a_file_is_told_before_it_is_taken_away() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    fs::write(&file, b"").unwrap();
    let folder = private(root.path());
    for (bits, wanted) in [
        (0o600, Others::Nothing),
        (0o000, Others::Nothing),
        (0o644, Others::Read),
        (0o620, Others::Write),
        (0o666, Others::Write),
    ] {
        set_mode(&file, bits);
        assert_eq!(folder.others(&name("file")).unwrap(), Some(wanted));
        assert_eq!(mode(&file), bits, "asking changes nothing");
        assert!(folder.secure(&name("file")).unwrap());
        assert_eq!(folder.others(&name("file")).unwrap(), Some(Others::Nothing));
    }
    symlink("file", root.path().join("link")).unwrap();
    assert!(matches!(folder.others(&name("link")), Err(FsError::Link)));
}

/// Nothing is left behind where a private folder would be refused.
#[test]
fn no_folder_is_made_below_one_that_others_can_change() {
    let root = tempfile::tempdir().unwrap();
    let above = root.path().join("above");
    let middle = above.join("middle");
    fs::create_dir_all(&middle).unwrap();
    set_mode(&middle, 0o700);
    for (bits, fine) in [
        (0o777, false),
        (0o770, false),
        (0o1777, true),
        (0o755, true),
    ] {
        // At fault is the folder it would be made in, or one further up.
        for (open, new) in [
            (&above, above.join("new/folder")),
            (&above, middle.join("new/folder")),
        ] {
            set_mode(open, bits);
            for make in [
                |path: &Path| Folder::create(path, Privacy::Private),
                |path: &Path| Folder::claim(path),
            ] {
                let made = make(&new);
                assert_eq!(made.is_ok(), fine, "{bits:o}: {made:?}");
                assert_eq!(new.parent().unwrap().exists(), fine, "{bits:o}");
                let _ = fs::remove_dir_all(new.parent().unwrap());
            }
        }
    }
    // In a shared folder that is its owner's business.
    set_mode(&above, 0o777);
    Folder::create(&above.join("new"), Privacy::AsTheFolder).unwrap();
}

/// Closing any descriptor of a file drops the POSIX locks a process has on it. So neither looking at
/// a file nor securing it may open it, or SQLite's locks would be gone.
#[test]
fn securing_a_file_keeps_the_locks_on_it() {
    use rustix::fs::{FlockOperation, fcntl_lock};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    fs::write(&path, b"").unwrap();
    set_mode(&path, 0o644);
    let folder = private(root.path());
    let file = fs::File::options()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive).unwrap();
    assert!(folder.look(&name("file")).unwrap().is_some());
    assert_eq!(folder.others(&name("file")).unwrap(), Some(Others::Read));
    assert!(folder.secure(&name("file")).unwrap());
    // Only another process can see the lock.
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_that_asks_for_the_lock"])
        .env(LOCKED, &path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

const LOCKED: &str = "ASYA_CONNECT_FS_TEST_LOCKED";

/// Not a test by itself: fails if it gets the lock.
#[test]
fn child_that_asks_for_the_lock() {
    use rustix::fs::{FlockOperation, fcntl_lock};

    let Some(path) = std::env::var_os(LOCKED) else {
        return;
    };
    let file = fs::File::options()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    assert!(fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive).is_err());
}

#[test]
fn everything_stays_in_the_folder_that_was_opened() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("folder");
    fs::create_dir(&path).unwrap();
    let folder = private(&path);
    fs::rename(&path, root.path().join("moved")).unwrap();
    fs::create_dir(&path).unwrap();
    let _ = folder.write(&name("file"), b"", Replace::New).unwrap();
    assert!(root.path().join("moved/file").exists());
    assert!(!path.join("file").exists());
}

#[test]
fn a_chosen_link_leads_to_its_target() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path().canonicalize().unwrap();
    fs::create_dir(base.join("dotfiles")).unwrap();
    fs::write(base.join("dotfiles/hosts"), b"hosts").unwrap();
    symlink("dotfiles/hosts", base.join("link")).unwrap();
    symlink("dotfiles", base.join("folder")).unwrap();
    for path in ["link", "folder/hosts", "dotfiles/hosts"] {
        let place = place_of(&base.join(path)).unwrap();
        assert_eq!(place.folder, base.join("dotfiles"), "{path}");
        assert_eq!(place.name, name("hosts"));
        assert!(!place.dangling);
    }
    assert_eq!(
        read_file(&base.join("link"), MAX).unwrap().unwrap(),
        b"hosts"
    );
    symlink("nowhere", base.join("dangling")).unwrap();
    let place = place_of(&base.join("dangling")).unwrap();
    assert!(place.dangling);
    assert_eq!((place.folder, place.name), (base.clone(), name("dangling")));
    // What is missing behind a link that leads nowhere is not just missing.
    for path in ["dangling/hosts", "dangling/more/hosts"] {
        let place = place_of(&base.join(path)).unwrap();
        assert!(place.dangling, "{path}");
        assert_eq!(place.folder, base.join(path).parent().unwrap());
    }
    for path in ["none/hosts", "folder/none/hosts"] {
        assert!(!place_of(&base.join(path)).unwrap().dangling, "{path}");
    }
    // The folder itself may be chosen by a link too.
    let folder = private(&base.join("folder"));
    assert_eq!(folder.path(), base.join("dotfiles"));
}

#[test]
fn names_that_are_no_text_are_listed_and_removed() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let root = tempfile::tempdir().unwrap();
    let odd = OsStr::from_bytes(b"caf\xe9");
    fs::create_dir(root.path().join("folder")).unwrap();
    if fs::write(root.path().join("folder").join(odd), b"").is_err() {
        // APFS takes no such names, so there is nothing to find there.
        assert!(cfg!(target_os = "macos"));
        return;
    }
    let folder = private(root.path());
    let inside = folder.sub(&name("folder")).unwrap();
    let mut found = Vec::new();
    inside
        .names(|name| {
            found.push((name.to_os_string(), name.to_str().is_none()));
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(found, [(odd.to_owned(), true)]);
    assert!(inside.look(&FileName::new(odd).unwrap()).unwrap().is_some());
    assert!(folder.remove_all(&name("folder")).unwrap());
}

#[test]
fn a_program_others_can_change_is_not_started() {
    assert!(check_program(Path::new("/bin/ls")).unwrap().is_absolute());
    let root = tempfile::tempdir().unwrap();
    let program = root.path().join("program");
    fs::write(&program, b"").unwrap();
    set_mode(&program, 0o777);
    assert_eq!(
        why(check_program(&program).unwrap_err()),
        UnsafeWhy::OthersMayWrite
    );
    assert!(matches!(check_program(root.path()), Err(FsError::NotAFile)));
    assert!(matches!(
        check_program(&root.path().join("none")),
        Err(FsError::NotFound)
    ));
}

#[test]
fn a_folder_that_cannot_be_written_says_so() {
    let root = tempfile::tempdir().unwrap();
    if fs::metadata(root.path()).unwrap().uid() == 0 {
        // Root may write everywhere (a container of CI).
        return;
    }
    let folder = private(root.path());
    assert!(folder.is_writable().unwrap());
    set_mode(root.path(), 0o500);
    assert!(!folder.is_writable().unwrap());
    assert!(matches!(
        folder.write(&name("file"), b"", Replace::New),
        Err(FsError::Denied(_))
    ));
    set_mode(root.path(), 0o700);
}
