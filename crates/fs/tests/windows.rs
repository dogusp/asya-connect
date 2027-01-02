//! Windows: links and junctions, files other programs hold, long paths.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

mod common;

use std::fs::{self, OpenOptions};
use std::os::windows::fs::{OpenOptionsExt, symlink_file};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use asya_connect_fs::{
    EntryKind, FileName, Folder, FsError, Marked, Others, Privacy, Replace, Synced, check_program,
    home, mark_downloaded,
};
use common::{MAX, name, names, private, text};

const SHARE_READ: u32 = 1;
const SHARE_WRITE: u32 = 2;
const SHARE_DELETE: u32 = 4;

/// A junction, which every user may make.
fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success());
}

/// Opens a file as another program might: letting others do what `share` says.
fn held(path: &Path, share: u32) -> fs::File {
    OpenOptions::new()
        .read(true)
        .share_mode(share)
        .open(path)
        .unwrap()
}

#[test]
fn junctions_are_never_entered() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("file"), b"outside").unwrap();
    junction(&root.path().join("junction"), outside.path());
    let folder = private(root.path());
    let link = name("junction");
    assert_eq!(folder.look(&link).unwrap().unwrap().kind, EntryKind::Link);
    assert!(matches!(folder.sub(&link), Err(FsError::Link)));
    assert!(matches!(folder.read(&link, MAX), Err(FsError::Link)));
    assert!(matches!(
        folder.remove_empty(&link),
        Err(FsError::NotAFolder)
    ));
    assert!(folder.remove_all(&link).unwrap());
    assert!(names(&folder).is_empty());
    assert!(outside.path().join("file").exists());
}

/// Making a symbolic link takes an administrator, or Windows' developer mode, which the test computer
/// has on; where it is off this fails and says so.
#[test]
fn symbolic_links_are_never_followed() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("file");
    fs::write(&target, b"outside").unwrap();
    symlink_file(&target, root.path().join("link")).expect("turn on Windows' developer mode");
    let folder = private(root.path());
    assert!(matches!(
        folder.read(&name("link"), MAX),
        Err(FsError::Link)
    ));
    assert!(matches!(folder.lock(&name("link")), Err(FsError::Link)));
    let _ = folder
        .write(&name("link"), b"inside", Replace::Existing)
        .unwrap();
    assert_eq!(text(&folder, &name("link")).unwrap(), "inside");
    assert_eq!(fs::read(&target).unwrap(), b"outside");
}

#[test]
fn a_file_others_read_is_replaced_and_they_keep_the_old_one() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("file"), b"old", Replace::New).unwrap();
    let path = root.path().join("file");
    let mut reader = held(&path, SHARE_READ | SHARE_WRITE | SHARE_DELETE);
    let written = folder
        .write(&name("file"), b"new", Replace::Existing)
        .unwrap();
    assert_eq!(written.folder, Synced::NotOffered);
    let mut old = String::new();
    std::io::Read::read_to_string(&mut reader, &mut old).unwrap();
    assert_eq!(old, "old");
    assert_eq!(text(&folder, &name("file")).unwrap(), "new");
}

/// A scanner holds a file for a moment: nothing is lost and nobody is told.
#[test]
fn a_file_that_is_held_for_a_moment_is_waited_for() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("file"), b"old", Replace::New).unwrap();
    let scanner = held(&root.path().join("file"), SHARE_READ);
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(scanner);
        });
        let _ = folder
            .write(&name("file"), b"new", Replace::Existing)
            .unwrap();
    });
    assert_eq!(text(&folder, &name("file")).unwrap(), "new");
}

#[test]
fn a_file_that_stays_held_is_an_error_and_keeps_its_contents() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("file"), b"old", Replace::New).unwrap();
    let holder = held(&root.path().join("file"), SHARE_READ);
    let started = Instant::now();
    let error = folder
        .write(&name("file"), b"new", Replace::Existing)
        .unwrap_err();
    assert!(
        matches!(error, FsError::InUse(_) | FsError::Denied(_)),
        "{error:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    drop(holder);
    assert_eq!(names(&folder), ["file"]);
    assert_eq!(text(&folder, &name("file")).unwrap(), "old");
}

#[test]
fn a_file_nobody_may_read_now_is_in_use_and_not_missing() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("file"), b"", Replace::New).unwrap();
    let _holder = held(&root.path().join("file"), 0);
    assert!(matches!(
        folder.read(&name("file"), MAX),
        Err(FsError::InUse(_))
    ));
    // What it is can still be seen.
    assert!(folder.look(&name("file")).unwrap().is_some());
}

/// What sources must know: every handle below a folder is closed before it is renamed.
#[test]
fn a_folder_with_something_open_in_it_is_not_renamed() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    folder.make(&name("one")).unwrap();
    let one = folder.sub(&name("one")).unwrap();
    one.make(&name("below")).unwrap();
    let below = one.sub(&name("below")).unwrap();
    drop(one);
    let error = folder
        .rename_new(&name("one"), &folder, &name("two"))
        .unwrap_err();
    assert!(
        matches!(error, FsError::Denied(_) | FsError::InUse(_)),
        "{error:?}"
    );
    drop(below);
    folder
        .rename_new(&name("one"), &folder, &name("two"))
        .unwrap();
}

#[test]
fn a_read_only_file_is_not_replaced_but_removed() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("file"), b"old", Replace::New).unwrap();
    let path = root.path().join("file");
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&path, permissions).unwrap();
    assert!(matches!(
        folder.write(&name("file"), b"new", Replace::Existing),
        Err(FsError::Denied(_))
    ));
    assert_eq!(text(&folder, &name("file")).unwrap(), "old");
    assert!(folder.remove_file(&name("file")).unwrap());
    assert!(names(&folder).is_empty());
}

#[test]
fn paths_longer_than_260_characters_work() {
    let root = tempfile::tempdir().unwrap();
    let mut path: PathBuf = root.path().to_path_buf();
    for _ in 0..6 {
        path.push("a folder with a name of fifty characters, or about");
    }
    assert!(path.as_os_str().len() > 300);
    let folder = Folder::create(&path, Privacy::Private).unwrap();
    let long = FileName::new("x".repeat(255)).unwrap();
    let _ = folder.write(&long, b"long", Replace::New).unwrap();
    assert_eq!(text(&folder, &long).unwrap(), "long");
    let top = private(root.path());
    drop(folder);
    let first = name("a folder with a name of fifty characters, or about");
    assert!(top.remove_all(&first).unwrap());
}

/// Names that Linux can put on a share, and that the older calls of Windows take for devices.
#[test]
fn device_names_are_ordinary_files_here() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    for odd in ["con", "nul.toml", "ends in a dot."] {
        let odd = name(odd);
        assert!(odd.portable().is_err());
        let _ = folder.write(&odd, b"odd", Replace::New).unwrap();
        assert_eq!(text(&folder, &odd).unwrap(), "odd");
        assert!(folder.remove_file(&odd).unwrap());
    }
}

/// The user's own profile, and everything above it, is as Windows makes it.
#[test]
fn what_others_could_do_with_a_file_is_told_before_it_is_taken_away() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    for (right, wanted) in [("R", Others::Read), ("M", Others::Write)] {
        let _ = folder.write(&name("file"), b"", Replace::Existing).unwrap();
        assert_eq!(folder.others(&name("file")).unwrap(), Some(Others::Nothing));
        // `S-1-1-0` is everybody, whose name depends on the language.
        let status = Command::new("icacls")
            .arg(root.path().join("file"))
            .args(["/grant", &format!("*S-1-1-0:{right}")])
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(folder.others(&name("file")).unwrap(), Some(wanted));
        assert!(folder.secure(&name("file")).unwrap());
        assert_eq!(folder.others(&name("file")).unwrap(), Some(Others::Nothing));
    }
}

#[test]
fn a_folder_in_the_users_profile_is_private() {
    let profile = tempfile::tempdir_in(home().unwrap()).unwrap();
    Folder::claim(&profile.path().join("made").join("here")).unwrap();
}

#[test]
fn programs_of_windows_can_be_started() {
    let system = std::env::var_os("SystemRoot").unwrap();
    check_program(&Path::new(&system).join("System32").join("cmd.exe")).unwrap();
}

/// What Explorer and Office read beside a file.
fn mark_of(path: &Path) -> Option<String> {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    fs::read_to_string(stream).ok()
}

const MARK: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

#[test]
fn a_new_file_is_marked_while_it_is_empty() {
    let root = tempfile::tempdir().unwrap();
    let folder = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    let file = folder.create_file(&name("new.part")).unwrap().into_file();
    assert_eq!(mark_downloaded(&file).unwrap(), Marked::Yes);
    assert_eq!(
        mark_of(&root.path().join("new.part")).as_deref(),
        Some(MARK)
    );
    assert_eq!(file.metadata().unwrap().len(), 0);
    drop(file);
    // It goes with the file.
    folder
        .rename_new(&name("new.part"), &folder, &name("new.exe"))
        .unwrap();
    assert_eq!(mark_of(&root.path().join("new.exe")).as_deref(), Some(MARK));
}

#[test]
fn a_mark_that_warns_as_much_stays_and_any_other_is_replaced() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    fs::write(&path, b"text").unwrap();
    let changed = fs::metadata(&path).unwrap().modified().unwrap();
    let mark = || {
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        mark_downloaded(&file).unwrap()
    };
    assert_eq!(mark(), Marked::Yes);
    assert_eq!(mark_of(&path).as_deref(), Some(MARK));
    assert_eq!(fs::read(&path).unwrap(), b"text");
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), changed);
    let stream = root.path().join("file:Zone.Identifier");
    let browser_s = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.org/file\r\n";
    for (there, after) in [
        (browser_s, browser_s),
        ("[ZoneTransfer]\r\nZoneId=0\r\n", MARK),
    ] {
        fs::write(&stream, there).unwrap();
        assert_eq!(mark(), Marked::Yes);
        assert_eq!(mark_of(&path).as_deref(), Some(after));
    }
}
