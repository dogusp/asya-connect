//! Windows.

use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use super::*;

/// Windows has no call that puts a folder's names on the disk.
pub(crate) const SYNCED: Synced = Synced::NotOffered;

fn run(command: &mut Command) {
    let status = command.stdout(Stdio::null()).status().unwrap();
    assert!(status.success());
}

/// A junction at `at` to the folder `to`, which need not be there. Every user may make one.
pub(crate) fn link(to: &Path, at: &Path) {
    run(Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(at)
        .arg(to));
}

/// A folder whose rights are given back when this is dropped.
pub(crate) struct Denied(PathBuf);

impl Drop for Denied {
    fn drop(&mut self) {
        run(Command::new("icacls")
            .arg(&self.0)
            .args(["/remove:d", "*S-1-1-0"]));
    }
}

/// Nothing can be made, renamed or removed in `dir` until what this returns is dropped.
pub(crate) fn read_only(dir: &Path) -> Denied {
    // `WD` and `AD` are to make files and folders in it, `DC` to remove what is in it.
    run(Command::new("icacls")
        .arg(dir)
        .args(["/deny", "*S-1-1-0:(WD,AD,DC)"]));
    Denied(dir.to_owned())
}

/// The file `name` in `dir` cannot be removed until what this returns is dropped.
pub(crate) fn not_removable(dir: &Path, name: &str) -> fs::File {
    fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(dir.join(name))
        .unwrap()
}

/// Makes folders one inside the other, also where the whole path is longer than 260 characters.
pub(crate) fn make_nested(dir: &Path, names: &[String]) {
    // `\\?\C:\…`, which has no such limit.
    let mut at = fs::canonicalize(dir).unwrap();
    for name in names {
        at.push(name);
        fs::create_dir(&at).unwrap();
    }
}

/// An editor or a virus scanner has the file open and lets nobody else at it.
#[test]
fn a_file_in_use_is_told_and_nothing_is_changed() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let top = ItemPath::root();
    let mut c = connection("web");
    let saved = source.create_connection(&top, &c).unwrap();
    let file = dir.path().join("web.toml");
    let before = fs::read(&file).unwrap();
    // Others may read it, not change, rename or remove it.
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&file)
        .unwrap();
    c.port = Some(Port::new(2222).unwrap());
    let error = source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap_err();
    assert!(matches!(error, WriteError::InUse(_)), "{error:?}");
    let error = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap_err();
    assert!(matches!(error, WriteError::InUse(_)), "{error:?}");
    drop(held);
    assert_eq!(fs::read(&file).unwrap(), before);
    assert!(hidden_entries(dir.path()).is_empty());
    source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
}

/// A folder with a file open in it cannot be renamed; its new name is saved all the same.
#[test]
fn a_folder_in_use_keeps_its_file_name_and_gets_its_new_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let web = source
        .create_folder(&ItemPath::root(), &folder("Web"))
        .unwrap()
        .path;
    fs::write(dir.path().join("web/README.md"), "x").unwrap();
    let held = not_removable(&dir.path().join("web"), "README.md");
    let Some(Item::Folder(item)) = source.item(&web) else {
        panic!("no folder");
    };
    let (mut properties, revision) = (item.folder.clone().unwrap(), item.revision);
    properties.name = Name::new("Front end").unwrap();
    let placed = source
        .save_folder(&web, revision.as_ref(), &properties)
        .unwrap();
    assert_eq!(placed.path, web);
    assert_eq!(source.item(&web).unwrap().name(), "Front end");
    drop(held);
}

/// What another system put on a share under a name this one does not have cannot be made here, so
/// it is asked for by its item path alone.
#[test]
fn a_reserved_name_is_never_taken_for_a_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    for at in ["con", "nul", "com1"] {
        let error = source
            .create_connection(&path(at), &connection("x"))
            .unwrap_err();
        assert!(!error.may_have_happened(), "{at}: {error:?}");
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
