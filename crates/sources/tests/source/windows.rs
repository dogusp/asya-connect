//! Windows.

use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use asya_connect_sources::NameProblem;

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

/// The file or folder at `at` is there and cannot be read until what this returns is dropped.
pub(crate) fn not_readable(at: &Path) -> fs::File {
    // `FILE_FLAG_BACKUP_SEMANTICS`, without which no folder is opened.
    const FOLDERS_TOO: u32 = 0x0200_0000;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(FOLDERS_TOO)
        .open(at)
        .unwrap()
}

/// A program that holds many files for good does not hold up a refresh for each of them.
#[test]
fn many_files_in_use_cost_one_wait() {
    let dir = tempfile::tempdir().unwrap();
    for n in 0..40 {
        let name = format!("c{n}");
        write_connection(dir.path(), &format!("{name}.toml"), &connection(&name));
    }
    let mut source = Source::open(dir.path());
    let held: Vec<fs::File> = (0..40)
        .map(|n| not_readable(&dir.path().join(format!("c{n}.toml"))))
        .collect();
    let started = Instant::now();
    source.refresh();
    // 200 ms for each would be eight seconds.
    let took = started.elapsed();
    assert!(took < Duration::from_secs(4), "{took:?}");
    assert_eq!(source.not_readable_now().count(), 40);
    drop(held);
    source.refresh();
    assert_eq!(source.not_readable_now().count(), 0);
    assert_eq!(connections(&source).len(), 40);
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

/// What Linux put on a share under a name that Windows' older calls take for a device, which is opened
/// here only inside its folder: it is an ordinary file, is read, and is told.
#[test]
fn a_reserved_name_is_never_taken_for_a_device() {
    let dir = tempfile::tempdir().unwrap();
    // `\\?\C:\…`, by which such names are ordinary ones.
    let long = fs::canonicalize(dir.path()).unwrap();
    let con = long.join("con");
    let (file, other) = (connection("file"), connection("other"));
    fs::create_dir(&con).unwrap();
    write_connection(&con, "x.toml", &other);
    write_connection(&long, "nul.toml", &file);
    let mut source = Source::open(dir.path());
    assert_eq!(connections(&source), ["con/x.toml", "nul.toml"]);
    assert_eq!(
        problem_kinds(&source),
        ["con", "nul.toml"].map(|at| (
            at.to_owned(),
            ProblemKind::NotOnWindows(NameProblem::Reserved)
        ))
    );
    assert_eq!(source.connection(file.id).unwrap().connection, file);
    // Written into the folder, not to the console.
    let saved = source
        .create_connection(&path("con"), &connection("new"))
        .unwrap();
    assert_eq!(saved.path, path("con/new.toml"));
    assert!(
        fs::read(con.join("new.toml"))
            .unwrap()
            .starts_with(b"format")
    );
    // Another device's name is that of a folder that is not there.
    let error = source
        .create_connection(&path("com1"), &connection("nowhere"))
        .unwrap_err();
    assert!(matches!(error, WriteError::NotFound), "{error:?}");
    // By the long path, as whatever removes the folder afterwards may not use it.
    fs::remove_dir_all(&con).unwrap();
    fs::remove_file(long.join("nul.toml")).unwrap();
}
