//! Linux and macOS.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

use asya_connect_sources::NameProblem;
use rustix::fs::{Mode, OFlags};

use super::*;

/// What a change of a source's folder is when nothing failed.
pub(crate) const SYNCED: Synced = Synced::Done;

/// A link at `at` to the folder `to`, which need not be there.
pub(crate) fn link(to: &Path, at: &Path) {
    symlink(to, at).unwrap();
}

/// A folder whose mode is given back when this is dropped.
pub(crate) struct Mode700(PathBuf);

impl Drop for Mode700 {
    fn drop(&mut self) {
        fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// Nothing can be made, renamed or removed in `dir` until what this returns is dropped.
pub(crate) fn read_only(dir: &Path) -> Mode700 {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
    Mode700(dir.to_owned())
}

/// The file `_name` in `dir` cannot be removed until what this returns is dropped.
pub(crate) fn not_removable(dir: &Path, _name: &str) -> Mode700 {
    read_only(dir)
}

/// A file or folder whose mode is given back when this is dropped.
pub(crate) struct Held(PathBuf, u32);

impl Drop for Held {
    fn drop(&mut self) {
        fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1)).unwrap();
    }
}

/// The file or folder at `at` is there and cannot be read until what this returns is dropped.
pub(crate) fn not_readable(at: &Path) -> Held {
    let mode = fs::metadata(at).unwrap().permissions().mode();
    fs::set_permissions(at, fs::Permissions::from_mode(0)).unwrap();
    Held(at.to_owned(), mode)
}

/// A whole folder, as well as what is in it: with its settings, its jump host for one, and every id.
#[test]
fn a_folder_that_cannot_be_opened_now_keeps_what_is_in_it() {
    let dir = tempfile::tempdir().unwrap();
    let prod = dir.path().join("prod");
    let defaults = FolderDefaults::default();
    let settings = write_defaults(&prod, "Production", defaults);
    fs::create_dir(prod.join("inner")).unwrap();
    let db = connection("db");
    write_connection(&prod.join("inner"), "db.toml", &db);
    fs::write(prod.join("bad.toml"), "format = \n").unwrap();
    let mut source = Source::open(dir.path());
    let directories = source.directories().to_vec();
    let held = not_readable(&prod);
    // A copy of what cannot be read takes no place.
    write_connection(dir.path(), "a-copy.toml", &db);
    source.refresh();
    assert_eq!(connections(&source), ["prod/inner/db.toml"]);
    assert_eq!(source.directories(), directories);
    let stale: Vec<_> = source.not_readable_now().cloned().collect();
    assert_eq!(
        stale,
        [path("prod"), path("prod/inner"), path("prod/inner/db.toml")]
    );
    let Some(Item::Folder(item)) = source.item(&path("prod")) else {
        panic!("no folder");
    };
    assert_eq!(item.folder.as_ref(), Some(&settings));
    assert!(source.not_loaded().unknown, "something new may be in it");
    drop(held);
    source.refresh();
    assert_eq!(source.not_readable_now().count(), 0);
    assert!(!source.looks_again());
    assert_eq!(connections(&source), ["prod/inner/db.toml"]);
}

/// Linux tells the two apart, and so do some macOS disks: when one goes, the other still is in the way
/// of a name that Windows and macOS would take for it.
#[cfg(target_os = "linux")]
#[test]
fn one_of_two_spellings_that_goes_leaves_the_other() {
    let dir = tempfile::tempdir().unwrap();
    write_connection(dir.path(), "Web.toml", &connection("one"));
    write_connection(dir.path(), "WEB.toml", &connection("two"));
    let mut source = Source::open(dir.path());
    for (gone, free) in [("Web.toml", "web-2.toml"), ("WEB.toml", "web.toml")] {
        let Some(Item::Connection(item)) = source.item(&path(gone)) else {
            panic!("no connection");
        };
        let revision = item.revision;
        let deleted = source.delete_connection(&path(gone), &revision).unwrap();
        source.finish_delete(deleted).unwrap();
        let web = connection("web");
        let saved = source.create_connection(&ItemPath::root(), &web).unwrap();
        assert_eq!(saved.path, path(free));
        let deleted = source
            .delete_connection(&saved.path, &saved.revision)
            .unwrap();
        source.finish_delete(deleted).unwrap();
    }
}

/// Makes folders one inside the other. Each is made in the one above it, since the whole path may be
/// longer than the system takes in one call.
pub(crate) fn make_nested(dir: &Path, names: &[String]) {
    let flags = OFlags::DIRECTORY | OFlags::RDONLY;
    let mut level = rustix::fs::open(dir, flags, Mode::empty()).unwrap();
    for name in names {
        rustix::fs::mkdirat(&level, name.as_str(), Mode::from_raw_mode(0o755)).unwrap();
        level = rustix::fs::openat(&level, name.as_str(), flags, Mode::empty()).unwrap();
    }
}

#[test]
fn a_link_in_a_file_s_place_is_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    write_connection(outside.path(), "secret.toml", &connection("outside"));
    symlink(
        outside.path().join("secret.toml"),
        dir.path().join("link.toml"),
    )
    .unwrap();
    symlink("/etc/passwd", dir.path().join("passwd.toml")).unwrap();
    // And for a folder's own file: told once.
    write_defaults(
        &dir.path().join("prod"),
        "Production",
        FolderDefaults::default(),
    );
    fs::create_dir(dir.path().join("linked")).unwrap();
    symlink(
        dir.path().join("prod/folder.toml"),
        dir.path().join("linked/folder.toml"),
    )
    .unwrap();
    let source = Source::open(dir.path());
    assert!(connections(&source).is_empty());
    assert!(unreadable(&source, "linked") && !unreadable(&source, "prod"));
    assert_eq!(
        problem_kinds(&source),
        ["link.toml", "linked/folder.toml", "passwd.toml"]
            .map(|at| (at.to_owned(), ProblemKind::SymbolicLink))
    );
}

/// What Windows cannot open is loaded here and told, and gets a name it can when it is moved.
#[test]
fn names_windows_does_not_have_are_loaded_and_told() {
    let dir = tempfile::tempdir().unwrap();
    for (file, name) in [
        ("a:b.toml", "one"),
        ("con.toml", "two"),
        ("fine.toml", "three"),
    ] {
        write_connection(dir.path(), file, &connection(name));
    }
    fs::create_dir(dir.path().join("end.")).unwrap();
    write_connection(&dir.path().join("end."), "x.toml", &connection("four"));
    let mut source = Source::open(dir.path());
    assert_eq!(
        connections(&source),
        ["a:b.toml", "con.toml", "end./x.toml", "fine.toml"]
    );
    assert_eq!(
        problem_kinds(&source),
        [
            (
                "a:b.toml".into(),
                ProblemKind::NotOnWindows(NameProblem::Character)
            ),
            (
                "con.toml".into(),
                ProblemKind::NotOnWindows(NameProblem::Reserved)
            ),
            ("end.".into(), ProblemKind::NotOnWindows(NameProblem::End)),
        ]
    );
    // Nothing is missing here, so no jump host is taken for unknown.
    assert!(!source.not_loaded().unknown);
    let lab = source
        .create_folder(&ItemPath::root(), &folder("lab"))
        .unwrap()
        .path;
    let moved = source.move_item(&path("a:b.toml"), &lab).unwrap();
    assert_eq!(moved.path, path("lab/one.toml"));
    // An Undo gives the name back it had.
    let Some(Item::Connection(item)) = source.item(&path("con.toml")) else {
        panic!("no connection");
    };
    let revision = item.revision;
    let deleted = source
        .delete_connection(&path("con.toml"), &revision)
        .unwrap();
    assert_eq!(source.undo_delete(&deleted).unwrap().path, path("con.toml"));
}

/// Linux keeps any bytes in a name; macOS makes no such file.
#[cfg(target_os = "linux")]
#[test]
fn a_name_that_is_not_text_is_told_and_left_out() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9.toml");
    fs::write(
        dir.path().join(name),
        render_connection(&connection("x"), None),
    )
    .unwrap();
    fs::create_dir(dir.path().join("bad\nname")).unwrap();
    let source = Source::open(dir.path());
    assert_eq!(source.items().count(), 0);
    assert_eq!(
        problem_kinds(&source),
        [
            ("bad\u{FFFD}name".into(), ProblemKind::BadName),
            ("caf\u{FFFD}.toml".into(), ProblemKind::BadName),
        ]
    );
    assert!(source.not_loaded().unknown);
}

/// A name with its accents written apart (as macOS's own programs do) is the same file as the one
/// written together on macOS, and another one on Linux: none is made beside it.
#[test]
fn a_name_written_with_separate_accents_is_found() {
    let dir = tempfile::tempdir().unwrap();
    write_connection(dir.path(), "cafe\u{301}.toml", &connection("theirs"));
    let mut source = Source::open(dir.path());
    assert_eq!(connections(&source), ["cafe\u{301}.toml"]);
    let saved = source
        .create_connection(&ItemPath::root(), &connection("caf\u{e9}"))
        .unwrap();
    source.refresh();
    assert_eq!(source.items().count(), 2, "{}", saved.path);
    assert_eq!(source.problems(), []);
}

/// Set in the child process of [`many_sibling_folders_load_with_few_open_files`].
const FEW_FILES: &str = "ASYA_CONNECT_TEST_FEW_OPEN_FILES";

/// A source with 3,000 folders side by side loads under a limit of 256 open files: the scan
/// keeps only the folders on its way down open. The limit is set in a child process (this test
/// binary run again for this test alone), never in the process that runs the other tests.
#[test]
fn many_sibling_folders_load_with_few_open_files() {
    if std::env::var_os(FEW_FILES).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sys::many_sibling_folders_load_with_few_open_files",
                "--test-threads=1",
            ])
            .env(FEW_FILES, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for n in 0..3000 {
        fs::create_dir(dir.path().join(format!("d{n:05}"))).unwrap();
    }
    write_connection(dir.path(), "zz-last.toml", &connection("last"));
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    rustix::process::setrlimit(
        rustix::process::Resource::Nofile,
        rustix::process::Rlimit {
            current: Some(256),
            maximum: limit.maximum,
        },
    )
    .unwrap();
    let source = Source::open(dir.path());
    assert_eq!(source.problems(), []);
    assert_eq!(source.items().count(), 3001);
    assert_eq!(connections(&source), ["zz-last.toml"]);
}
