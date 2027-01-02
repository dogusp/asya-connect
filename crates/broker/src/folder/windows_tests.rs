//! On real folders, asked as a worker asks. What a worker that is really locked in can do with a
//! handle is a test of `crates/sandbox`.

use std::fs;
use std::io::Read;
use std::os::windows::fs::symlink_file;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use asya_connect_ipc::{FolderOp, FolderRequest, FolderResult};
use tempfile::TempDir;

use super::*;
use crate::folder::check::tests::{REFUSED, path, request};
use crate::folder::{FolderReply, SessionFolders};

/// A folder shared with a session, next to one that is not.
struct Shared {
    _root: TempDir,
    inside: PathBuf,
    outside: PathBuf,
}

fn shared() -> Shared {
    let root = tempfile::tempdir().unwrap();
    let inside = root.path().join("inside");
    let outside = root.path().join("outside");
    fs::create_dir_all(inside.join("sub")).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(inside.join("file"), b"inside").unwrap();
    fs::write(outside.join("file"), b"outside").unwrap();
    Shared {
        _root: root,
        inside,
        outside,
    }
}

impl Shared {
    fn clerk(&self, read_only: bool) -> Clerk<Folders> {
        files::expose_placeholders();
        let roots = vec![Root {
            handle: open_root(&self.inside).unwrap(),
            read_only,
        }];
        Clerk::new(Folders { roots }, vec![Grant { read_only }])
    }
}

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

fn opening(write: bool, create: bool, new: bool) -> FolderOp {
    FolderOp::Open { write, create, new }
}

fn rename(to: &[&str], replace: bool) -> FolderOp {
    FolderOp::Rename {
        to: path(to),
        replace,
    }
}

fn ask(clerk: &mut Clerk<Folders>, names: &[&str], what: FolderOp) -> FolderResult {
    clerk.answer(&request(names, what)).answer.result
}

fn failed(problem: FolderProblem) -> FolderResult {
    FolderResult::Failed(problem)
}

/// Opens a file as the worker gets it.
fn file(clerk: &mut Clerk<Folders>, names: &[&str], what: FolderOp) -> File {
    let FolderReply { answer, file } = clerk.answer(&request(names, what));
    assert_eq!(answer.result, FolderResult::Opened, "{names:?}");
    File::from(file.unwrap())
}

fn mark_of(path: &Path) -> Option<Vec<u8>> {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    fs::read(stream).ok()
}

/// Every request there is, for one path.
fn everything() -> Vec<FolderOp> {
    vec![
        opening(false, false, false),
        opening(true, false, false),
        opening(true, true, false),
        opening(true, false, true),
        FolderOp::List { after: 0 },
        FolderOp::MakeFolder,
        rename(&["new name"], true),
        FolderOp::Remove,
    ]
}

#[test]
fn names_that_lead_elsewhere_open_nothing() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    for name in REFUSED {
        for what in everything() {
            for names in [vec![*name], vec!["sub", *name], vec![*name, "file"]] {
                assert_eq!(
                    ask(&mut clerk, &names, what.clone()),
                    failed(FolderProblem::NotAllowed),
                    "{names:?} {what:?}"
                );
            }
        }
    }
    assert_eq!(fs::read(shared.outside.join("file")).unwrap(), b"outside");
    assert_eq!(fs::read_dir(&shared.inside).unwrap().count(), 2);
}

#[test]
fn a_worker_gets_exactly_the_rights_of_the_list() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let rights = |file: &File| files::object(file.as_handle()).unwrap().rights;
    let reading = file(&mut clerk, &["file"], opening(false, false, false));
    assert_eq!(rights(&reading), 0x0010_0081);
    let writing = file(&mut clerk, &["file"], opening(true, false, false));
    assert_eq!(rights(&writing), 0x0010_0087);
    let new = file(&mut clerk, &["sub", "new"], opening(true, true, true));
    assert_eq!(rights(&new), 0x0010_0087);
    // None to remove it, to change whose it is, who may use it or its attributes, or to run it.
    for right in [0x1_0000_u32, 0x4_0000, 0x8_0000, 0x100, 0x20] {
        assert_eq!((rights(&reading) | rights(&writing)) & right, 0);
    }
    assert!((&reading).write_all(b"x").is_err());
    assert!(reading.set_len(0).is_err());
    assert!(writing.set_modified(std::time::SystemTime::now()).is_err());
    assert!(
        files::remove(writing.as_handle()).is_err(),
        "no right to remove"
    );
    assert!(
        files::rename(writing.as_handle(), writing.as_handle(), "x", true).is_err(),
        "no right to rename"
    );
    assert_eq!(fs::read(shared.inside.join("file")).unwrap(), b"inside");
}

#[test]
fn a_read_only_folder_only_reads() {
    let shared = shared();
    let mut clerk = shared.clerk(true);
    for what in everything() {
        if what == opening(false, false, false) || matches!(what, FolderOp::List { .. }) {
            continue;
        }
        assert_eq!(
            ask(&mut clerk, &["file"], what),
            failed(FolderProblem::ReadOnly)
        );
    }
    let mut text = String::new();
    file(&mut clerk, &["file"], opening(false, false, false))
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "inside");
    let FolderResult::Looked(info) = ask(&mut clerk, &["file"], FolderOp::Look) else {
        panic!("it can be looked at");
    };
    assert!(info.read_only);
}

/// A link of any kind is shown as one, and nothing else can be done with it or through it.
fn assert_is_never_followed(shared: &Shared, link: &str) {
    let mut clerk = shared.clerk(false);
    let FolderResult::Looked(info) = ask(&mut clerk, &[link], FolderOp::Look) else {
        panic!("it can be looked at");
    };
    assert_eq!(info.kind, EntryKind::Link);
    let FolderResult::Listed { entries, .. } = ask(&mut clerk, &[], FolderOp::List { after: 0 })
    else {
        panic!("its folder can be listed");
    };
    let entry = entries.iter().find(|entry| entry.name.as_str() == link);
    assert_eq!(entry.unwrap().info.kind, EntryKind::Link);
    for what in everything() {
        for names in [vec![link], vec![link, "file"]] {
            let result = ask(&mut clerk, &names, what.clone());
            // Which problem depends on what the system sees first.
            assert!(
                matches!(result, FolderResult::Failed(_)),
                "{names:?} {what:?} {result:?}"
            );
        }
    }
    // Nor does anything take its place, or go through it.
    for to in [vec![link], vec![link, "new"]] {
        let result = ask(&mut clerk, &["file"], rename(&to, true));
        assert!(matches!(result, FolderResult::Failed(_)), "{to:?}");
    }
    assert!(fs::symlink_metadata(shared.inside.join(link)).is_ok());
    assert_eq!(fs::read(shared.outside.join("file")).unwrap(), b"outside");
    assert_eq!(fs::read_dir(&shared.outside).unwrap().count(), 1);
    assert_eq!(mark_of(&shared.outside.join("file")), None);
}

#[test]
fn a_junction_is_never_followed() {
    let shared = shared();
    junction(&shared.inside.join("junction"), &shared.outside);
    assert_is_never_followed(&shared, "junction");
}

#[test]
fn a_symbolic_link_is_never_followed() {
    let shared = shared();
    symlink_file(shared.outside.join("file"), shared.inside.join("link"))
        .expect("turn on Windows' developer mode");
    assert_is_never_followed(&shared, "link");
}

#[test]
fn a_link_inside_the_folder_is_not_followed_either() {
    let shared = shared();
    junction(&shared.inside.join("junction"), &shared.inside.join("sub"));
    fs::write(shared.inside.join("sub").join("file"), b"sub").unwrap();
    assert_is_never_followed(&shared, "junction");
}

/// A cloud's placeholder needs a provider that is registered with Windows, which a test cannot be
/// without changing the user's system. Its attributes are what the rule looks at, and a file can have
/// another program's reparse point; `listing` tests the attribute without the reparse point.
#[test]
fn a_file_that_stands_for_something_else_is_a_link() {
    let shared = shared();
    let placeholder = shared.inside.join("placeholder");
    fs::write(&placeholder, b"").unwrap();
    set_unknown_reparse_point(&placeholder);
    assert_is_never_followed(&shared, "placeholder");
}

/// Gives a file a reparse point of a tag that is nobody's (not Microsoft's, so with a GUID).
fn set_unknown_reparse_point(path: &Path) {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    /// `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 41, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)`.
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const TAG: u32 = 0x0000_1234;
    const DATA: &[u8] = b"made up!";
    // `REPARSE_GUID_DATA_BUFFER`: tag, length of the data, reserved, GUID, data.
    let mut buffer = Vec::new();
    buffer.extend(TAG.to_ne_bytes());
    buffer.extend(u16::try_from(DATA.len()).unwrap().to_ne_bytes());
    buffer.extend([0; 2]);
    buffer.extend([0x5A; 16]);
    buffer.extend(DATA);
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let mut returned = 0;
    // SAFETY: the file is open; `buffer` is read only, as long as is said; nothing is written back.
    let result = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr().cast(),
            u32::try_from(buffer.len()).unwrap(),
            std::ptr::null_mut(),
            0,
            &raw mut returned,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(result, 0, "{}", io::Error::last_os_error());
}

#[test]
fn a_folder_exchanged_for_a_link_between_two_steps_changes_nothing() {
    let shared = shared();
    let clerk_root = open_root(&shared.inside).unwrap();
    let names = crate::folder::check::check(
        &request(&["sub", "new"], FolderOp::MakeFolder),
        &[Grant { read_only: false }],
    );
    let Ok(crate::folder::check::Asked::MakeFolder { entry }) = names else {
        panic!("{names:?}");
    };
    // The first step is done: `sub` is open.
    let sub = step(clerk_root.as_handle(), &entry.parent.names[0]).unwrap();
    // It is moved away, and a link takes its name.
    let moved = shared.inside.join("moved");
    fs::rename(shared.inside.join("sub"), &moved).unwrap();
    junction(&shared.inside.join("sub"), &shared.outside);
    // The second step goes on in the folder that was opened.
    let how = How {
        write: true,
        make: Make::Always,
    };
    open_file(sub.as_handle(), &entry.name, how).unwrap();
    assert!(moved.join("new").exists());
    assert!(!shared.outside.join("new").exists());
    // And from the start the link is seen.
    assert_eq!(
        step(clerk_root.as_handle(), &entry.parent.names[0]).err(),
        Some(FolderProblem::NotAllowed)
    );
}

#[test]
fn a_rename_stays_in_the_folder() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let outside = shared.outside.join("new");
    for to in [
        vec!["..", "outside", "new"],
        vec!["..\\outside\\new"],
        vec![outside.to_str().unwrap()],
    ] {
        assert_eq!(
            ask(&mut clerk, &["file"], rename(&to, true)),
            failed(FolderProblem::NotAllowed)
        );
    }
    assert!(!outside.exists());
    assert_eq!(
        ask(&mut clerk, &["file"], rename(&["sub", "moved"], false)),
        FolderResult::Done
    );
    assert!(shared.inside.join("sub").join("moved").exists());
}

#[test]
fn a_rename_replaces_a_file_only_when_asked_and_never_a_folder() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    fs::write(shared.inside.join("other"), b"other").unwrap();
    assert_eq!(
        ask(&mut clerk, &["other"], rename(&["file"], false)),
        failed(FolderProblem::Exists)
    );
    assert_eq!(
        ask(&mut clerk, &["other"], rename(&["sub"], true)),
        failed(FolderProblem::Exists)
    );
    assert_eq!(
        ask(&mut clerk, &["other"], rename(&["file"], true)),
        FolderResult::Done
    );
    assert_eq!(fs::read(shared.inside.join("file")).unwrap(), b"other");
    // Only the case of a folder's name.
    assert_eq!(
        ask(&mut clerk, &["sub"], rename(&["SUB"], true)),
        FolderResult::Done
    );
}

#[test]
fn a_device_is_not_opened() {
    // What is on no disk, as the path of a shared folder and as what an opening gave.
    assert_eq!(
        open_root(Path::new(r"\\.\NUL")).err(),
        Some(FolderProblem::NotAFolder)
    );
    let null = File::open(r"\\.\NUL").unwrap();
    assert_eq!(
        facts(null.as_handle()).err(),
        Some(FolderProblem::NotAllowed)
    );
    // `NUL` in a folder is in `names_that_lead_elsewhere_open_nothing`.
}

#[test]
fn files_and_folders_are_told_apart() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    assert_eq!(
        ask(&mut clerk, &["sub"], opening(true, true, false)),
        failed(FolderProblem::IsAFolder)
    );
    assert_eq!(
        ask(&mut clerk, &["file", "x"], FolderOp::Look),
        failed(FolderProblem::NotAFolder)
    );
    assert_eq!(
        ask(&mut clerk, &["missing"], opening(true, false, false)),
        failed(FolderProblem::NotFound)
    );
    assert_eq!(
        ask(&mut clerk, &["file"], opening(true, true, true)),
        failed(FolderProblem::Exists)
    );
    assert_eq!(
        ask(&mut clerk, &["sub"], FolderOp::MakeFolder),
        failed(FolderProblem::Exists)
    );
    assert_eq!(
        ask(&mut clerk, &["sub", "deep"], FolderOp::MakeFolder),
        FolderResult::Done
    );
    assert_eq!(
        ask(&mut clerk, &["sub"], FolderOp::Remove),
        failed(FolderProblem::NotEmpty)
    );
    assert_eq!(
        ask(&mut clerk, &["sub", "deep"], FolderOp::Remove),
        FolderResult::Done
    );
    assert!(!shared.inside.join("sub").join("deep").exists());
}

#[test]
fn a_large_folder_is_listed_whole() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    for number in 0..150 {
        fs::write(shared.inside.join("sub").join(format!("{number}")), b"x").unwrap();
    }
    let mut names = Vec::new();
    loop {
        let after = u32::try_from(names.len()).unwrap();
        let result = ask(&mut clerk, &["sub"], FolderOp::List { after });
        let FolderResult::Listed { entries, more } = result else {
            panic!("{result:?}");
        };
        names.extend(entries.iter().map(|entry| entry.name.to_string()));
        if !more {
            break;
        }
    }
    names.sort_by_key(|name| name.parse::<u32>().unwrap());
    let expected: Vec<String> = (0..150).map(|number: u32| number.to_string()).collect();
    assert_eq!(names, expected);
}

#[test]
fn a_new_file_is_marked_before_the_worker_has_it() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let part = file(&mut clerk, &["a.part"], opening(true, true, false));
    // It is still open, and nothing was written: whatever happens now, the mark is there.
    assert_eq!(
        mark_of(&shared.inside.join("a.part")).as_deref(),
        Some(MARK)
    );
    (&part).write_all(b"from the server").unwrap();
    drop(part);
    assert_eq!(
        ask(&mut clerk, &["a.part"], rename(&["a.exe"], false)),
        FolderResult::Done
    );
    let done = shared.inside.join("a.exe");
    assert_eq!(mark_of(&done).as_deref(), Some(MARK));
    assert_eq!(fs::read(done).unwrap(), b"from the server");
}

#[test]
fn a_file_that_was_there_is_marked_when_it_was_changed() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let path = shared.inside.join("file");
    // Opened to write, and only read.
    drop(file(&mut clerk, &["file"], opening(true, false, false)));
    ask(&mut clerk, &[], FolderOp::Look);
    assert_eq!(mark_of(&path), None);
    let changed = file(&mut clerk, &["file"], opening(true, true, false));
    (&changed).write_all(b"longer than before").unwrap();
    assert_eq!(mark_of(&path), None, "the worker is not done");
    drop(changed);
    ask(&mut clerk, &[], FolderOp::Look);
    assert_eq!(mark_of(&path).as_deref(), Some(MARK));
}

#[test]
fn a_changed_file_is_marked_at_the_end_under_its_new_name() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let changed = file(&mut clerk, &["file"], opening(true, false, false));
    (&changed).write_all(b"changed by a server").unwrap();
    assert_eq!(
        ask(&mut clerk, &["file"], rename(&["sub", "renamed"], false)),
        FolderResult::Done
    );
    // The worker dies: the system closes what it had.
    drop(changed);
    clerk_end(clerk);
    let path = shared.inside.join("sub").join("renamed");
    assert_eq!(mark_of(&path).as_deref(), Some(MARK));
}

/// Ends a session as its thread does.
fn clerk_end(clerk: Clerk<Folders>) {
    let (questions, asked) = mpsc::channel::<FolderRequest>();
    let (reply, _replies) = unbounded_channel();
    drop(questions);
    serve(clerk, &asked, &reply, &AtomicBool::new(false));
}

#[test]
fn a_closed_file_makes_room_and_an_open_one_does_not() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let mut open = Vec::new();
    for _ in 0..asya_connect_ipc::MAX_FOLDER_FILES {
        open.push(file(&mut clerk, &["file"], opening(false, false, false)));
    }
    let what = opening(true, true, false);
    assert_eq!(
        ask(&mut clerk, &["new"], what.clone()),
        failed(FolderProblem::TooManyOpen)
    );
    assert!(!shared.inside.join("new").exists());
    // A copy of a handle keeps the file open, and the count does not ask the worker.
    let copy = open[0].try_clone().unwrap();
    open.remove(0);
    assert_eq!(
        ask(&mut clerk, &["new"], what.clone()),
        failed(FolderProblem::TooManyOpen)
    );
    drop(copy);
    assert_eq!(ask(&mut clerk, &["new"], what), FolderResult::Opened);
}

#[tokio::test]
async fn a_session_answers_through_its_thread() {
    let shared = shared();
    let gone = SharedFolder {
        path: shared.inside.join("missing"),
        read_only: false,
    };
    let folder = SharedFolder {
        path: shared.inside.clone(),
        read_only: false,
    };
    let failure = SessionFolders::open(vec![folder.clone(), gone]).await;
    assert!(matches!(
        failure,
        Err(FolderError::Folder {
            index: 1,
            problem: FolderProblem::NotFound
        })
    ));
    let mut folders = SessionFolders::open(vec![folder]).await.unwrap();
    folders
        .ask(request(&["file"], opening(false, false, false)))
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(20), folders.next())
        .await
        .unwrap();
    let mut text = String::new();
    File::from(reply.file.unwrap())
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "inside");
}
