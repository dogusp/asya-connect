//! On real folders, asked as a worker asks. What a worker that is really locked in can do with a
//! handle is a test of `crates/sandbox`.

use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::symlink_file;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use asya_connect_ipc::{FolderOp, FolderRequest, FolderResult};
use tempfile::TempDir;
use windows_sys::Win32::Storage::CloudFilters::{
    CF_CONVERT_FLAG_MARK_IN_SYNC, CF_HYDRATION_POLICY, CF_HYDRATION_POLICY_FULL,
    CF_HYDRATION_POLICY_MODIFIER_NONE, CF_POPULATION_POLICY, CF_POPULATION_POLICY_ALWAYS_FULL,
    CF_POPULATION_POLICY_MODIFIER_NONE, CF_REGISTER_FLAG_NONE, CF_SYNC_POLICIES,
    CF_SYNC_REGISTRATION, CfConvertToPlaceholder, CfRegisterSyncRoot, CfUnregisterSyncRoot,
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

use super::*;
use crate::captured::Captured;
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
        Clerk::new(
            Folders::new(roots),
            vec![Grant { read_only }],
            Arc::new(AtomicBool::new(false)),
        )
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

/// Which tags are let in is tested with `listing`; here that the tag is read from a file at all.
#[test]
fn a_file_that_stands_for_something_else_is_a_link() {
    let shared = shared();
    let placeholder = shared.inside.join("placeholder");
    fs::write(&placeholder, b"").unwrap();
    set_reparse_point(&placeholder, &reparse_point(UNKNOWN));
    assert_is_never_followed(&shared, "placeholder");
}

/// A folder that is kept in a cloud, as a program like OneDrive registers it with Windows. Nobody
/// answers for this cloud, so everything in it is on this disk. It is taken back at the end.
struct Cloud(Vec<u16>);

impl Cloud {
    fn at(folder: &Path) -> Self {
        let path: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
        let name: Vec<u16> = "Made-up cloud\0".encode_utf16().collect();
        let registration = CF_SYNC_REGISTRATION {
            StructSize: u32::try_from(size_of::<CF_SYNC_REGISTRATION>()).unwrap(),
            ProviderName: name.as_ptr(),
            ProviderVersion: name.as_ptr(),
            ..Default::default()
        };
        let policies = CF_SYNC_POLICIES {
            StructSize: u32::try_from(size_of::<CF_SYNC_POLICIES>()).unwrap(),
            Hydration: CF_HYDRATION_POLICY {
                Primary: CF_HYDRATION_POLICY_FULL,
                Modifier: CF_HYDRATION_POLICY_MODIFIER_NONE,
            },
            Population: CF_POPULATION_POLICY {
                // Windows asks nobody what else there is in a folder.
                Primary: CF_POPULATION_POLICY_ALWAYS_FULL,
                Modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
            },
            ..Default::default()
        };
        // SAFETY: both texts end in a zero and live through the call, as the structures do, whose
        // sizes are said in them.
        let result = unsafe {
            CfRegisterSyncRoot(
                path.as_ptr(),
                &raw const registration,
                &raw const policies,
                CF_REGISTER_FLAG_NONE,
            )
        };
        assert_eq!(result, 0, "{result:#x}");
        Self(path)
    }

    /// Makes what is there a placeholder, with its content still on this disk.
    fn take(&self, entry: &Path) {
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(entry)
            .unwrap();
        let identity = b"made up";
        // SAFETY: the file is open; the identity is read only, as long as is said; the two null
        // pointers say that no number of a change is wanted and that the call waits.
        let result = unsafe {
            CfConvertToPlaceholder(
                file.as_raw_handle(),
                identity.as_ptr().cast(),
                7,
                CF_CONVERT_FLAG_MARK_IN_SYNC,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, 0, "{result:#x}");
    }
}

impl Drop for Cloud {
    fn drop(&mut self) {
        // SAFETY: the path ends in a zero.
        unsafe { CfUnregisterSyncRoot(self.0.as_ptr()) };
    }
}

#[test]
fn what_a_cloud_keeps_is_used_as_any_other_file() {
    let shared = shared();
    let sub = shared.inside.join("sub");
    let deep = sub.join("deep");
    fs::write(&deep, b"in the cloud").unwrap();
    let cloud = Cloud::at(&shared.inside);
    cloud.take(&sub);
    cloud.take(&deep);
    let mut clerk = shared.clerk(false);

    // It is what the test is about.
    let parent = open_root(&sub).unwrap();
    let options = FILE_OPEN_REPARSE_POINT;
    let (itself, _) = files::open_at(parent.as_handle(), "deep", LOOK, FILE_OPEN, options).unwrap();
    let facts = files::facts(itself.as_handle()).unwrap().unwrap();
    assert_ne!(facts.attributes & REPARSE_POINT, 0);
    assert_ne!(facts.tag, 0);
    drop((itself, parent));

    let FolderResult::Listed { entries, .. } =
        ask(&mut clerk, &["sub"], FolderOp::List { after: 0 })
    else {
        panic!("a cloud's folder can be listed");
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].info.kind, EntryKind::File);
    assert_eq!(entries[0].info.size, 12);
    let FolderResult::Looked(info) = ask(&mut clerk, &["sub"], FolderOp::Look) else {
        panic!("a cloud's folder can be looked at");
    };
    assert_eq!(info.kind, EntryKind::Folder);

    let mut content = Vec::new();
    file(&mut clerk, &["sub", "deep"], opening(false, false, false))
        .read_to_end(&mut content)
        .unwrap();
    assert_eq!(content, b"in the cloud");
    file(&mut clerk, &["sub", "deep"], opening(true, false, false))
        .write_all(b"on")
        .unwrap();
    assert_eq!(fs::read(&deep).unwrap(), b"on the cloud");
    assert_eq!(
        ask(&mut clerk, &["sub", "deep"], rename(&["sub", "new"], false)),
        FolderResult::Done
    );
    assert_eq!(
        ask(&mut clerk, &["sub", "new"], FolderOp::Remove),
        FolderResult::Done
    );
    assert_eq!(fs::read_dir(&sub).unwrap().count(), 0);
}

/// Only Windows Server has deduplication, and only on volumes it was turned on for, so nobody puts this
/// content together. The file is shown as one, and opening it fails: never a file of zeros.
#[test]
fn a_deduplicated_file_without_its_store_is_shown_and_not_opened() {
    let shared = shared();
    let path = shared.inside.join("deduplicated");
    fs::write(&path, b"").unwrap();
    set_reparse_point(&path, &made_up_deduplication());
    let mut clerk = shared.clerk(false);
    let FolderResult::Looked(info) = ask(&mut clerk, &["deduplicated"], FolderOp::Look) else {
        panic!("it can be looked at");
    };
    assert_eq!(info.kind, EntryKind::File);
    for write in [false, true] {
        let what = opening(write, false, false);
        let result = ask(&mut clerk, &["deduplicated"], what);
        assert!(matches!(result, FolderResult::Failed(_)), "{result:?}");
    }
    assert_eq!(
        ask(&mut clerk, &["deduplicated"], FolderOp::Remove),
        FolderResult::Done
    );
}

/// `REPARSE_DATA_BUFFER`, as the tag is Microsoft's: tag, length of the data, reserved, data.
fn made_up_deduplication() -> Vec<u8> {
    let mut buffer = 0x8000_0013_u32.to_ne_bytes().to_vec();
    buffer.extend(8_u16.to_ne_bytes());
    buffer.extend([0; 2]);
    buffer.extend(b"made up!");
    buffer
}

/// Tags that are nobody's: one of a name for another place, and one that is not.
const UNKNOWN_NAME: u32 = 0x2000_1234;
const UNKNOWN: u32 = 0x0000_1234;

/// A reparse point of one of these tags (not Microsoft's, so with a GUID).
fn reparse_point(tag: u32) -> Vec<u8> {
    const DATA: &[u8] = b"made up!";
    // `REPARSE_GUID_DATA_BUFFER`: tag, length of the data, reserved, GUID, data.
    let mut buffer = Vec::new();
    buffer.extend(tag.to_ne_bytes());
    buffer.extend(u16::try_from(DATA.len()).unwrap().to_ne_bytes());
    buffer.extend([0; 2]);
    buffer.extend([0x5A; 16]);
    buffer.extend(DATA);
    buffer
}

fn set_reparse_point(path: &Path, buffer: &[u8]) {
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    set_reparse_point_of(&file, buffer);
}

fn set_reparse_point_of(file: &File, buffer: &[u8]) {
    try_reparse_point_of(file, buffer).unwrap();
}

fn try_reparse_point_of(file: &File, buffer: &[u8]) -> io::Result<()> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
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
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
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
    open_file(sub.as_handle(), &entry.name, how, |_| true).unwrap();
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
fn a_file_that_was_there_is_marked_before_the_worker_can_write_it() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let path = shared.inside.join("file");
    let before = fs::metadata(&path).unwrap().modified().unwrap();
    drop(file(&mut clerk, &["file"], opening(false, false, false)));
    assert_eq!(mark_of(&path), None, "it was only read");
    // Nothing is written, and nothing of the file changes but its mark.
    drop(file(&mut clerk, &["file"], opening(true, false, false)));
    assert_eq!(mark_of(&path).as_deref(), Some(MARK));
    assert_eq!(fs::read(&path).unwrap(), b"inside");
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), before);
}

#[test]
fn a_mark_that_warns_as_much_stays_as_it_is() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let path = shared.inside.join("file");
    let stream = shared.inside.join("file:Zone.Identifier");
    for mark in [
        "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.org/\r\nHostUrl=https://example.org/file\r\n",
        "[ZoneTransfer]\r\nZoneId=4\r\n",
    ] {
        fs::write(&stream, mark).unwrap();
        drop(file(&mut clerk, &["file"], opening(true, false, false)));
        assert_eq!(mark_of(&path).as_deref(), Some(mark.as_bytes()));
    }
    // One that says less is replaced, also when it is the longer one.
    for mark in [
        "[ZoneTransfer]\r\nZoneId=2\r\nHostUrl=https://example.org/a/long/way/to/the/file\r\n",
        "no mark",
        "",
    ] {
        fs::write(&stream, mark).unwrap();
        drop(file(&mut clerk, &["file"], opening(true, false, false)));
        assert_eq!(mark_of(&path).as_deref(), Some(MARK), "{mark:?}");
    }
}

#[test]
fn a_file_that_was_made_and_cannot_be_handed_over_is_removed_again() {
    let shared = shared();
    let parent = open_root(&shared.inside).unwrap();
    let name = |name: &str| {
        let asked = crate::folder::check::check(
            &request(&[name], opening(true, true, false)),
            &[Grant { read_only: false }],
        );
        let Ok(crate::folder::check::Asked::Open { file, how }) = asked else {
            panic!("{asked:?}");
        };
        (file.name, how)
    };
    // On the way to the handle...
    let (new, how) = name("new");
    let refused = open_file(parent.as_handle(), &new, how, |_| false);
    assert_eq!(refused.err(), Some(FolderProblem::NotAllowed));
    assert!(!shared.inside.join("new").exists());
    // ...and behind it, as when it cannot be marked.
    let (made, _, is_new) = open_file(parent.as_handle(), &new, how, |_| true).unwrap();
    assert!(is_new);
    assert_eq!(or_take_back(made.as_handle(), is_new, Ok(1)), Ok(1));
    assert!(shared.inside.join("new").exists());
    let full: Result<(), _> = Err(FolderProblem::Full);
    assert_eq!(or_take_back(made.as_handle(), is_new, full), full);
    assert!(!shared.inside.join("new").exists());
    // One that was there stays.
    let (there, how) = name("file");
    let refused = open_file(parent.as_handle(), &there, how, |_| false);
    assert_eq!(refused.err(), Some(FolderProblem::NotAllowed));
    let (opened, _, is_new) = open_file(parent.as_handle(), &there, how, |_| true).unwrap();
    assert!(!is_new);
    assert_eq!(or_take_back(opened.as_handle(), is_new, full), full);
    assert_eq!(fs::read(shared.inside.join("file")).unwrap(), b"inside");
}

/// The way around a mark that waited for the file to be closed.
#[test]
fn a_file_written_through_a_mapping_after_it_was_closed_is_marked() {
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_WRITE, MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile,
    };
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let path = shared.inside.join("file");
    let opened = file(&mut clerk, &["file"], opening(true, false, false));
    // SAFETY: the file is open; no name and no access list are given.
    let section = unsafe {
        CreateFileMappingW(
            opened.as_raw_handle(),
            std::ptr::null(),
            PAGE_READWRITE,
            0,
            0,
            std::ptr::null(),
        )
    };
    assert!(!section.is_null(), "{}", io::Error::last_os_error());
    // SAFETY: a new handle that nobody else owns.
    let section = unsafe { OwnedHandle::from_raw_handle(section) };
    // SAFETY: the section is open; the whole of it is asked for.
    let view = unsafe { MapViewOfFile(section.as_raw_handle(), FILE_MAP_WRITE, 0, 0, 0) };
    assert!(!view.Value.is_null(), "{}", io::Error::last_os_error());
    drop((opened, section));
    // It counts as closed, and is let go of.
    assert!(matches!(
        ask(&mut clerk, &[], FolderOp::Look),
        FolderResult::Looked(_)
    ));
    assert!(clerk.is_idle());
    // SAFETY: the view is at least the file's six bytes long and may be written; it is given back
    // once, and not used after that.
    unsafe {
        view.Value.cast::<u8>().write(b'X');
        assert_ne!(UnmapViewOfFile(view), 0);
    }
    assert_eq!(fs::read(&path).unwrap(), b"Xnside");
    assert_eq!(mark_of(&path).as_deref(), Some(MARK));
}

/// A reparse point of a tag that is nobody's can be set by everybody who may write the file.
#[test]
fn a_file_that_became_a_name_for_another_place_is_an_ordinary_one_again() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let worker_s = file(&mut clerk, &["new"], opening(true, true, true));
    (&worker_s).write_all(b"content").unwrap();
    set_reparse_point_of(&worker_s, &reparse_point(UNKNOWN_NAME));
    // While it is one it is refused, also under the worker's own hands.
    for what in [opening(false, false, false), opening(true, true, false)] {
        assert_eq!(
            ask(&mut clerk, &["new"], what),
            failed(FolderProblem::NotAllowed)
        );
    }
    drop(worker_s);
    ask(&mut clerk, &[], FolderOp::Look);
    let path = shared.inside.join("new");
    assert_eq!(
        kind(&facts(File::open(&path).unwrap().as_handle()).unwrap()),
        EntryKind::File
    );
    assert_eq!(fs::read(&path).unwrap(), b"content");
    assert_eq!(mark_of(&path).as_deref(), Some(MARK));
}

/// What a program of this computer makes of a file can hold the only way to its content, and nobody here
/// can tell it from what a worker made up.
#[test]
fn a_file_that_became_something_unknown_is_left_as_it_is_and_opened_no_more() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let worker_s = file(&mut clerk, &["new"], opening(true, true, true));
    (&worker_s).write_all(b"content").unwrap();
    set_reparse_point_of(&worker_s, &reparse_point(UNKNOWN));
    drop(worker_s);
    ask(&mut clerk, &[], FolderOp::Look);
    assert!(clerk.is_idle(), "it was let go of");
    for what in [opening(false, false, false), opening(true, true, false)] {
        assert_eq!(
            ask(&mut clerk, &["new"], what),
            failed(FolderProblem::NotAllowed)
        );
    }
    let itself = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(shared.inside.join("new"))
        .unwrap();
    assert_eq!(facts(itself.as_handle()).unwrap().tag, UNKNOWN);
    let mut content = Vec::new();
    (&itself).read_to_end(&mut content).unwrap();
    assert_eq!(content, b"content");
}

/// Whether it became a deduplicated one cannot be told any more, so it is taken for one.
#[test]
fn a_file_that_cannot_be_looked_at_again_counts_as_a_deduplicated_one() {
    let shared = shared();
    let root = Root {
        handle: open_root(&shared.inside).unwrap(),
        read_only: false,
    };
    let mut folders = Folders::new(vec![root]);
    let kept = |plain| Kept {
        // A thread, which cannot be opened again as a file.
        handle: std::thread::spawn(|| {}).into(),
        plain,
    };
    // One that was only read is not looked at.
    folders.let_go(kept(None));
    assert!(!folders.no_deduplicated);
    let id = (1, 2);
    folders.plain.push(id);
    let file = kept(Some(id));
    assert!(what_it_became(file.handle.as_handle()).is_err());
    assert!(!is_removed(file.handle.as_handle()));
    let captured = Captured::default();
    tracing::subscriber::with_default(captured.clone(), || folders.let_go(file));
    assert!(folders.no_deduplicated);
    assert!(folders.plain.is_empty());
    let events = captured.events();
    assert!(
        matches!(&events[..], [(tracing::Level::WARN, _)]),
        "{events:?}"
    );
}

/// The user may delete a file while a session has it. That is no reason to read no deduplicated file any
/// more; but under another name it is still the one the worker had.
#[test]
fn a_file_that_was_removed_meanwhile_is_no_reason_to_distrust_the_others() {
    let shared = shared();
    let root = Root {
        handle: open_root(&shared.inside).unwrap(),
        read_only: false,
    };
    let mut folders = Folders::new(vec![root]);
    let path = shared.inside.join("file");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let found = facts(file.as_handle()).unwrap();
    assert!(!is_removed(file.as_handle()));
    folders.plain.push(found.id);
    let kept = Kept {
        handle: file.into(),
        plain: Some(found.id),
    };
    fs::remove_file(&path).unwrap();
    assert!(is_removed(kept.handle.as_handle()));
    let captured = Captured::default();
    tracing::subscriber::with_default(captured.clone(), || folders.let_go(kept));
    assert!(!folders.no_deduplicated);
    // Nothing that is known of the file is in the log, and nothing of it is a warning.
    let events = captured.events();
    assert!(
        matches!(&events[..], [(tracing::Level::DEBUG, _)]),
        "{events:?}"
    );

    let deduplicated = |id| Facts {
        id,
        attributes: REPARSE_POINT,
        tag: 0x8000_0013,
        ..found
    };
    let (disk, number) = found.id;
    assert!(folders.is_trusted(&deduplicated((disk, number ^ 1))));
    assert!(!folders.is_trusted(&deduplicated(found.id)));
}

/// Its pieces can be those of files outside. Nothing is read through it, now or later in the session.
///
/// Whether Windows lets a worker make one is not documented, and either answer will do; which one it
/// was is printed. If it does not, the file is the worker's ordinary one, and there is nothing to refuse.
#[test]
#[allow(
    clippy::print_stdout,
    reason = "a test of two outcomes says which one it was"
)]
fn nothing_is_read_through_a_deduplication_a_worker_made_up() {
    let shared = shared();
    let mut clerk = shared.clerk(false);
    let worker_s = file(&mut clerk, &["new"], opening(true, true, true));
    let reading = opening(false, false, false);
    if let Err(error) = try_reparse_point_of(&worker_s, &made_up_deduplication()) {
        println!("Windows lets nobody who may only write a file do this: {error}");
        let path = shared.inside.join("new");
        let now = facts(File::open(path).unwrap().as_handle()).unwrap();
        assert_eq!(now.attributes & REPARSE_POINT, 0);
        file(&mut clerk, &["new"], reading);
        return;
    }
    println!("Windows lets everybody who may write a file do this");
    assert_eq!(
        ask(&mut clerk, &["new"], reading.clone()),
        failed(FolderProblem::NotAllowed)
    );
    drop(worker_s);
    assert_eq!(
        ask(&mut clerk, &["new"], reading.clone()),
        failed(FolderProblem::NotAllowed)
    );
    // Every other file is as before.
    file(&mut clerk, &["file"], reading);
}

/// Ends a session as its thread does.
fn clerk_end(clerk: Clerk<Folders>) {
    let (questions, asked) = mpsc::channel::<FolderRequest>();
    let (reply, _replies) = unbounded_channel();
    drop(questions);
    serve(clerk, &asked, &reply);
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
