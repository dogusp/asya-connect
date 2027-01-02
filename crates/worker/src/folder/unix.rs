//! Linux and macOS: the worker has the folder open, and its lock lets it in (docs/PORT.md 4.4 and 5.1).
//!
//! Every path is walked from the open folder, one name at a time, each with `O_NOFOLLOW`: a link that
//! somebody put there is refused, whoever put it there and wherever it leads. The lock holds besides; this
//! is what keeps a session inside the folder where a lock has a wall missing.
//!
//! A file that is made or opened to be written is marked as downloaded before it is used, where the system
//! has such a mark (macOS; `asya_connect_fs::mark_downloaded`). The worker does it, as the main process
//! does not hear of these files. So it protects from a server that sends something harmful through an honest
//! worker, and not from a worker that was taken over: that one can leave the mark out, or take it off again.
//! On a disk that cannot keep the mark the file is used as any other. **To be measured (M1)**: that the mark
//! can be set from inside the lock, and that macOS then asks.
//!
//! A disk can take its time, and a share on a network can take for ever: so nothing here runs on the
//! session's own thread, which has to answer the main process.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use asya_connect_fs::{FsError, mark_downloaded};
use asya_connect_ipc::{
    EntryInfo, EntryKind, FolderEntry, FolderName, FolderPath, FolderProblem, OwnedRaw,
};
use asya_connect_sandbox::{DirAccess, GrantedFolder};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;

use super::{Asker, FolderError, How, MAX_ENTRIES};

/// How often a file is looked at and opened again when somebody else made or removed it in between.
const TRIES: usize = 3;

#[derive(Debug)]
pub(super) struct Folder {
    root: Arc<OwnedRaw>,
}

pub(super) fn receive(access: &[DirAccess]) -> io::Result<Vec<GrantedFolder>> {
    access
        .iter()
        .enumerate()
        .map(|(index, access)| GrantedFolder::received(index, *access))
        .collect()
}

/// Nobody asks the main process here.
pub(super) fn folders(count: usize, granted: Vec<GrantedFolder>, _: &Asker) -> Vec<Folder> {
    granted
        .into_iter()
        .take(count)
        .map(|granted| Folder {
            root: Arc::new(granted.handle),
        })
        .collect()
}

impl Folder {
    /// Does `work` with the open folder on a thread that may wait for the disk.
    async fn on_disk<T: Send + 'static>(
        &self,
        work: impl FnOnce(&OwnedFd) -> Result<T, FolderError> + Send + 'static,
    ) -> Result<T, FolderError> {
        let root = Arc::clone(&self.root);
        tokio::task::spawn_blocking(move || work(&root))
            .await
            // The runtime is going down.
            .map_err(|_| FolderError::Ended)?
    }

    pub(super) async fn open(&self, path: &FolderPath, how: How) -> Result<File, FolderError> {
        let path = path.clone();
        self.on_disk(move |root| Ok(open(root, &path, how)?)).await
    }

    pub(super) async fn list(&self, path: &FolderPath) -> Result<Vec<FolderEntry>, FolderError> {
        let path = path.clone();
        self.on_disk(move |root| list(root, &path, MAX_ENTRIES))
            .await
    }

    pub(super) async fn look(&self, path: &FolderPath) -> Result<EntryInfo, FolderError> {
        let path = path.clone();
        self.on_disk(move |root| Ok(look(root, &path)?)).await
    }

    pub(super) async fn make_folder(&self, path: &FolderPath) -> Result<(), FolderError> {
        let path = path.clone();
        self.on_disk(move |root| {
            let (parent, name) = parent(root, &path)?;
            // What the user's own programs would give it; the user's mask takes away from that.
            rustix::fs::mkdirat(&parent, name, Mode::from_raw_mode(0o777)).map_err(problem)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn rename(
        &self,
        from: &FolderPath,
        to: &FolderPath,
        replace: bool,
    ) -> Result<(), FolderError> {
        let (from, to) = (from.clone(), to.clone());
        self.on_disk(move |root| Ok(rename(root, &from, &to, replace)?))
            .await
    }

    pub(super) async fn remove(&self, path: &FolderPath) -> Result<(), FolderError> {
        let path = path.clone();
        self.on_disk(move |root| Ok(remove(root, &path)?)).await
    }
}

/// Goes down from `root`, name by name.
fn walk(root: &OwnedFd, names: &[FolderName]) -> Result<OwnedFd, FolderProblem> {
    // A second one of the same folder, which also begins a listing at its start.
    let mut folder = step(root, ".")?;
    for name in names {
        folder = step(&folder, name.as_str())?;
    }
    Ok(folder)
}

fn step(folder: &OwnedFd, name: &str) -> Result<OwnedFd, FolderProblem> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(folder, name, flags, Mode::empty()).map_err(|error| match error {
        // Linux says the same of a link and of a file here.
        Errno::NOTDIR | Errno::LOOP => match stat(folder, name) {
            Ok(there) if kind(&there) == EntryKind::Link => FolderProblem::NotAllowed,
            _ => FolderProblem::NotAFolder,
        },
        other => problem(other),
    })
}

/// The folder a path's last name is in, and that name.
fn parent<'a>(root: &OwnedFd, path: &'a FolderPath) -> Result<(OwnedFd, &'a str), FolderProblem> {
    let (name, parents) = path.split_last().ok_or(FolderProblem::NotAllowed)?;
    Ok((walk(root, parents)?, name.as_str()))
}

fn stat(folder: &OwnedFd, name: &str) -> rustix::io::Result<Stat> {
    rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)
}

fn kind(stat: &Stat) -> EntryKind {
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => EntryKind::File,
        FileType::Directory => EntryKind::Folder,
        FileType::Symlink => EntryKind::Link,
        _ => EntryKind::Other,
    }
}

fn info(stat: &Stat) -> EntryInfo {
    #[allow(
        clippy::unnecessary_cast,
        reason = "the types of these fields differ between the systems"
    )]
    let (seconds, nanoseconds) = (stat.st_mtime as i64, stat.st_mtime_nsec as i64);
    let kind = kind(stat);
    EntryInfo {
        kind,
        size: match kind {
            EntryKind::File => u64::try_from(stat.st_size).unwrap_or_default(),
            _ => 0,
        },
        modified_ms: seconds
            .saturating_mul(1000)
            .saturating_add(nanoseconds / 1_000_000),
        // The same question as Windows' attribute: whether its owner keeps it from being written.
        read_only: stat.st_mode & 0o222 == 0,
    }
}

/// Only a file goes on; a pipe or a device is never opened, as that alone can do something.
fn only_a_file(stat: &Stat) -> Result<(), FolderProblem> {
    match kind(stat) {
        EntryKind::File => Ok(()),
        EntryKind::Folder => Err(FolderProblem::IsAFolder),
        EntryKind::Link | EntryKind::Other => Err(FolderProblem::NotAllowed),
    }
}

fn open(root: &OwnedFd, path: &FolderPath, how: How) -> Result<File, FolderProblem> {
    let (parent, name) = parent(root, path)?;
    let mut tries = TRIES;
    loop {
        tries -= 1;
        match open_once(&parent, name, how) {
            // It was made or removed after the look at it, and either is fine with who asks.
            Err(FolderProblem::Exists | FolderProblem::NotFound)
                if how.create && !how.new && tries > 0 => {}
            opened => return opened,
        }
    }
}

/// Opens a file that is there, or makes one. Which of the two is known for certain, as a file that was
/// made and cannot be used has to go again.
fn open_once(parent: &OwnedFd, name: &str, how: How) -> Result<File, FolderProblem> {
    let is_new = how.new
        || match stat(parent, name) {
            Ok(there) => {
                only_a_file(&there)?;
                false
            }
            Err(Errno::NOENT) if how.create => true,
            Err(error) => return Err(problem(error)),
        };
    let mut flags = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY;
    // A pipe put there this moment must not hold us up; for a file it means nothing.
    flags |= OFlags::NONBLOCK;
    flags |= if how.write {
        OFlags::RDWR
    } else {
        OFlags::RDONLY
    };
    if is_new {
        flags |= OFlags::CREATE | OFlags::EXCL;
    }
    // As the user's own programs make files: never to be run, and the user's mask takes away from it.
    let file =
        rustix::fs::openat(parent, name, flags, Mode::from_raw_mode(0o666)).map_err(|error| {
            match error {
                Errno::LOOP => FolderProblem::NotAllowed,
                other => problem(other),
            }
        })?;
    let file = File::from(file);
    let ready = make_ready(&file, how.write || is_new);
    or_take_back((parent, name), &file, is_new, ready)?;
    Ok(file)
}

/// What is left to do with an open file before it is used.
fn make_ready(file: &File, is_marked: bool) -> Result<(), FolderProblem> {
    only_a_file(&rustix::fs::fstat(file).map_err(problem)?)?;
    if is_marked {
        // Whether the disk could keep it or not: an error is that it could and did not.
        let _marked = mark_downloaded(file).map_err(not_marked)?;
    }
    Ok(())
}

fn not_marked(error: FsError) -> FolderProblem {
    Errno::from_io_error(&io::Error::from(error)).map_or(FolderProblem::Other, problem)
}

/// Passes `result` on. If it is an error and the file was made for it, the file goes again: nobody gets
/// it, and the next try would find it there.
fn or_take_back(
    (parent, name): (&OwnedFd, &str),
    file: &impl AsFd,
    is_new: bool,
    result: Result<(), FolderProblem>,
) -> Result<(), FolderProblem> {
    if is_new && result.is_err() {
        // Only if the name is still this file's. An error leaves an empty file, which the user sees; the
        // error that matters is the first one.
        let is_ours = match (rustix::fs::fstat(file), stat(parent, name)) {
            (Ok(ours), Ok(there)) => (ours.st_dev, ours.st_ino) == (there.st_dev, there.st_ino),
            _ => false,
        };
        if is_ours {
            let _ = rustix::fs::unlinkat(parent, name, AtFlags::empty());
        }
    }
    result
}

fn list(root: &OwnedFd, path: &FolderPath, most: usize) -> Result<Vec<FolderEntry>, FolderError> {
    let folder = walk(root, path)?;
    let mut entries = Vec::new();
    for entry in Dir::read_from(&folder).map_err(problem)? {
        let entry = entry.map_err(problem)?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let info = match rustix::fs::statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => info(&stat),
            // Removed since.
            Err(Errno::NOENT) => continue,
            // It is there, and that is all that is known.
            Err(_) => EntryInfo {
                kind: EntryKind::Other,
                size: 0,
                modified_ms: 0,
                read_only: true,
            },
        };
        // At most 255 bytes, of which each can become three.
        let Ok(name) = FolderName::new(name.to_string_lossy()) else {
            continue;
        };
        if entries.len() == most {
            return Err(FolderError::TooManyEntries);
        }
        entries.push(FolderEntry { name, info });
    }
    Ok(entries)
}

fn look(root: &OwnedFd, path: &FolderPath) -> Result<EntryInfo, FolderProblem> {
    let stat = if path.is_empty() {
        rustix::fs::fstat(root)
    } else {
        let (parent, name) = parent(root, path)?;
        stat(&parent, name)
    };
    Ok(info(&stat.map_err(problem)?))
}

fn rename(
    root: &OwnedFd,
    from: &FolderPath,
    to: &FolderPath,
    replace: bool,
) -> Result<(), FolderProblem> {
    let (from_parent, from) = parent(root, from)?;
    let (to_parent, to) = parent(root, to)?;
    let moved = kind(&stat(&from_parent, from).map_err(problem)?);
    if matches!(moved, EntryKind::Link | EntryKind::Other) {
        return Err(FolderProblem::NotAllowed);
    }
    if replace {
        // Only a file's place is taken. What is put there after this look is replaced itself, in this
        // folder; nothing is followed.
        match stat(&to_parent, to) {
            Ok(there) => match kind(&there) {
                EntryKind::File => {
                    return rustix::fs::renameat(&from_parent, from, &to_parent, to)
                        .map_err(problem);
                }
                // A folder whose name only changes its case is itself what is there.
                EntryKind::Folder => {}
                EntryKind::Link | EntryKind::Other => return Err(FolderProblem::NotAllowed),
            },
            Err(Errno::NOENT) => {}
            Err(error) => return Err(problem(error)),
        }
    }
    let new = RenameFlags::NOREPLACE;
    match rustix::fs::renameat_with(&from_parent, from, &to_parent, to, new) {
        // This disk cannot do it in one step (many network shares).
        Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => {
            reserve_and_rename((&from_parent, from), (&to_parent, to), moved)
        }
        other => other.map_err(problem),
    }
}

/// Renames without replacing where the disk has no such step: the name is taken first by something
/// empty of ours, which fails if it is taken already, and that is what the rename replaces.
fn reserve_and_rename(
    (from_parent, from): (&OwnedFd, &str),
    (to_parent, to): (&OwnedFd, &str),
    moved: EntryKind,
) -> Result<(), FolderProblem> {
    let gone_again = if moved == EntryKind::Folder {
        rustix::fs::mkdirat(to_parent, to, Mode::from_raw_mode(0o700)).map_err(problem)?;
        AtFlags::REMOVEDIR
    } else {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        rustix::fs::openat(to_parent, to, flags, Mode::from_raw_mode(0o600)).map_err(problem)?;
        AtFlags::empty()
    };
    rustix::fs::renameat(from_parent, from, to_parent, to).map_err(|error| {
        // Ours, and still empty. If it cannot be removed either, an empty file stays, which the user
        // sees; the error that matters is the rename's.
        let _ = rustix::fs::unlinkat(to_parent, to, gone_again);
        problem(error)
    })
}

fn remove(root: &OwnedFd, path: &FolderPath) -> Result<(), FolderProblem> {
    let (parent, name) = parent(root, path)?;
    let flags = match kind(&stat(&parent, name).map_err(problem)?) {
        EntryKind::File => AtFlags::empty(),
        EntryKind::Folder => AtFlags::REMOVEDIR,
        EntryKind::Link | EntryKind::Other => return Err(FolderProblem::NotAllowed),
    };
    rustix::fs::unlinkat(&parent, name, flags).map_err(problem)
}

fn problem(error: Errno) -> FolderProblem {
    match error {
        Errno::NOENT => FolderProblem::NotFound,
        Errno::ACCESS | Errno::PERM => FolderProblem::Denied,
        Errno::EXIST => FolderProblem::Exists,
        Errno::NOTDIR => FolderProblem::NotAFolder,
        Errno::ISDIR => FolderProblem::IsAFolder,
        Errno::NOTEMPTY => FolderProblem::NotEmpty,
        // A name that is too long for the disk or that it cannot keep, a folder moved into itself.
        Errno::NAMETOOLONG | Errno::ILSEQ | Errno::INVAL => FolderProblem::NotAllowed,
        Errno::ROFS => FolderProblem::ReadOnly,
        Errno::NOSPC | Errno::DQUOT => FolderProblem::Full,
        Errno::BUSY | Errno::TXTBSY => FolderProblem::InUse,
        Errno::MFILE | Errno::NFILE => FolderProblem::TooManyOpen,
        _ => FolderProblem::Other,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::super::tests::path;
    use super::*;

    fn opened(folder: &Path) -> OwnedFd {
        rustix::fs::open(
            folder,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    const WRITE: How = How {
        write: true,
        create: false,
        new: false,
    };
    const CREATE: How = How {
        create: true,
        ..WRITE
    };

    #[test]
    fn a_link_is_never_followed_wherever_it_is() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "outside").unwrap();
        let inside = tempfile::tempdir().unwrap();
        std::fs::write(inside.path().join("own"), "inside").unwrap();
        symlink(outside.path(), inside.path().join("folder")).unwrap();
        symlink(outside.path().join("secret"), inside.path().join("file")).unwrap();
        // One that stays inside is none the better.
        symlink("own", inside.path().join("near")).unwrap();
        let root = opened(inside.path());
        let refused = Some(FolderProblem::NotAllowed);
        for names in [&["folder", "secret"][..], &["file"], &["near"]] {
            for how in [How::READ, WRITE, CREATE] {
                assert_eq!(open(&root, &path(names), how).err(), refused, "{names:?}");
            }
            assert_eq!(remove(&root, &path(names)).err(), refused, "{names:?}");
        }
        assert!(list(&root, &path(&["folder"]), 10).is_err());
        assert_eq!(
            rename(&root, &path(&["own"]), &path(&["folder", "x"]), false).err(),
            refused
        );
        assert_eq!(
            rename(&root, &path(&["own"]), &path(&["file"]), true).err(),
            refused
        );
        // It is shown for what it is.
        let link = look(&root, &path(&["file"])).unwrap();
        assert_eq!((link.kind, link.size), (EntryKind::Link, 0));
        assert_eq!(
            std::fs::read(outside.path().join("secret")).unwrap(),
            b"outside"
        );
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_pipe_neither_opens_nor_holds_up() {
        let folder = tempfile::tempdir().unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(folder.path().join("pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        let root = opened(folder.path());
        for how in [How::READ, WRITE, CREATE] {
            assert_eq!(
                open(&root, &path(&["pipe"]), how).err(),
                Some(FolderProblem::NotAllowed)
            );
        }
        assert_eq!(
            look(&root, &path(&["pipe"])).unwrap().kind,
            EntryKind::Other
        );
    }

    #[test]
    fn files_are_made_read_and_never_overwritten_by_mistake() {
        let folder = tempfile::tempdir().unwrap();
        let root = opened(folder.path());
        let file = path(&["a"]);
        assert_eq!(
            open(&root, &file, WRITE).err(),
            Some(FolderProblem::NotFound)
        );
        open(&root, &file, How::NEW)
            .unwrap()
            .write_all(b"first")
            .unwrap();
        assert_eq!(
            open(&root, &file, How::NEW).err(),
            Some(FolderProblem::Exists)
        );
        // Opened again it still has what was in it.
        let mut text = String::new();
        open(&root, &file, CREATE)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "first");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(folder.path().join("a"))
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o7111, 0, "not to be run");
        // One that is only read cannot be written.
        assert!(
            open(&root, &file, How::READ)
                .unwrap()
                .write_all(b"x")
                .is_err()
        );
        assert_eq!(
            open(&root, &path(&["a", "b"]), How::READ).err(),
            Some(FolderProblem::NotAFolder)
        );
    }

    #[test]
    fn a_file_that_was_made_and_cannot_be_used_is_removed_again() {
        let folder = tempfile::tempdir().unwrap();
        let root = opened(folder.path());
        let there = folder.path().join("a");
        let full = Err(FolderProblem::Full);
        let file = || OwnedFd::from(File::open(&there).unwrap());
        std::fs::write(&there, "").unwrap();
        // One that was there stays, and one that is fine.
        assert_eq!(or_take_back((&root, "a"), &file(), false, full), full);
        assert_eq!(or_take_back((&root, "a"), &file(), true, Ok(())), Ok(()));
        assert!(there.exists());
        // So does what somebody else put in its place.
        let old = file();
        std::fs::write(folder.path().join("b"), "other").unwrap();
        std::fs::rename(folder.path().join("b"), &there).unwrap();
        assert_eq!(or_take_back((&root, "a"), &old, true, full), full);
        assert_eq!(std::fs::read(&there).unwrap(), b"other");
        assert_eq!(or_take_back((&root, "a"), &file(), true, full), full);
        assert!(!there.exists());
    }

    #[test]
    fn a_mark_that_could_not_be_set_says_why() {
        let full = FsError::Io(Errno::NOSPC.into());
        assert_eq!(not_marked(full), FolderProblem::Full);
        assert_eq!(not_marked(FsError::NoRights), FolderProblem::Other);
    }

    /// What a worker makes or may write is marked before it has the file, and nothing else is.
    #[cfg(target_os = "macos")]
    #[test]
    fn what_a_server_may_be_behind_is_marked_as_downloaded() {
        const NAME: &str = "com.apple.quarantine";
        let folder = tempfile::tempdir().unwrap();
        let root = opened(folder.path());
        let marked = |name: &str| {
            let file = File::open(folder.path().join(name)).unwrap();
            let mut value = [0; 256];
            rustix::fs::fgetxattr(&file, NAME, &mut value)
                .ok()
                .map(|length| value[..length].to_vec())
        };
        let set = |name: &str, value: &[u8]| {
            let file = File::open(folder.path().join(name)).unwrap();
            let flags = rustix::fs::XattrFlags::empty();
            rustix::fs::fsetxattr(&file, NAME, value, flags).unwrap();
        };
        // Ours, which macOS asks about (`asya-connect-fs` has the tests of what that is).
        let asks = |name: &str| marked(name).unwrap().starts_with(b"0081;");
        // Still open, and nothing written.
        let new = open(&root, &path(&["new"]), How::NEW).unwrap();
        assert!(asks("new"));
        drop(new);
        let only_made = How {
            create: true,
            ..How::READ
        };
        open(&root, &path(&["made"]), only_made).unwrap();
        assert!(asks("made"));

        std::fs::write(folder.path().join("there"), "text").unwrap();
        open(&root, &path(&["there"]), How::READ).unwrap();
        open(&root, &path(&["there"]), only_made).unwrap();
        assert_eq!(marked("there"), None, "it was only read");
        open(&root, &path(&["there"]), WRITE).unwrap();
        assert!(asks("there"));
        // One that says as much stays; one that the user approved was for another content.
        let browser_s = b"0081;5f0a1b2c;Browser;made up";
        set("there", browser_s);
        open(&root, &path(&["there"]), WRITE).unwrap();
        assert_eq!(marked("there").as_deref(), Some(&browser_s[..]));
        set("there", b"00c1;5f0a1b2c;Browser;made up");
        open(&root, &path(&["there"]), CREATE).unwrap();
        assert!(asks("there"));
        // It goes with the file.
        rename(&root, &path(&["new"]), &path(&["new.app"]), false).unwrap();
        assert!(asks("new.app"));
    }

    #[test]
    fn a_rename_replaces_a_file_only_when_told_to() {
        let folder = tempfile::tempdir().unwrap();
        let at = |name: &str| folder.path().join(name);
        std::fs::write(at("a"), "a").unwrap();
        std::fs::write(at("b"), "b").unwrap();
        std::fs::create_dir(at("d")).unwrap();
        let root = opened(folder.path());
        let (a, b, d) = (path(&["a"]), path(&["b"]), path(&["d"]));
        let exists = Some(FolderProblem::Exists);
        assert_eq!(rename(&root, &a, &b, false).err(), exists);
        assert_eq!(rename(&root, &a, &d, true).err(), exists);
        rename(&root, &a, &b, true).unwrap();
        assert_eq!(std::fs::read(at("b")).unwrap(), b"a");
        assert!(!at("a").exists());
        rename(&root, &b, &path(&["d", "c"]), false).unwrap();
        assert_eq!(std::fs::read(at("d").join("c")).unwrap(), b"a");
        // A folder does not go into itself.
        assert_eq!(
            rename(&root, &d, &path(&["d", "e"]), false).err(),
            Some(FolderProblem::NotAllowed)
        );
    }

    /// What is done on a disk that has no rename without replacing.
    #[test]
    fn a_name_is_reserved_before_it_is_taken() {
        let folder = tempfile::tempdir().unwrap();
        let at = |name: &str| folder.path().join(name);
        let root = opened(folder.path());
        std::fs::write(at("a"), "a").unwrap();
        std::fs::write(at("b"), "b").unwrap();
        std::fs::create_dir(at("d")).unwrap();
        std::fs::create_dir(at("full")).unwrap();
        std::fs::write(at("full").join("x"), "x").unwrap();
        let go = |from, to, kind| reserve_and_rename((&root, from), (&root, to), kind);
        let exists = Err(FolderProblem::Exists);
        assert_eq!(go("a", "b", EntryKind::File), exists);
        assert_eq!(go("full", "d", EntryKind::Folder), exists);
        assert_eq!(std::fs::read(at("b")).unwrap(), b"b");
        go("a", "c", EntryKind::File).unwrap();
        assert_eq!(std::fs::read(at("c")).unwrap(), b"a");
        go("full", "e", EntryKind::Folder).unwrap();
        assert_eq!(std::fs::read(at("e").join("x")).unwrap(), b"x");
        // What fails leaves nothing behind.
        assert_eq!(
            go("missing", "f", EntryKind::File),
            Err(FolderProblem::NotFound)
        );
        assert_eq!(
            go("missing", "g", EntryKind::Folder),
            Err(FolderProblem::NotFound)
        );
        assert!(!at("f").exists() && !at("g").exists());
    }

    #[test]
    fn a_listing_says_what_everything_is_and_has_an_end() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join("file"), "12345").unwrap();
        std::fs::create_dir(folder.path().join("sub")).unwrap();
        symlink("nowhere", folder.path().join("link")).unwrap();
        let root = opened(folder.path());
        // Twice: the second begins at the start again.
        for _ in 0..2 {
            let mut all = list(&root, &path(&[]), 3).unwrap();
            all.sort_by(|one, other| one.name.as_str().cmp(other.name.as_str()));
            let seen: Vec<_> = all
                .iter()
                .map(|entry| (entry.name.as_str(), entry.info.kind, entry.info.size))
                .collect();
            assert_eq!(
                seen,
                [
                    ("file", EntryKind::File, 5),
                    ("link", EntryKind::Link, 0),
                    ("sub", EntryKind::Folder, 0),
                ]
            );
            assert!(all.iter().all(|entry| entry.info.modified_ms > 0));
        }
        assert_eq!(
            list(&root, &path(&[]), 2).err(),
            Some(FolderError::TooManyEntries)
        );
        assert_eq!(look(&root, &path(&[])).unwrap().kind, EntryKind::Folder);
    }

    #[test]
    fn only_what_is_empty_is_removed() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::create_dir(folder.path().join("d")).unwrap();
        std::fs::write(folder.path().join("d").join("f"), "").unwrap();
        let root = opened(folder.path());
        assert_eq!(
            remove(&root, &path(&["d"])).err(),
            Some(FolderProblem::NotEmpty)
        );
        remove(&root, &path(&["d", "f"])).unwrap();
        remove(&root, &path(&["d"])).unwrap();
        assert_eq!(
            remove(&root, &path(&["d"])).err(),
            Some(FolderProblem::NotFound)
        );
    }
}
