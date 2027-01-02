//! The worker executable, opened once and checked: [`WorkerProgram`].
//!
//! The main process opens the worker program when it starts (`O_PATH`, which reads nothing and
//! needs no read permission) and starts every worker from that descriptor with
//! `execveat(fd, "", …, AT_EMPTY_PATH)`. The descriptor pins the inode, not its contents: a file
//! put in its place by rename (how package managers and installers update, and the only way
//! someone without write access to the file could) is not what runs; an update takes effect when
//! Asya Connect restarts, and until then the workers stay the version the main process was built
//! with (the IPC protocol version they share). The file's owner, who may write it in place, could
//! change what runs; the checks below make sure that owner is root or the user.
//!
//! The checks follow OpenSSH's `safe_path`: the program must be a regular file owned by root or
//! by the current user and writable by neither its group nor others, and every folder from the
//! file system root down to it must be owned by root or the current user and writable by neither
//! group nor others. Otherwise someone else could have replaced the program before it was opened.
//!
//! # A folder that everybody may write: `/tmp`
//!
//! An AppImage mounts itself in `/tmp/.mount_…`, so there is one exception: a folder that **root owns
//! and that is sticky**. In such a folder an entry can be renamed or removed by its own owner, by the
//! folder's and by root alone (`unlink(2)`, `rename(2)`: `EPERM`). So the way through it is as safe as
//! the entry right below it, which must belong to root or the user, be no link, and be writable by
//! nobody else, like everything below. Without the sticky bit, or in a sticky folder of anybody else,
//! the user included, nothing changes: it is refused.
//!
//! One thing more can be wrong there. Everybody can make a folder of their own in `/tmp` and mount a
//! FUSE file system on it, whose server says whatever it likes about owners and modes, and where
//! `/etc/fuse.conf` has `user_allow_other`, others can look into it. Its "root" proves nothing. So an
//! entry right below such a folder that is a mount of its own is looked up in
//! `/proc/self/mountinfo`, and a FUSE file system must have been mounted by root or the user
//! (`user_id=`, which the kernel keeps and the server cannot choose). Anything that is unclear is a
//! refusal. Other file systems only root can mount. Nobody can mount over `/tmp` itself or over the
//! user's own folder in it: `fusermount` wants a mount point that its user may write, and in a sticky
//! folder one that they own. An AppImage's own mount belongs to the user, and its files to root, as
//! they are packed (`mksquashfs -root-owned`).
//!
//! # Between the check and the use
//!
//! The program is opened first and run from that descriptor, so what is checked is what runs. The way
//! to it is walked from `/` by descriptors, each folder opened in the one before without following
//! links, all of them held until the last one is judged, and the file at the end must be the very file
//! that was opened. So no folder can be exchanged between two looks, and a check that passed says: this
//! file is on a way that only root and the user can change.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{FileType, Mode, OFlags, Stat};

use crate::ProgramError;

/// The worker executable, opened once (`O_PATH`) and checked; workers started from it with
/// [`WorkerCommand::with_program`](crate::linux::WorkerCommand::with_program) run exactly the file that
/// was opened, whatever is at its path later. Cloning shares the descriptor.
#[derive(Debug, Clone)]
pub struct WorkerProgram {
    path: PathBuf,
    fd: Arc<OwnedFd>,
}

impl WorkerProgram {
    /// Opens and checks the program at `path`, an absolute path (module documentation). It
    /// blocks for a few calls for each folder: call it at start-up or from a blocking context.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ProgramError> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(ProgramError::RelativePath);
        }
        let fd = rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
            .map_err(examine("opening the worker program"))?;
        let stat = rustix::fs::fstat(&fd).map_err(examine("examining the worker program"))?;
        let euid = rustix::process::geteuid().as_raw();
        check(
            path,
            FileType::from_raw_mode(stat.st_mode),
            stat.st_uid,
            stat.st_mode,
            euid,
            Kind::File,
        )?;
        // The folders of the file that was opened, whatever links led to it.
        let resolved = rustix::fs::readlinkat(
            rustix::fs::CWD,
            format!("/proc/self/fd/{}", fd.as_raw_fd()),
            Vec::new(),
        )
        .map_err(examine("finding where the worker program is"))?;
        let resolved = PathBuf::from(
            <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(
                resolved.into_bytes(),
            ),
        );
        check_way(&resolved, &stat, euid)?;
        Ok(Self {
            path: path.to_path_buf(),
            fd: Arc::new(fd),
        })
    }

    /// The path the program was opened by; it is the workers' `argv[0]`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The `O_PATH` descriptor of the program.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub(crate) fn shared_fd(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.fd)
    }
}

/// What a checked path must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Folder,
}

/// What one step of the way to the program is, as the kernel says of its descriptor.
#[derive(Debug)]
struct Step {
    path: PathBuf,
    file_type: FileType,
    owner: u32,
    mode: u32,
    /// The mount it is on, by the kernel's number.
    mount: u64,
}

/// Checks every folder from `/` to the program at `resolved`, and that what is there is the `program`
/// that was opened.
fn check_way(resolved: &Path, program: &Stat, euid: u32) -> Result<(), ProgramError> {
    // The descriptors are held until the end: a mount's number belongs to it only as long as it is used.
    let (steps, held) = walk(resolved)?;
    judge(&steps, euid, || {
        std::fs::read("/proc/self/mountinfo")
            .map(|table| String::from_utf8_lossy(&table).into_owned())
            .map_err(|source| ProgramError::Examine {
                what: "reading the list of mounts",
                source,
            })
    })?;
    let there = held
        .last()
        .map(rustix::fs::fstat)
        .transpose()
        .map_err(examine("examining the worker program"))?;
    if there.is_none_or(|there| (there.st_dev, there.st_ino) != (program.st_dev, program.st_ino)) {
        return Err(ProgramError::Unsafe {
            path: resolved.to_path_buf(),
            why: "was exchanged while it was being checked".to_owned(),
        });
    }
    drop(held);
    Ok(())
}

/// Opens every step from `/` to `resolved`, each in the one before, without following a link and
/// without reading anything. It ends at a link, which nothing can be opened in.
fn walk(resolved: &Path) -> Result<(Vec<Step>, Vec<OwnedFd>), ProgramError> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut steps: Vec<Step> = Vec::new();
    let mut held: Vec<OwnedFd> = Vec::new();
    for component in resolved.components() {
        let opened = match (component, held.last()) {
            (Component::RootDir, None) => rustix::fs::open("/", flags, Mode::empty()),
            (Component::Normal(name), Some(folder)) => {
                rustix::fs::openat(folder, name, flags, Mode::empty())
            }
            // Not a path of the kernel's: a file outside our root, for example.
            _ => Err(rustix::io::Errno::NOENT),
        };
        let fd = opened.map_err(examine("opening a folder of the worker program"))?;
        let stat = rustix::fs::fstat(&fd).map_err(examine("examining a folder"))?;
        let mut path = steps
            .last()
            .map_or_else(PathBuf::new, |step| step.path.clone());
        path.push(component);
        let step = Step {
            path,
            file_type: FileType::from_raw_mode(stat.st_mode),
            owner: stat.st_uid,
            mode: stat.st_mode,
            mount: mount_of(&fd)?,
        };
        let is_link = step.file_type == FileType::Symlink;
        steps.push(step);
        held.push(fd);
        if is_link {
            break;
        }
    }
    Ok((steps, held))
}

/// The number of the mount that an open file is on.
fn mount_of(fd: &OwnedFd) -> Result<u64, ProgramError> {
    let failed = |source| ProgramError::Examine {
        what: "finding the mount of a folder",
        source,
    };
    let info =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).map_err(failed)?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|number| number.trim().parse().ok())
        .ok_or_else(|| failed(std::io::ErrorKind::InvalidData.into()))
}

/// The rule for the whole way, from `/` to the program, which is the last step (module documentation).
/// `mounts` gives the text of `/proc/self/mountinfo` if it is needed.
fn judge(
    steps: &[Step],
    euid: u32,
    mounts: impl Fn() -> Result<String, ProgramError>,
) -> Result<(), ProgramError> {
    let unsafe_step = |step: &Step, why: &str| ProgramError::Unsafe {
        path: step.path.clone(),
        why: why.to_owned(),
    };
    // The folder before, if everybody may write it.
    let mut shared: Option<&Step> = None;
    for (index, step) in steps.iter().enumerate() {
        if step.file_type == FileType::Symlink {
            return Err(unsafe_step(
                step,
                "is a link, which the way to the program had none of",
            ));
        }
        let kind = if index + 1 == steps.len() {
            Kind::File
        } else {
            Kind::Folder
        };
        let everybody_writes = kind == Kind::Folder
            && step.file_type == FileType::Directory
            && is_shared_by_root(step.owner, step.mode);
        if !everybody_writes {
            check(
                &step.path,
                step.file_type,
                step.owner,
                step.mode,
                euid,
                kind,
            )?;
        }
        if let Some(folder) = shared
            && folder.mount != step.mount
            && !mounted_by_root_or(euid, step.mount, &mounts()?)
        {
            return Err(unsafe_step(
                step,
                "is a file system that neither root nor the current user is known to have mounted",
            ));
        }
        shared = everybody_writes.then_some(step);
    }
    Ok(())
}

/// Whether a folder is one that others may write and where each can still only remove what is theirs:
/// root's, and sticky.
fn is_shared_by_root(owner: u32, mode: u32) -> bool {
    owner == 0 && mode & 0o022 != 0 && mode & 0o1000 != 0
}

/// Whether the mount with this number is one that only root can have made, or a FUSE one of root or of
/// the user, by the text of `/proc/self/mountinfo` (proc_pid_mountinfo(5)). One that is not there is
/// neither.
fn mounted_by_root_or(euid: u32, mount: u64, mounts: &str) -> bool {
    // Spaces in names are written as `\040`, so a name cannot look like another field.
    let fields = mounts
        .lines()
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .find(|fields| fields.first().and_then(|id| id.parse().ok()) == Some(mount));
    let Some(fields) = fields else {
        return false;
    };
    // After the optional fields, whose number varies: `-`, the type, the source, the options of the
    // file system.
    let mut rest = fields.iter().skip_while(|field| **field != "-").skip(1);
    let (Some(kind), Some(_source), Some(options)) = (rest.next(), rest.next(), rest.next()) else {
        return false;
    };
    let is_fuse = ["fuse", "fuseblk"]
        .iter()
        .any(|fuse| kind == fuse || kind.starts_with(&format!("{fuse}.")));
    if !is_fuse {
        return !kind.is_empty();
    }
    let mut users = options
        .split(',')
        .filter_map(|option| option.strip_prefix("user_id="));
    // Exactly one, and a number.
    match (users.next().map(str::parse::<u32>), users.next()) {
        (Some(Ok(user)), None) => user == 0 || user == euid,
        _ => false,
    }
}

/// The ownership and permission rule for one file or folder (module documentation).
fn check(
    path: &Path,
    file_type: FileType,
    owner: u32,
    mode: u32,
    euid: u32,
    kind: Kind,
) -> Result<(), ProgramError> {
    match kind {
        Kind::File if file_type != FileType::RegularFile => {
            return Err(ProgramError::NotARegularFile);
        }
        Kind::Folder if file_type != FileType::Directory => {
            return Err(ProgramError::Examine {
                what: "examining a folder",
                source: std::io::Error::from_raw_os_error(libc::ENOTDIR),
            });
        }
        _ => {}
    }
    if owner != 0 && owner != euid {
        return Err(ProgramError::Owner {
            path: path.to_path_buf(),
            owner,
        });
    }
    let permissions = mode & 0o7777;
    if permissions & 0o022 != 0 {
        return Err(ProgramError::Writable {
            path: path.to_path_buf(),
            mode: permissions,
        });
    }
    Ok(())
}

fn examine(what: &'static str) -> impl Fn(rustix::io::Errno) -> ProgramError {
    move |errno| ProgramError::Examine {
        what,
        source: errno.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const ME: u32 = 1000;

    fn file(owner: u32, mode: u32) -> Result<(), ProgramError> {
        check(
            Path::new("/x"),
            FileType::RegularFile,
            owner,
            mode,
            ME,
            Kind::File,
        )
    }

    fn folder(owner: u32, mode: u32) -> Result<(), ProgramError> {
        check(
            Path::new("/x"),
            FileType::Directory,
            owner,
            mode,
            ME,
            Kind::Folder,
        )
    }

    #[test]
    fn root_or_own_and_not_writable_by_others_is_accepted() {
        for owner in [0, ME] {
            for mode in [0o755, 0o700, 0o555, 0o4755] {
                assert!(file(owner, mode).is_ok(), "{owner} {mode:o}");
                assert!(folder(owner, mode).is_ok(), "{owner} {mode:o}");
            }
        }
    }

    #[test]
    fn another_owner_is_refused() {
        assert!(matches!(
            file(1001, 0o755),
            Err(ProgramError::Owner { owner: 1001, .. })
        ));
        assert!(matches!(
            folder(1001, 0o755),
            Err(ProgramError::Owner { owner: 1001, .. })
        ));
    }

    #[test]
    fn group_or_other_write_is_refused() {
        for mode in [0o775, 0o757, 0o777, 0o1777] {
            assert!(matches!(file(0, mode), Err(ProgramError::Writable { .. })));
            assert!(matches!(
                folder(ME, mode),
                Err(ProgramError::Writable { .. })
            ));
        }
    }

    #[test]
    fn only_a_regular_file_runs() {
        for file_type in [
            FileType::Directory,
            FileType::Symlink,
            FileType::Fifo,
            FileType::CharacterDevice,
        ] {
            assert!(matches!(
                check(Path::new("/x"), file_type, 0, 0o755, ME, Kind::File),
                Err(ProgramError::NotARegularFile)
            ));
        }
    }

    #[test]
    fn a_relative_path_is_refused() {
        assert!(matches!(
            WorkerProgram::open("bin/true"),
            Err(ProgramError::RelativePath)
        ));
    }

    const PUBLIC: u32 = 0o1777;

    fn step(path: &str, file_type: FileType, owner: u32, mode: u32, mount: u64) -> Step {
        Step {
            path: path.into(),
            file_type,
            owner,
            mode,
            mount,
        }
    }

    /// `/tmp/entry/worker`, with a `/tmp` and an entry of this owner and mode, all on one mount.
    fn through(tmp: (u32, u32), entry: (u32, u32)) -> [Step; 4] {
        let folder = FileType::Directory;
        [
            step("/", folder, 0, 0o755, 1),
            step("/tmp", folder, tmp.0, tmp.1, 1),
            step("/tmp/entry", folder, entry.0, entry.1, 1),
            step("/tmp/entry/worker", FileType::RegularFile, 0, 0o755, 1),
        ]
    }

    fn judged(steps: &[Step]) -> Result<(), ProgramError> {
        judge(steps, ME, || panic!("the mounts are not needed here"))
    }

    fn refused_path(result: Result<(), ProgramError>) -> PathBuf {
        match result {
            Err(
                ProgramError::Owner { path, .. }
                | ProgramError::Writable { path, .. }
                | ProgramError::Unsafe { path, .. },
            ) => path,
            other => panic!("expected a refused path, got {other:?}"),
        }
    }

    #[test]
    fn a_sticky_folder_of_root_is_as_safe_as_the_entry_below_it() {
        for mode in [PUBLIC, 0o1775, 0o1757] {
            for owner in [0, ME] {
                for entry in [0o700, 0o755] {
                    let steps = through((0, mode), (owner, entry));
                    assert!(judged(&steps).is_ok(), "{mode:o} {owner} {entry:o}");
                }
            }
        }
        // The program itself may be the entry, and a sticky folder may be in another one.
        let folder = FileType::Directory;
        let direct = [
            step("/", folder, 0, 0o755, 1),
            step("/tmp", folder, 0, PUBLIC, 1),
            step("/tmp/worker", FileType::RegularFile, ME, 0o755, 1),
        ];
        assert!(judged(&direct).is_ok());
        let nested = through((0, PUBLIC), (0, PUBLIC));
        assert!(judged(&nested).is_ok());
    }

    #[test]
    fn other_folders_that_others_write_stay_refused() {
        for tmp in [
            // Not sticky.
            (0, 0o777),
            (0, 0o775),
            (0, 0o2777),
            (ME, 0o777),
            // Sticky, and its owner can rename everything in it.
            (ME, PUBLIC),
            (1001, PUBLIC),
        ] {
            let refused = refused_path(judged(&through(tmp, (ME, 0o755))));
            assert_eq!(refused, Path::new("/tmp"), "{tmp:?}");
        }
    }

    #[test]
    fn what_is_right_below_a_sticky_folder_must_be_ours_or_roots() {
        for entry in [
            (1001, 0o755),
            (65534, 0o755),
            (ME, 0o775),
            (ME, 0o777),
            (ME, PUBLIC),
            (1001, PUBLIC),
        ] {
            let refused = refused_path(judged(&through((0, PUBLIC), entry)));
            assert_eq!(refused, Path::new("/tmp/entry"), "{entry:?}");
        }
        let folder = FileType::Directory;
        for (owner, mode) in [(1001, 0o755), (ME, 0o757), (ME, PUBLIC), (0, PUBLIC)] {
            let direct = [
                step("/", folder, 0, 0o755, 1),
                step("/tmp", folder, 0, PUBLIC, 1),
                step("/tmp/worker", FileType::RegularFile, owner, mode, 1),
            ];
            let refused = refused_path(judged(&direct));
            assert_eq!(refused, Path::new("/tmp/worker"), "{owner} {mode:o}");
        }
        // And so must everything below.
        let mut steps = through((0, PUBLIC), (ME, 0o755));
        steps[3].owner = 1001;
        assert_eq!(refused_path(judged(&steps)), Path::new("/tmp/entry/worker"));
    }

    #[test]
    fn a_link_on_the_way_is_refused_whoever_owns_it() {
        for owner in [0, ME, 1001] {
            let mut steps = Vec::from(through((0, PUBLIC), (owner, 0o777)));
            steps[2].file_type = FileType::Symlink;
            // The walk ends at a link, so it is the last one; in the middle it would be no better.
            for length in [4, 3] {
                steps.truncate(length);
                let refused = judged(&steps);
                assert!(
                    matches!(&refused, Err(ProgramError::Unsafe { path, .. })
                        if path == Path::new("/tmp/entry")),
                    "{refused:?}"
                );
            }
        }
    }

    /// The lines of `/proc/self/mountinfo` for some mounts in `/tmp`.
    const MOUNTS: &str = "\
        1 0 253:0 / / rw,relatime shared:1 - btrfs /dev/mapper/root rw,seclabel\n\
        40 1 0:38 / /tmp rw,nosuid,nodev shared:19 - tmpfs tmpfs rw,seclabel,inode64\n\
        50 40 0:60 / /tmp/.mount_mine ro,nosuid,nodev shared:30 master:2 - fuse.app.AppImage app.AppImage ro,user_id=1000,group_id=1000\n\
        51 40 0:61 / /tmp/other ro,nosuid,nodev - fuse.server user_id=0 rw,user_id=1001,group_id=1001,allow_other\n\
        52 40 0:62 / /tmp/roots rw - fuse server rw,user_id=0,group_id=0,allow_other\n\
        53 40 8:17 / /tmp/disk rw - fuseblk /dev/sdb1 rw,user_id=1001,group_id=0\n\
        54 40 8:18 / /tmp/ext4 rw - ext4 /dev/sdc1 rw\n\
        55 40 0:63 / /tmp/spaces\\040-\\040ext4 rw - fuse a\\040b rw,user_id=1001\n\
        56 40 0:64 / /tmp/silent rw - fuse server rw,group_id=1000\n\
        57 40 0:65 / /tmp/twice rw - fuse server rw,user_id=1000,user_id=1001\n\
        58 40 0:66 / /tmp/words rw - fuse server rw,user_id=me\n\
        59 40 0:67 / /tmp/nameless rw - fuse  rw,user_id=1000\n\
        60 40 0:68 / /tmp/short rw - fuse\n\
        61 40 0:69 / /tmp/no-end rw shared:3\n";

    #[test]
    fn a_mount_below_a_sticky_folder_must_be_roots_or_ours() {
        for (mount, accepted) in [
            (50, true),
            (51, false),
            (52, true),
            (53, false),
            (54, true),
            (55, false),
            (56, false),
            (57, false),
            (58, false),
            (59, true),
            (60, false),
            (61, false),
            // Not in the list: taken away meanwhile.
            (99, false),
        ] {
            assert_eq!(mounted_by_root_or(ME, mount, MOUNTS), accepted, "{mount}");
            // The files in it are root's, or so its server says.
            let mut steps = through((0, PUBLIC), (0, 0o755));
            steps[2].mount = mount;
            steps[3].mount = mount;
            let result = judge(&steps, ME, || Ok(MOUNTS.to_owned()));
            if accepted {
                assert!(result.is_ok(), "{mount}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(ProgramError::Unsafe { .. })),
                    "{mount}"
                );
                let text = result.unwrap_err().to_string();
                assert!(text.starts_with("/tmp/entry is a file system"), "{text}");
            }
        }
        // A list that cannot be read is a refusal too.
        let mut steps = through((0, PUBLIC), (0, 0o755));
        steps[2].mount = 50;
        let unreadable = judge(&steps, ME, || {
            Err(ProgramError::Examine {
                what: "reading the list of mounts",
                source: std::io::ErrorKind::PermissionDenied.into(),
            })
        });
        assert!(matches!(unreadable, Err(ProgramError::Examine { .. })));
    }

    #[test]
    fn mounts_elsewhere_are_not_asked_about() {
        let mut steps = through((0, 0o755), (0, 0o755));
        steps[2].mount = 51;
        steps[3].mount = 51;
        assert!(judged(&steps).is_ok());
    }

    proptest! {
        /// Whatever a user calls their FUSE file system and its place, it stays theirs.
        #[test]
        fn a_mount_cannot_be_named_into_another_ones(
            place in "[ -~]{0,40}",
            source in "[ -~]{0,40}",
            user in 1u32..,
        ) {
            prop_assume!(user != ME);
            let written = |name: &str| name.replace('\\', "\\134").replace(' ', "\\040");
            let line = format!(
                "50 40 0:60 / /tmp/{} rw - fuse.{} {} rw,user_id={user},group_id=0,allow_other\n",
                written(&place), written(&source), written(&source),
            );
            prop_assert!(!mounted_by_root_or(ME, 50, &line));
            prop_assert!(mounted_by_root_or(user, 50, &line));
        }

        #[test]
        fn any_list_of_mounts_is_read(text in "\\PC*", mount in any::<u64>()) {
            let _ = mounted_by_root_or(ME, mount, &text);
        }
    }

    /// The real `/tmp`, whatever the environment says.
    fn public_folder() -> &'static Path {
        let tmp = Path::new("/tmp");
        let found = std::fs::symlink_metadata(tmp).unwrap();
        assert!(
            found.is_dir() && found.uid() == 0 && found.mode() & 0o7777 == PUBLIC,
            "this test needs the /tmp that every system has: {found:?}"
        );
        tmp
    }

    #[test]
    fn a_program_in_a_folder_of_ours_in_tmp_is_accepted() {
        let folder = tempfile::tempdir_in(public_folder()).unwrap();
        let path = folder.path().join("worker");
        copy_program("/usr/bin/true", &path);
        WorkerProgram::open(&path).unwrap();
        // Right below it.
        let direct = tempfile::NamedTempFile::new_in(public_folder()).unwrap();
        copy_program("/usr/bin/true", direct.path());
        WorkerProgram::open(direct.path()).unwrap();

        for mode in [0o777, PUBLIC] {
            std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    WorkerProgram::open(&path),
                    Err(ProgramError::Writable { mode: found, .. }) if found == mode
                ),
                "{mode:o}"
            );
        }
    }

    /// What an attacker who is quick enough would do: the way leads elsewhere when it is checked.
    #[test]
    fn a_way_that_changed_meanwhile_is_refused() {
        let folder = private_folder();
        let root = folder.path().canonicalize().unwrap();
        let path = root.join("worker");
        copy_program("/usr/bin/true", &path);
        let opened = rustix::fs::stat(&path).unwrap();
        let euid = rustix::process::geteuid().as_raw();
        check_way(&path, &opened, euid).unwrap();

        // Another file, as good as the first.
        let other = root.join("other");
        copy_program("/usr/bin/true", &other);
        assert!(matches!(
            check_way(&other, &opened, euid),
            Err(ProgramError::Unsafe { .. })
        ));
        // A link, in place of the file and in place of its folder.
        let link = root.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let folder_link = root.join("folder");
        std::os::unix::fs::symlink(&root, &folder_link).unwrap();
        for (way, refused) in [
            (link.clone(), link),
            (folder_link.join("worker"), folder_link),
        ] {
            assert_eq!(refused_path(check_way(&way, &opened, euid)), refused);
        }
        // Nothing any more, and no way of the kernel's at all.
        for gone in [root.join("gone"), PathBuf::from("(unreachable)/worker")] {
            assert!(matches!(
                check_way(&gone, &opened, euid),
                Err(ProgramError::Examine { .. })
            ));
        }
    }

    /// A folder next to this test program (the build folder, which the checks accept).
    fn private_folder() -> tempfile::TempDir {
        let exe = std::env::current_exe().unwrap();
        let folder = tempfile::Builder::new()
            .prefix("program-test-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        folder
    }

    /// Copies a program with `cp`, in a process of its own: a copy written by this process would
    /// hold a writable descriptor that a child forked by another test thread inherits until its
    /// `exec`, and executing the copy meanwhile fails with "Text file busy" (`ETXTBSY`).
    fn copy_program(from: &str, to: &Path) {
        let status = std::process::Command::new("cp")
            .arg("--")
            .arg(from)
            .arg(to)
            .status()
            .unwrap();
        assert!(status.success(), "cp {from} failed: {status}");
        std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn the_opened_file_runs_even_after_it_was_swapped() {
        let folder = private_folder();
        let path = folder.path().join("worker");
        copy_program("/usr/bin/true", &path);
        let program = WorkerProgram::open(&path).unwrap();
        assert_eq!(program.path(), path);

        // Replace the file at the path, as an update (or an attacker) would.
        let other = folder.path().join("other");
        copy_program("/usr/bin/false", &other);
        std::fs::rename(&other, &path).unwrap();

        let by_descriptor = crate::linux::WorkerCommand::with_program(&program)
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(
            by_descriptor,
            crate::WorkerExit::Exited(0),
            "the original ran"
        );
        let by_path = crate::linux::WorkerCommand::new(&path)
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(
            by_path,
            crate::WorkerExit::Exited(1),
            "the path has the new file"
        );
    }

    #[test]
    fn a_writable_program_or_folder_is_refused() {
        let folder = private_folder();
        let path = folder.path().join("worker");
        copy_program("/usr/bin/true", &path);
        assert!(WorkerProgram::open(&path).is_ok());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            WorkerProgram::open(&path),
            Err(ProgramError::Writable { mode: 0o775, .. })
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        match WorkerProgram::open(&path) {
            Err(ProgramError::Writable {
                path: refused,
                mode,
            }) => {
                assert_eq!(mode, 0o775);
                assert_eq!(refused, folder.path().canonicalize().unwrap());
            }
            other => panic!("expected the folder to be refused, got {other:?}"),
        }
    }

    #[test]
    fn a_link_is_checked_where_it_leads() {
        let folder = private_folder();
        let real = folder.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o775)).unwrap();
        let target = real.join("worker");
        copy_program("/usr/bin/true", &target);
        let link = folder.path().join("worker");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            WorkerProgram::open(&link),
            Err(ProgramError::Writable { mode: 0o775, .. })
        ));
    }
}
