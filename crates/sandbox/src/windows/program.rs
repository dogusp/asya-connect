//! The programs Asya Connect starts, the worker's and the one that is not confined: who may change them,
//! and that nobody does while they are in use. Each has a type of its own, [`WorkerProgram`] and
//! [`UnconfinedProgram`], so that neither can be started in the other's way.
//!
//! The file is opened once, and stays open, in a way that lets nobody write, rename or delete it;
//! nor can a folder above it be renamed while something in it is open. Then the file and every
//! folder down to it are checked: each must belong to the user, the administrators or the system,
//! and nobody else may change it. OpenSSH for Windows has the same rule for its own files.
//!
//! What "change" means differs. In the program's own folder nobody else may make anything,
//! because Windows looks for libraries beside a program. In the folders above it that is harmless,
//! and `C:\` allows every user to make folders; what counts there is who could remove or rename
//! the way down, or give themselves the right to.
//!
//! A process can only be started by a path, and a path begins with a drive letter, which each logon
//! can give another meaning. So what a process was started from is compared with the open file
//! before it runs ([`WorkerProgram::w1_runs_in`]).

use std::fs::OpenOptions;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, BorrowedHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::{Arc, Mutex, PoisonError};

use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_DATA, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use super::made::Made;
use super::parts::Parts;
use super::raw::{self, Access, Asked};
use crate::{ProgramError, SpawnError};

/// Whoever can do everything anyway: the system, the administrators, and the installer of Windows
/// itself, which owns its files.
const SYSTEM: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];
/// Stands for the owner, who is checked as such.
const OWNER: &str = "S-1-3-4";

/// Whoever has one of these can do the rest as well.
const TAKE_OVER: u32 = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

/// The place of a file or folder on the way to the program, which says what nobody else may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Program,
    ItsFolder,
    Above,
}

impl Place {
    fn forbidden(self) -> u32 {
        TAKE_OVER
            | match self {
                Self::Program => FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE,
                Self::ItsFolder => {
                    FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD | GENERIC_WRITE
                }
                Self::Above => FILE_DELETE_CHILD,
            }
    }
}

/// A program that was opened once and checked.
#[derive(Debug)]
struct Checked {
    path: PathBuf,
    /// Without links; this is what is started.
    real: PathBuf,
    /// The file that was checked. That it is open keeps it as it is.
    file: OwnedHandle,
}

impl Checked {
    fn open(path: &Path) -> Result<Self, ProgramError> {
        if !path.is_absolute() {
            return Err(ProgramError::RelativePath);
        }
        let file = OpenOptions::new()
            .access_mode(GENERIC_READ)
            .share_mode(FILE_SHARE_READ)
            // So that a folder can be opened too, and be refused for what it is.
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .map_err(examine("opening the program"))?;
        if !file
            .metadata()
            .map_err(examine("examining the program"))?
            .is_file()
        {
            return Err(ProgramError::NotARegularFile);
        }
        let file = OwnedHandle::from(file);
        let real = raw::final_path(&file)
            .and_then(startable)
            .map_err(examine("finding where the program is"))?;
        let user = raw::user(Asked::Own)
            .and_then(|user| user.text())
            .map_err(examine("finding out who the user is"))?;
        check(&real, Place::Program, &file, &user)?;
        for (number, folder) in real.ancestors().skip(1).enumerate() {
            let place = if number == 0 {
                Place::ItsFolder
            } else {
                Place::Above
            };
            let opened = OpenOptions::new()
                .access_mode(READ_CONTROL)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(folder)
                .map_err(examine("opening a folder"))?;
            check(folder, place, &opened.into(), &user)?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            real,
            file,
        })
    }
}

/// The worker's program, opened once and checked. Cloning shares it, and what is made once for
/// all its workers. Only [`WorkerCommand`](crate::WorkerCommand) starts it, in its lock.
#[derive(Debug, Clone)]
pub struct WorkerProgram(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    checked: Checked,
    /// Made by the first worker's start.
    made: Mutex<Option<Arc<Made>>>,
}

impl WorkerProgram {
    /// Opens and checks the program at `path`, an absolute path. Blocks for a few questions to the
    /// file system.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ProgramError> {
        Ok(Self(Arc::new(Inner {
            checked: Checked::open(path.as_ref())?,
            made: Mutex::new(None),
        })))
    }

    /// The path the program was opened by; it is the workers' `argv[0]`.
    pub fn path(&self) -> &Path {
        &self.0.checked.path
    }

    /// See [`w1_runs`].
    pub(crate) fn w1_runs_in(&self, process: &OwnedHandle) -> Result<(), SpawnError> {
        w1_runs(process.as_handle(), &self.0.checked.file)
    }

    /// The container and the tokens for a lock with these parts. The whole lock's are made once;
    /// if that fails, the next start tries again.
    pub(crate) fn made(&self, parts: Parts) -> Result<Arc<Made>, SpawnError> {
        let Checked { real, file, .. } = &self.0.checked;
        if !parts.whole() {
            return Made::new(real, file, parts).map(Arc::new);
        }
        // What another thread left half done is not in there.
        let mut made = self.0.made.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(made) = &*made {
            return Ok(Arc::clone(made));
        }
        let new = Arc::new(Made::new(real, file, parts)?);
        *made = Some(Arc::clone(&new));
        Ok(new)
    }
}

/// A program of Asya Connect that runs **without any lock**, with everything the user may do: the one
/// that shows file dialogs. Opened once and checked as the worker's is. Cloning shares it.
///
/// **Nothing that a server sent and no credential may reach it**, neither on its channel nor on its
/// command line or in its environment: nothing keeps it from files, network and other programs, and it
/// loads other makers' code. What gets either is a worker, and a [`WorkerProgram`] has no path to start
/// it by. Who starts this one tells it only what the user is doing in our own window.
#[derive(Debug, Clone)]
pub struct UnconfinedProgram(Arc<Checked>);

impl UnconfinedProgram {
    /// Opens and checks the program at `path`, an absolute path, by the rules for the worker's. Blocks for
    /// a few questions to the file system.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ProgramError> {
        Checked::open(path.as_ref()).map(Arc::new).map(Self)
    }

    /// The path the program was opened by.
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// The path a process is started by: resolved, without links. Start it suspended, and ask
    /// [`runs_in`](Self::runs_in) before it runs.
    pub fn start_path(&self) -> &Path {
        &self.0.real
    }

    /// That `process` was started from the file that was checked. Ask before its first instruction: what
    /// it inherited, its end of the channel, it has already, but it cannot use it yet. End it if this is
    /// an error, and send nothing before.
    pub fn runs_in(&self, process: BorrowedHandle<'_>) -> Result<(), SpawnError> {
        w1_runs(process, &self.0.file)
    }
}

/// That a process was started from this file, and not from another that its path led to. Ask before
/// its first instruction. It has what it inherited by then, its end of the channel, and could use it as
/// soon as it ran.
///
/// Both names come from the kernel and hold no drive letter. They are compared as they are: the
/// process was started by the file's own name, written as the file system writes it, so two
/// spellings of one file do not come up; if they did, no worker would start. Nobody can give the
/// name to another file, as the checked one is open.
///
/// **Rests on W1**: that the two calls give one file the same name, and that another program of the
/// user can redirect `C:` for our start at all.
pub(crate) fn w1_runs(process: BorrowedHandle<'_>, file: &OwnedHandle) -> Result<(), SpawnError> {
    let prepare = |what| move |source| SpawnError::Prepare { what, source };
    let started = raw::image(process).map_err(prepare("finding out what was started"))?;
    let checked = raw::native_path(file).map_err(prepare("finding where the program is"))?;
    if started.as_os_str() == checked.as_os_str() {
        Ok(())
    } else {
        Err(SpawnError::ProgramChanged)
    }
}

/// From `\\?\C:\...` to `C:\...`, which every part of Windows understands. Only if it means the
/// same: not for a long path, nor for names that Windows would read differently. A program on
/// another computer is refused: a worker may load nothing from there.
fn startable(real: PathBuf) -> io::Result<PathBuf> {
    /// `MAX_PATH`, with the end mark.
    const LONGEST: usize = 260;
    let mut parts = real.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(io::Error::other("the path has no disk"));
    };
    let Prefix::VerbatimDisk(disk) = prefix.kind() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the program is not on a disk of this computer",
        ));
    };
    let same = parts.clone().all(|part| match part {
        Component::Normal(name) => name
            .encode_wide()
            .last()
            .is_some_and(|last| last != u16::from(b'.') && last != u16::from(b' ')),
        _ => true,
    });
    let mut short = PathBuf::from(format!("{}:", char::from(disk)));
    short.push(parts.as_path());
    if same && short.as_os_str().encode_wide().count() < LONGEST {
        Ok(short)
    } else {
        Ok(real)
    }
}

/// Reads who may change something, and applies the rule.
fn check(path: &Path, place: Place, file: &OwnedHandle, user: &str) -> Result<(), ProgramError> {
    let (owner, access) =
        raw::access_of(file).map_err(examine("reading who may change the program"))?;
    match outsider(&owner, &access, place, user) {
        None => Ok(()),
        Some(who) => Err(ProgramError::Rights {
            path: path.to_path_buf(),
            who,
        }),
    }
}

/// Somebody who could change it and must not, if there is one.
fn outsider(owner: &str, access: &Access, place: Place, user: &str) -> Option<String> {
    let trusted = |who: &str| who == user || SYSTEM.contains(&who);
    if !trusted(owner) {
        return Some(owner.to_owned());
    }
    let grants = match access {
        Access::Everybody => return Some("everybody (it has no access list)".to_owned()),
        Access::Listed(grants) => grants,
    };
    grants
        .iter()
        .filter(|grant| grant.rights & place.forbidden() != 0)
        .find_map(|grant| match &grant.who {
            None => Some("somebody (an entry of an unknown kind)".to_owned()),
            Some(who) if trusted(who) || who == OWNER => None,
            Some(who) => Some(who.clone()),
        })
}

fn examine(what: &'static str) -> impl Fn(io::Error) -> ProgramError {
    move |source| ProgramError::Examine { what, source }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LockPart, WorkerCommand};
    use raw::Grant;

    const USER: &str = "S-1-5-21-1-2-3-1001";
    const EVERYONE: &str = "S-1-1-0";
    const READ: u32 = 0x0012_00A9;

    fn rule(owner: &str, place: Place, grants: &[(&str, u32)]) -> Option<String> {
        let grants = grants
            .iter()
            .map(|(who, rights)| Grant {
                who: Some((*who).to_owned()),
                rights: *rights,
            })
            .collect();
        outsider(owner, &Access::Listed(grants), place, USER)
    }

    #[test]
    fn only_the_user_and_the_system_may_change_it() {
        let all = u32::MAX;
        for owner in [USER, SYSTEM[0], SYSTEM[1], SYSTEM[2]] {
            let grants = [
                (USER, all),
                (SYSTEM[0], all),
                (SYSTEM[1], all),
                (SYSTEM[2], all),
                (OWNER, all),
                (EVERYONE, READ),
            ];
            for place in [Place::Program, Place::ItsFolder, Place::Above] {
                assert_eq!(rule(owner, place, &grants), None);
            }
        }
        assert_eq!(
            rule("S-1-5-21-9", Place::Above, &[]),
            Some("S-1-5-21-9".to_owned())
        );
    }

    #[test]
    fn each_right_that_changes_it_counts() {
        let refused = |place, right| {
            rule(USER, place, &[(EVERYONE, READ | right)]) == Some(EVERYONE.to_owned())
        };
        for right in [DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL] {
            for place in [Place::Program, Place::ItsFolder, Place::Above] {
                assert!(refused(place, right), "{place:?} {right:#x}");
            }
        }
        for right in [FILE_WRITE_DATA, FILE_APPEND_DATA, GENERIC_WRITE] {
            assert!(refused(Place::Program, right));
            // The same bits mean "make a file" and "make a folder" here.
            assert!(refused(Place::ItsFolder, right));
            // As in `C:\`.
            assert!(!refused(Place::Above, right));
        }
        assert!(refused(Place::ItsFolder, FILE_DELETE_CHILD));
        assert!(refused(Place::Above, FILE_DELETE_CHILD));
    }

    #[test]
    fn what_cannot_be_read_counts_as_open() {
        assert!(outsider(USER, &Access::Everybody, Place::Above, USER).is_some());
        let unknown = Access::Listed(vec![Grant {
            who: None,
            rights: u32::MAX,
        }]);
        assert!(outsider(USER, &unknown, Place::Above, USER).is_some());
    }

    #[test]
    fn a_path_is_shortened_only_if_it_stays_the_same() {
        let short = |path: &str| startable(PathBuf::from(path)).unwrap();
        assert_eq!(
            short(r"\\?\C:\Program Files\a.exe").as_os_str(),
            r"C:\Program Files\a.exe"
        );
        for same in [r"\\?\C:\dot.\a.exe", r"\\?\C:\space \a.exe"] {
            assert_eq!(short(same).as_os_str(), same);
        }
        let long = format!(r"\\?\C:\{}\a.exe", "x".repeat(300));
        assert_eq!(short(&long).as_os_str(), long.as_str());
        assert!(startable(PathBuf::from(r"\\?\UNC\server\share\a.exe")).is_err());
    }

    #[test]
    fn the_systems_own_program_is_accepted_and_others_are_not() {
        let system = raw::system_folder().unwrap();
        let path = system.join("whoami.exe");
        let program = WorkerProgram::open(&path).unwrap();
        assert_eq!(program.path(), path);
        assert!(matches!(
            WorkerProgram::open("whoami.exe"),
            Err(ProgramError::RelativePath)
        ));
        assert!(matches!(
            WorkerProgram::open(&system),
            Err(ProgramError::NotARegularFile)
        ));
        assert!(matches!(
            WorkerProgram::open(system.join("no such worker.exe")),
            Err(ProgramError::Examine { .. })
        ));
    }

    fn open(path: &Path) -> OwnedHandle {
        std::fs::File::open(path).unwrap().into()
    }

    /// A program of the system by its own name, as [`WorkerProgram::open`] finds it: the system's
    /// folder is given in another spelling than the file system's.
    fn of_the_system(name: &str) -> PathBuf {
        let file = open(&raw::system_folder().unwrap().join(name));
        raw::final_path(&file).and_then(startable).unwrap()
    }

    /// Started, and not running yet.
    fn suspended(path: &Path) -> std::process::Child {
        use std::os::windows::process::CommandExt;
        std::process::Command::new(path)
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED)
            .spawn()
            .unwrap()
    }

    /// A copy has the same bytes and is another file.
    #[test]
    fn a_process_is_told_from_one_of_another_file() {
        let original = of_the_system("whoami.exe");
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("whoami.exe");
        std::fs::copy(&original, &copy).unwrap();
        let mut child = suspended(&original);
        let same = w1_runs(child.as_handle(), &open(&original));
        let other = w1_runs(child.as_handle(), &open(&copy));
        child.kill().unwrap();
        child.wait().unwrap();
        same.unwrap();
        assert!(
            matches!(other, Err(SpawnError::ProgramChanged)),
            "{other:?}"
        );
    }

    /// The path leads to one file, and another one was checked.
    fn checked_as_another() -> Checked {
        Checked {
            path: of_the_system("whoami.exe"),
            real: of_the_system("whoami.exe"),
            file: open(&of_the_system("hostname.exe")),
        }
    }

    /// The other type has the same checks, and finds out the same about what it started.
    #[test]
    fn an_unconfined_program_is_checked_like_a_workers() {
        let system = raw::system_folder().unwrap();
        let path = system.join("whoami.exe");
        let program = UnconfinedProgram::open(&path).unwrap();
        assert_eq!(program.path(), path);
        assert_eq!(program.start_path(), of_the_system("whoami.exe"));
        assert!(matches!(
            UnconfinedProgram::open("whoami.exe"),
            Err(ProgramError::RelativePath)
        ));
        assert!(matches!(
            UnconfinedProgram::open(&system),
            Err(ProgramError::NotARegularFile)
        ));

        let mut child = suspended(program.start_path());
        let same = program.runs_in(child.as_handle());
        let other = UnconfinedProgram(Arc::new(checked_as_another())).runs_in(child.as_handle());
        child.kill().unwrap();
        child.wait().unwrap();
        same.unwrap();
        assert!(
            matches!(other, Err(SpawnError::ProgramChanged)),
            "{other:?}"
        );
    }

    /// What a redirected drive does, without redirecting one: the path that is started leads to
    /// another file than the one that was checked. Once it is found with the process that the start
    /// token is taken from, and, where a test leaves the tokens out, with the worker itself.
    #[test]
    fn a_path_that_leads_elsewhere_starts_no_worker() {
        let program = WorkerProgram(Arc::new(Inner {
            checked: checked_as_another(),
            made: Mutex::new(None),
        }));
        for without in [None, Some(LockPart::Token)] {
            let mut command =
                WorkerCommand::new(&program).channel(open(&of_the_system("ntdll.dll")));
            command.without = without;
            let started = command.spawn();
            assert!(
                matches!(started, Err(SpawnError::ProgramChanged)),
                "{without:?}: {started:?}"
            );
        }
    }

    #[test]
    fn nobody_can_replace_a_program_in_use() {
        in_use(|path| WorkerProgram::open(path).unwrap());
        in_use(|path| UnconfinedProgram::open(path).unwrap());
    }

    fn in_use<P>(open: impl FnOnce(&Path) -> P) {
        let dir = tempfile::tempdir().unwrap();
        let inside = dir.path().join("inside");
        std::fs::create_dir(&inside).unwrap();
        let path = inside.join("program.exe");
        std::fs::write(&path, b"made up").unwrap();
        let program = open(&path);
        assert!(std::fs::write(&path, b"another").is_err());
        assert!(std::fs::rename(&path, inside.join("old.exe")).is_err());
        assert!(std::fs::remove_file(&path).is_err());
        assert!(std::fs::rename(&inside, dir.path().join("elsewhere")).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"made up");
        drop(program);
        std::fs::remove_file(&path).unwrap();
    }
}
