//! The worker's program: who may change it, and whether it is still the same file.
//!
//! macOS cannot start a program from a descriptor. So the file is opened and checked once, and
//! before and after every start the path must still lead to it (`spawn`). Whoever can swap it in
//! between is the user or an administrator, who could do anything to the main process too.
//!
//! The file, and every folder from the root down to it, must belong to root or the user, and
//! nobody else may write there. One group may, besides Linux's rule: `wheel` and `admin`, because
//! `/Applications` belongs to root and the group `admin` may write to it. Administrators can
//! become root anyway. Access lists are read by `asya_connect_fs::check_program`, the one rule for
//! every program that Asya Connect starts; what is checked here besides says which owner and which
//! mode it was.

use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use asya_connect_fs::FsError;
use rustix::fs::{FileType, Mode, OFlags, Stat};

use super::lock::real_path;
use crate::ProgramError;

/// The groups of root and of the administrators.
const ADMINISTRATORS: [u32; 2] = [0, 80];

/// The worker's program, opened once and checked. Cloning shares the descriptor.
#[derive(Debug, Clone)]
pub struct WorkerProgram {
    path: PathBuf,
    /// Without links; this is what is started.
    real: PathBuf,
    file: Arc<OwnedFd>,
}

impl WorkerProgram {
    /// Opens and checks the program at `path`, an absolute path. Blocks for a few questions to the
    /// file system.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ProgramError> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(ProgramError::RelativePath);
        }
        // Without waiting, should a pipe be there.
        let file = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| examine("opening the worker program")(errno.into()))?;
        let stat = rustix::fs::fstat(&file)
            .map_err(|errno| examine("examining the worker program")(errno.into()))?;
        let real = real_path(&file).map_err(examine("finding where the worker program is"))?;
        let user = rustix::process::geteuid().as_raw();
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(ProgramError::NotARegularFile);
        }
        check(&real, &Rights::of(&stat), user)?;
        for folder in real.ancestors().skip(1) {
            let stat = rustix::fs::stat(folder)
                .map_err(|errno| examine("examining a folder")(errno.into()))?;
            check(folder, &Rights::of(&stat), user)?;
        }
        check_lists(&real)?;
        Ok(Self {
            path: path.to_path_buf(),
            real,
            file: Arc::new(file),
        })
    }

    /// The path the program was opened by; it is the workers' `argv[0]`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path without links.
    pub(crate) fn real(&self) -> &Path {
        &self.real
    }

    /// Whether the path still leads to the file that was opened.
    pub(crate) fn unchanged(&self) -> io::Result<bool> {
        let opened = rustix::fs::fstat(&self.file)?;
        match rustix::fs::lstat(&self.real) {
            Ok(there) => Ok(there.st_dev == opened.st_dev && there.st_ino == opened.st_ino),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(errno) => Err(errno.into()),
        }
    }
}

/// Who owns something and who may write it.
#[derive(Debug, Clone, Copy)]
struct Rights {
    owner: u32,
    group: u32,
    mode: u32,
}

impl Rights {
    fn of(stat: &Stat) -> Self {
        Self {
            owner: stat.st_uid,
            group: stat.st_gid,
            mode: u32::from(stat.st_mode) & 0o7777,
        }
    }
}

/// The rule for one file or folder (see above).
fn check(path: &Path, rights: &Rights, user: u32) -> Result<(), ProgramError> {
    if rights.owner != 0 && rights.owner != user {
        return Err(ProgramError::Owner {
            path: path.to_path_buf(),
            owner: rights.owner,
        });
    }
    let by_others = rights.mode & 0o002 != 0;
    let by_group = rights.mode & 0o020 != 0 && !ADMINISTRATORS.contains(&rights.group);
    if by_others || by_group {
        return Err(ProgramError::Writable {
            path: path.to_path_buf(),
            mode: rights.mode,
        });
    }
    Ok(())
}

/// The rule of `crates/fs`, which reads the access lists as well. Whether the path still leads to the
/// file that was opened is asked before and after every start ([`WorkerProgram::unchanged`]).
fn check_lists(real: &Path) -> Result<(), ProgramError> {
    match asya_connect_fs::check_program(real) {
        Ok(_) => Ok(()),
        Err(FsError::Unsafe(found)) => Err(ProgramError::Unsafe {
            path: found.path,
            why: found.why.to_string(),
        }),
        Err(error) => Err(examine("examining the worker program")(error.into())),
    }
}

fn examine(what: &'static str) -> impl Fn(io::Error) -> ProgramError {
    move |source| ProgramError::Examine { what, source }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: u32 = 501;
    /// The group of ordinary users.
    const STAFF: u32 = 20;

    fn rule(owner: u32, group: u32, mode: u32) -> Result<(), ProgramError> {
        check(Path::new("/x"), &Rights { owner, group, mode }, USER)
    }

    #[test]
    fn only_root_the_user_and_administrators_may_write() {
        assert!(rule(0, 0, 0o755).is_ok());
        assert!(rule(USER, STAFF, 0o755).is_ok());
        // `/Applications`.
        assert!(rule(0, 80, 0o775).is_ok());
        assert!(matches!(
            rule(USER, STAFF, 0o775),
            Err(ProgramError::Writable { .. })
        ));
        assert!(matches!(
            rule(0, 80, 0o777),
            Err(ProgramError::Writable { .. })
        ));
        assert!(matches!(
            rule(502, STAFF, 0o755),
            Err(ProgramError::Owner { owner: 502, .. })
        ));
    }

    /// The modes look right; only the list lets everybody in.
    #[test]
    fn an_access_list_that_lets_others_in_is_refused() {
        let home = std::env::var_os("HOME").unwrap();
        let dir = tempfile::tempdir_in(home).unwrap();
        let program = dir.path().join("worker");
        std::fs::copy("/usr/bin/true", &program).unwrap();
        WorkerProgram::open(&program).unwrap();
        let given = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow write"])
            .arg(&program)
            .status()
            .unwrap();
        assert!(given.success());
        assert!(matches!(
            WorkerProgram::open(&program),
            Err(ProgramError::Unsafe { path, .. }) if path == program.canonicalize().unwrap()
        ));
    }

    #[test]
    fn the_systems_own_program_is_accepted_and_others_are_not() {
        let program = WorkerProgram::open("/usr/bin/true").unwrap();
        assert_eq!(program.path(), Path::new("/usr/bin/true"));
        assert!(program.unchanged().unwrap());
        assert!(matches!(
            WorkerProgram::open("usr/bin/true"),
            Err(ProgramError::RelativePath)
        ));
        assert!(matches!(
            WorkerProgram::open("/usr/bin"),
            Err(ProgramError::NotARegularFile)
        ));
        assert!(matches!(
            WorkerProgram::open("/nonexistent/worker"),
            Err(ProgramError::Examine { .. })
        ));
    }
}
