//! Trying what the lock must refuse, before the worker says that it is locked in.
//!
//! Each thing is first seen to work, where that can be seen without doing harm, and must then fail
//! with `EPERM`, which is how the lock refuses. Another error proves nothing (a closed port, a
//! missing file), so it is an error here as well.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketType};

use super::error::Error;
use crate::{GrantedFolder, MacosFacts};

/// Everybody can read this file, and every Mac has it.
const SYSTEM_FILE: &str = "/private/etc/passwd";
/// Where the users' folders are.
const HOMES: &str = "/Users";
/// Every Mac has this program. It does nothing.
const PROGRAM: &str = "/usr/bin/true";
/// The port "discard", where nothing listens. Without the lock this is `ECONNREFUSED`.
const CLOSED_PORT: u16 = 9;

/// What is tried, as it was found before the lock.
#[derive(Debug)]
pub(crate) struct Witnesses {
    /// The user's home, if there is one to try.
    home: Option<PathBuf>,
}

impl Witnesses {
    /// Looks at what will be tried, before the lock.
    pub(crate) fn look(folders: &[GrantedFolder]) -> Result<Self, Error> {
        if let Some(wide) = folders
            .iter()
            .find(|folder| Path::new(SYSTEM_FILE).starts_with(&folder.path))
        {
            return Err(Error::FolderTooWide(wide.path.clone()));
        }
        open(Path::new(SYSTEM_FILE)).map_err(|source| Error::OtherFailure {
            what: "opening a file of the system before the lock",
            source,
        })?;
        let home = own_home()
            .filter(|home| !folders.iter().any(|folder| home.starts_with(&folder.path)))
            .filter(|home| open(home).is_ok());
        Ok(Self { home })
    }

    /// Tries everything, after the lock, and says what was refused as it must be: the bits
    /// `TRIED_*` of [`MacosFacts`].
    pub(crate) fn try_again(&self) -> Result<u8, Error> {
        let mut tried = 0;
        refused("opening a file of the system", open(Path::new(SYSTEM_FILE)))?;
        tried |= MacosFacts::TRIED_SYSTEM_FILE;
        if let Some(home) = &self.home {
            refused("opening the user's folder", open(home))?;
            tried |= MacosFacts::TRIED_HOME;
        }
        refused("connecting to this computer", connect())?;
        tried |= MacosFacts::TRIED_CONNECTION;
        refused(
            "starting a program",
            Command::new(PROGRAM).env_clear().status(),
        )?;
        tried |= MacosFacts::TRIED_PROGRAM;
        Ok(tried)
    }
}

/// Only the lock's own refusal counts.
fn refused<T>(what: &'static str, outcome: io::Result<T>) -> Result<(), Error> {
    match outcome {
        Ok(_) => Err(Error::NotRefused(what)),
        Err(error) if error.raw_os_error() == Some(Errno::PERM.raw_os_error()) => Ok(()),
        Err(source) => Err(Error::OtherFailure { what, source }),
    }
}

/// Opens a file or a folder for reading and closes it again.
fn open(path: &Path) -> io::Result<()> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    Ok(())
}

/// The lock may refuse the socket or the connection; either does.
fn connect() -> io::Result<()> {
    let socket = rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None)?;
    rustix::net::connect(
        &socket,
        &SocketAddrV4::new(Ipv4Addr::LOCALHOST, CLOSED_PORT),
    )?;
    Ok(())
}

/// The folder in `/Users` that belongs to this user. The worker has no environment to read it from,
/// and asking the directory service (`getpwuid`) would leave a connection to it open, which the
/// lock would not close.
fn own_home() -> Option<PathBuf> {
    let user = rustix::process::geteuid().as_raw();
    std::fs::read_dir(HOMES)
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .metadata()
                .is_ok_and(|entry| entry.is_dir() && entry.uid() == user)
        })
        .map(|entry| entry.path())
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DirAccess;

    #[test]
    fn only_the_locks_own_error_is_a_refusal() {
        let failed = |errno: Errno| -> io::Result<()> { Err(errno.into()) };
        assert!(refused("x", failed(Errno::PERM)).is_ok());
        assert!(matches!(refused("x", Ok(())), Err(Error::NotRefused("x"))));
        for other in [Errno::CONNREFUSED, Errno::NOENT, Errno::ACCESS] {
            assert!(matches!(
                refused("x", failed(other)),
                Err(Error::OtherFailure { what: "x", .. })
            ));
        }
    }

    /// Without the lock the tries must be an error, each for its own reason.
    #[test]
    fn without_a_lock_nothing_passes_for_one() {
        let witnesses = Witnesses::look(&[]).unwrap();
        assert!(matches!(
            witnesses.try_again(),
            Err(Error::NotRefused("opening a file of the system"))
        ));
        assert_eq!(
            connect().unwrap_err().raw_os_error(),
            Some(Errno::CONNREFUSED.raw_os_error())
        );
    }

    #[test]
    fn a_folder_around_the_systems_files_is_refused() {
        for path in ["/", "/private", "/private/etc"] {
            let folder = GrantedFolder::open(Path::new(path), DirAccess::ReadOnly).unwrap();
            assert!(matches!(
                Witnesses::look(&[folder]),
                Err(Error::FolderTooWide(_))
            ));
        }
    }
}
