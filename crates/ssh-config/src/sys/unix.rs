//! Linux and macOS: the password database, `/etc/ssh`, and the owner and mode of each file.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags};

use super::Computer;
use crate::files::{Access, FileContent, FileData};
use crate::paths::Paths;
use crate::{ConfigError, raw};

/// Where the numbers of services are.
pub(crate) fn services_file() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/services"))
}

/// This computer and its user as `ssh.c` takes them: the name and home folder from the password
/// database entry of the process's user id, never from `$USER`, `$LOGNAME` or `$HOME`.
pub(crate) fn computer() -> Result<Computer, ConfigError> {
    let uid = rustix::process::getuid();
    let entry = raw::lookup(uid.as_raw())?;
    Ok(Computer {
        user: entry.name,
        uid: uid.as_raw(),
        home: entry.home,
        host_name: rustix::system::uname()
            .nodename()
            .to_string_lossy()
            .into_owned(),
        // OpenSSH's own `glob(3)` does not follow `$HOME` in a set-user-id program.
        follows_home: uid == rustix::process::geteuid(),
        paths: Paths::Unix,
    })
}

/// The names in a folder, without `.` and `..`, until `each` says to stop; `None` when it cannot be
/// listed.
#[allow(
    clippy::unnecessary_wraps,
    reason = "on Windows a link in the way of the system's own folder is an error"
)]
pub(crate) fn list(
    path: &Path,
    each: &mut dyn FnMut(OsString) -> ControlFlow<()>,
) -> Result<Option<()>, ConfigError> {
    Ok(super::list_by_path(path, each))
}

/// Whether anything is at `path`, a link that leads nowhere too.
pub(crate) fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Reads a file within `max` bytes: opened without blocking (a FIFO or a device is never
/// waited for), checked on the descriptor, read from it. The descriptor stays non-blocking
/// while it is read: a file system that honours that for a regular file answers `EAGAIN`,
/// which is reported, never waited on.
///
/// Not through `crates/fs`: OpenSSH's rule is about the owner and mode of the very file that is
/// read, in whatever folder it is, and `crates/fs` tells who can change a file only in a folder that
/// is the user's alone.
pub(crate) fn read(path: &Path, max: u64) -> Result<Option<FileData>, ConfigError> {
    let io_error = |source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    };
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(io_error(io::Error::from(errno))),
    };
    let stat = rustix::fs::fstat(&fd).map_err(|errno| io_error(errno.into()))?;
    #[allow(
        clippy::useless_conversion,
        reason = "the mode has 16 bits on macOS and 32 on Linux"
    )]
    let access = Access::OwnerAndMode {
        owner: stat.st_uid,
        mode: u32::from(stat.st_mode),
    };
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => {}
        FileType::Directory => {
            return Ok(Some(FileData {
                content: FileContent::Directory,
                access,
            }));
        }
        _ => return Err(ConfigError::NotAFile(path.to_path_buf())),
    }
    if u64::try_from(stat.st_size).map_or(true, |size| size > max) {
        return Err(ConfigError::TooLarge(path.to_path_buf()));
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > max) {
        return Err(ConfigError::TooLarge(path.to_path_buf()));
    }
    Ok(Some(FileData {
        content: FileContent::Text(bytes),
        access,
    }))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use super::*;

    #[test]
    fn special_files_are_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        // By its program: `rustix` has no call for it on macOS.
        let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(made.success());
        for special in [fifo.as_path(), Path::new("/dev/zero")] {
            assert!(matches!(read(special, 100), Err(ConfigError::NotAFile(_))));
        }
    }

    #[test]
    fn the_owner_and_mode_are_those_of_the_file_that_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        std::fs::write(&file, "Port 2\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let uid = rustix::process::getuid().as_raw();
        // Through a link, as `fopen` does: what counts is the file it leads to.
        for path in [&file, &link] {
            let data = read(path, 100).unwrap().unwrap();
            assert_eq!(data.content, FileContent::Text(b"Port 2\n".to_vec()));
            let Access::OwnerAndMode { owner, mode } = data.access else {
                panic!("{:?}", data.access);
            };
            assert_eq!((owner, mode & 0o777), (uid, 0o640));
            assert!(data.access.is_allowed(uid) && !data.access.is_allowed(uid + 1));
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o660)).unwrap();
        let data = read(&file, 100).unwrap().unwrap();
        assert!(!data.access.is_allowed(uid));
    }

    #[test]
    fn this_computer_is_known() {
        let computer = computer().unwrap();
        assert_eq!(computer.uid, rustix::process::getuid().as_raw());
        assert!(!computer.host_name.is_empty() && computer.home.is_absolute());
        assert_eq!(
            computer.paths.system_file("ssh_config").unwrap(),
            "/etc/ssh/ssh_config"
        );
    }
}
