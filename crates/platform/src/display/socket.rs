//! Linux and macOS: an X server's socket. Who listens at its other end is asked before a cookie is sent.

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use tokio::net::UnixStream;

use super::xauthority::Server;
use super::{DisplayError, DisplayVariables, Link};

/// Where X servers keep their sockets, on every system that has them.
pub(super) const FOLDER: &str = "/tmp/.X11-unix";
/// Whom a user namespace does not know (`/proc/sys/kernel/overflowuid`): root, seen from a Flatpak.
const HIDDEN: u32 = 65534;

/// The socket of display `number`.
pub(super) fn path(number: u16) -> PathBuf {
    Path::new(FOLDER).join(format!("X{number}"))
}

pub(super) async fn connect(path: &Path) -> Result<Link, DisplayError> {
    let stream = UnixStream::connect(path)
        .await
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => DisplayError::NoServer,
            _ => DisplayError::Io(error),
        })?;
    let peer = stream.peer_cred().map_err(DisplayError::Io)?.uid();
    let user = rustix::process::geteuid().as_raw();
    if !is_trusted(peer, user, || is_private(path, user)) {
        return Err(DisplayError::NotTrusted);
    }
    Ok(Link {
        stream: Box::new(stream),
        server: Server {
            here: true,
            address: None,
        },
    })
}

/// Whether the program of user `peer` may be our user's X server: their own, or root's, as Xorg often is. One
/// whose user is hidden counts only where nobody else could have put the socket.
fn is_trusted(peer: u32, user: u32, is_private: impl FnOnce() -> bool) -> bool {
    peer == user || peer == 0 || (peer == HIDDEN && is_private())
}

/// Whether the socket's folder is the user's own and nobody else may write in it, as the one a Flatpak is given.
/// The folder of the whole computer is root's.
fn is_private(socket: &Path, user: u32) -> bool {
    socket
        .parent()
        .and_then(|folder| std::fs::symlink_metadata(folder).ok())
        .is_some_and(|folder| folder.is_dir() && folder.uid() == user && folder.mode() & 0o022 == 0)
}

/// The file of the user's cookies, as libXau finds it (`AuFileName.c`).
pub(super) fn cookie_file(variables: &DisplayVariables) -> Option<PathBuf> {
    match &variables.xauthority {
        Some(path) if !path.is_empty() => Some(PathBuf::from(path)),
        _ => variables.home.as_ref().map(|home| home.join(".Xauthority")),
    }
}

/// The name of this computer, under which cookies for its displays are kept.
pub(super) fn own_name() -> Option<Vec<u8>> {
    let name = rustix::system::uname().nodename().to_bytes().to_vec();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn only_the_users_and_roots_servers_are_trusted() {
        assert!(is_trusted(1000, 1000, || false));
        assert!(is_trusted(0, 1000, || false));
        assert!(!is_trusted(1001, 1000, || true));
        assert!(!is_trusted(1000, 0, || true));
        // Root from inside a Flatpak, by the folder it is found in.
        assert!(is_trusted(HIDDEN, 1000, || true));
        assert!(!is_trusted(HIDDEN, 1000, || false));
    }

    #[test]
    fn a_folder_others_can_write_in_is_not_private() -> TestResult {
        let folder = tempfile::tempdir()?;
        let socket = folder.path().join("X0");
        let user = rustix::process::geteuid().as_raw();
        for (mode, private) in [
            (0o700, true),
            (0o755, true),
            (0o775, false),
            (0o1777, false),
        ] {
            let permissions = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(folder.path(), permissions)?;
            assert_eq!(is_private(&socket, user), private, "{mode:o}");
            assert!(!is_private(&socket, user.wrapping_add(1)));
        }
        assert!(!is_private(Path::new("/nonexistent/X0"), user));
        Ok(())
    }

    #[test]
    fn the_cookies_are_where_every_x_program_has_them() {
        let home = || Some(PathBuf::from("/home/someone"));
        let find = |xauthority: Option<&str>, home| {
            cookie_file(&DisplayVariables {
                display: None,
                xauthority: xauthority.map(Into::into),
                home,
            })
        };
        let of_home = Some(PathBuf::from("/home/someone/.Xauthority"));
        assert_eq!(
            find(Some("/run/user/1/x"), home()),
            Some(PathBuf::from("/run/user/1/x"))
        );
        assert_eq!(find(None, home()), of_home);
        assert_eq!(find(Some(""), home()), of_home);
        assert_eq!(find(None, None), None);
    }

    #[test]
    fn sockets_are_named_by_their_display() {
        assert_eq!(path(0), Path::new("/tmp/.X11-unix/X0"));
        assert_eq!(path(99), Path::new("/tmp/.X11-unix/X99"));
    }

    #[tokio::test]
    async fn a_socket_without_a_server_is_no_display() -> TestResult {
        let folder = tempfile::tempdir()?;
        let socket = folder.path().join("X0");
        let result = connect(&socket).await;
        assert!(matches!(result, Err(DisplayError::NoServer)));
        // One that was left behind.
        drop(std::os::unix::net::UnixListener::bind(&socket)?);
        let result = connect(&socket).await;
        assert!(matches!(result, Err(DisplayError::NoServer)));
        Ok(())
    }
}
