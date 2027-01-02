//! macOS: who has the lock on `running.lock`, in our own folder, is the instance; later starts reach
//! it through `instance.sock` beside it.
//!
//! The lock decides and not the socket: it goes with the process, however that ends, and a socket
//! file left behind says nothing. The folder is the user's alone ([`asya_connect_fs::Folder::claim`]),
//! the socket too, and both ends ask the system who the other is. Another program of the user can
//! take the lock or the socket's name all the same; that is outside the threat model (ARCHITECTURE
//! 10.4).
//!
//! So whoever has the lock counts as Asya Connect, also when it cannot be reached, and no second one
//! starts beside it: two would write to the same vault. Nor does one start when the lock or the socket
//! cannot be made, as then nobody can tell.

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asya_connect_fs::{FileName, Folder, FsError, LockFile};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use super::direct::{Listener, Place, Service, settle};
use super::{
    Accepting, ActivationRequest, Claim, ClaimOptions, InstanceError, Primary, REQUEST_QUEUE_LEN,
};
use crate::context::Context;

pub(super) const MAY_RUN_ALONE: bool = false;

pub(super) type Server = Service;

/// See [`super::claim`].
pub(super) async fn claim(
    context: &Context,
    request: &ActivationRequest,
    options: &ClaimOptions,
) -> Result<Claim, InstanceError> {
    let place = InFolder {
        folder: Arc::clone(&context.folder),
        lock: name(&format!("running{}.lock", context.suffix))?,
        socket: name(&format!("instance{}.sock", context.suffix))?,
    };
    let Some(socket) = settle(&place, request, options.forward_timeout).await? else {
        return Ok(Claim::Forwarded);
    };
    let (sender, events) = mpsc::channel(REQUEST_QUEUE_LEN);
    let accepting: Accepting = Arc::new(Mutex::new(Some(sender.clone())));
    Ok(Claim::Primary(Primary {
        server: Some(Service::start(socket, Arc::clone(&accepting), sender)),
        accepting,
        events,
    }))
}

fn name(name: &str) -> Result<FileName, InstanceError> {
    FileName::new(name).map_err(InstanceError::system)
}

#[derive(Debug, Clone)]
struct InFolder {
    folder: Arc<Folder>,
    lock: FileName,
    socket: FileName,
}

impl InFolder {
    fn socket_path(&self) -> PathBuf {
        self.folder.path().join(self.socket.as_os_str())
    }

    /// The lock, if it is to be had.
    fn take_lock(&self) -> Result<Option<LockFile>, InstanceError> {
        let lock = match self.folder.lock(&self.lock) {
            Ok(lock) => lock,
            Err(FsError::HeldHere) => return Err(InstanceError::AlreadyClaimed),
            Err(error) => return Err(InstanceError::system(error)),
        };
        match lock.try_exclusive() {
            Ok(true) => Ok(Some(lock)),
            Ok(false) => Ok(None),
            // Somebody replaced the file at this moment: look again.
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(InstanceError::system(error)),
        }
    }
}

impl Place for InFolder {
    type Mine = Socket;
    type Stream = UnixStream;

    async fn own(&self) -> Result<Option<Socket>, InstanceError> {
        let place = self.clone();
        let Some(lock) = tokio::task::spawn_blocking(move || place.take_lock())
            .await
            .map_err(InstanceError::system)??
        else {
            return Ok(None);
        };
        // Left from an Asya Connect that crashed: its lock is ours now.
        self.folder
            .remove_file(&self.socket)
            .map_err(InstanceError::system)?;
        let path = self.socket_path();
        // Fails when the path is longer than a socket's may be (103 bytes).
        let listener = UnixListener::bind(&path).map_err(InstanceError::system)?;
        let socket = Socket {
            listener,
            place: self.clone(),
            _lock: lock,
        };
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(InstanceError::system)?;
        Ok(Some(socket))
    }

    async fn reach(&self) -> Result<Option<UnixStream>, InstanceError> {
        // Not there yet, or there no more.
        let Ok(stream) = UnixStream::connect(self.socket_path()).await else {
            return Ok(None);
        };
        // Somebody else at a socket in our folder (root can) is told nothing. Who has the lock is the
        // instance all the same.
        Ok(is_the_user(&stream).unwrap_or(false).then_some(stream))
    }

    /// The lock is in our own folder.
    fn never_reached(waited: Duration) -> InstanceError {
        InstanceError::NotResponding { waited }
    }
}

/// Whether the other end is a program of the user (`getpeereid`).
fn is_the_user(stream: &UnixStream) -> io::Result<bool> {
    Ok(stream.peer_cred()?.uid() == rustix::process::geteuid().as_raw())
}

/// The instance's socket, and the lock that makes it the instance's.
#[derive(Debug)]
pub(super) struct Socket {
    listener: UnixListener,
    place: InFolder,
    /// Let go last, after the socket's file is gone.
    _lock: LockFile,
}

impl Drop for Socket {
    fn drop(&mut self) {
        // If it stays, the next instance removes it.
        let _ = self.place.folder.remove_file(&self.place.socket);
    }
}

impl Listener for Socket {
    type Stream = UnixStream;

    async fn accept(&mut self) -> io::Result<UnixStream> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            // Somebody else's is closed without a word.
            if is_the_user(&stream).unwrap_or(false) {
                return Ok(stream);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{InstanceEvent, PlatformData, Request};
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn place() -> Result<(tempfile::TempDir, InFolder), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let folder = Arc::new(Folder::claim(&root.path().join("state"))?);
        let place = InFolder {
            folder,
            lock: name("running.lock")?,
            socket: name("instance.sock")?,
        };
        Ok((root, place))
    }

    fn activate() -> ActivationRequest {
        ActivationRequest {
            request: Request::Activate,
            platform_data: PlatformData::default(),
        }
    }

    /// One process holds a lock file only once, so a second start is played by reaching the first.
    #[tokio::test]
    async fn a_start_reaches_the_one_that_has_the_lock() -> TestResult {
        let (_root, place) = place()?;
        let socket = place.own().await?.ok_or("no lock")?;
        let mode = std::fs::metadata(place.socket_path())?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(matches!(
            place.own().await,
            Err(InstanceError::AlreadyClaimed)
        ));
        let (sender, mut events) = mpsc::channel(1);
        let accepting: Accepting = Arc::new(Mutex::new(Some(sender.clone())));
        let service = Service::start(socket, accepting, sender);

        /// Somebody has the name.
        struct Later(InFolder);
        impl Place for Later {
            type Mine = ();
            type Stream = UnixStream;
            async fn own(&self) -> Result<Option<()>, InstanceError> {
                Ok(None)
            }
            async fn reach(&self) -> Result<Option<UnixStream>, InstanceError> {
                self.0.reach().await
            }
            fn never_reached(waited: Duration) -> InstanceError {
                InFolder::never_reached(waited)
            }
        }
        let later = Later(place.clone());
        let limit = Duration::from_secs(5);
        assert!(settle(&later, &activate(), limit).await?.is_none());
        assert_eq!(
            events.recv().await,
            Some(InstanceEvent::Request(activate()))
        );
        service.release().await?;
        assert!(!place.socket_path().exists());

        // It has the lock and no socket: it hangs, and no second one starts beside it.
        let limit = Duration::from_millis(300);
        let hanging = settle(&later, &activate(), limit).await;
        assert!(matches!(hanging, Err(InstanceError::NotResponding { .. })));
        for error in [
            InstanceError::NotResponding { waited: limit },
            InstanceError::NameHeldByOther,
            InstanceError::system("no lock"),
        ] {
            assert!(!error.may_run_alone(), "{error}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_socket_left_behind_is_in_nobodys_way() -> TestResult {
        let (_root, place) = place()?;
        drop(std::os::unix::net::UnixListener::bind(place.socket_path())?);
        assert!(place.socket_path().exists());
        assert!(place.own().await?.is_some());
        Ok(())
    }
}
