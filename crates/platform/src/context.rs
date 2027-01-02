//! What the services of this system need to know of this run: who the user is, which session it is,
//! and what connection or folder they share.
//!
//! | | Linux | Windows | macOS |
//! | --- | --- | --- | --- |
//! | holds | the session bus, and where clicks on notifications go | the user's identifier and the number of their session | the folder for the lock and the socket of [`crate::instance`] |
//!
//! It is made once, early, and handed to everything else here.

use std::path::Path;

#[cfg_attr(target_os = "linux", path = "context/linux.rs")]
#[cfg_attr(target_os = "macos", path = "context/macos.rs")]
#[cfg_attr(windows, path = "context/windows.rs")]
mod sys;

pub(crate) use sys::Context;
#[cfg(target_os = "linux")]
pub(crate) use sys::{Clicks, Listening};

/// Any failure of the system, as a source of our own errors. What another program wrote in it is
/// escaped and cut by the type behind it.
pub(crate) type Cause = Box<dyn std::error::Error + Send + Sync>;

/// Why there is no context. Asya Connect still runs: it has no single instance, no credential store
/// and no desktop services then, and says so.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct ContextError(Cause);

/// See the module. Clones share what it holds.
#[derive(Debug, Clone)]
pub struct PlatformContext(pub(crate) Context);

impl PlatformContext {
    /// The context of the user who runs this. `state` is the folder for what this computer remembers
    /// (`asya_connect_fs::Folders::state`); only macOS keeps something in it, a lock and a socket,
    /// and it is made if it is missing.
    ///
    /// # Errors
    ///
    /// [`ContextError`]: no session bus (Linux), or the system did not say who the user is.
    pub async fn of_user(state: &Path) -> Result<Self, ContextError> {
        Context::open(state, None)
            .await
            .map(Self)
            .map_err(ContextError)
    }

    /// As [`of_user`](Self::of_user), for a run that is to leave the user's own Asya Connect alone: on
    /// Windows and macOS it is another instance and keeps its credentials under other names, both
    /// made from `name` (ASCII letters and digits). On Linux both belong to the session bus, and a
    /// run is kept apart by a bus of its own; `name` means nothing there.
    ///
    /// # Errors
    ///
    /// As [`of_user`](Self::of_user); and when `name` has other characters or none.
    pub async fn separate(state: &Path, name: &str) -> Result<Self, ContextError> {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(ContextError("the name of a separate run is not one".into()));
        }
        Context::open(state, Some(name))
            .await
            .map(Self)
            .map_err(ContextError)
    }
}
