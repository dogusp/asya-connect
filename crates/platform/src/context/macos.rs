//! macOS: the folder for the lock and the socket of a single instance.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use asya_connect_fs::Folder;

use super::Cause;

#[derive(Debug, Clone)]
pub(crate) struct Context {
    /// A folder that only the user can read or write.
    pub(crate) folder: Arc<Folder>,
    /// What a separate run has behind every name, a hyphen first; empty for the user's own.
    pub(crate) suffix: Arc<str>,
}

impl Context {
    pub(super) async fn open(state: &Path, name: Option<&str>) -> Result<Self, Cause> {
        let state = PathBuf::from(state);
        let folder = tokio::task::spawn_blocking(move || Folder::claim(&state)).await??;
        Ok(Self {
            folder: Arc::new(folder),
            suffix: name
                .map_or_else(String::new, |name| format!("-{name}"))
                .into(),
        })
    }
}
