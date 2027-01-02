//! Linux and macOS: the worker opens the files of its folders itself, and nobody asks.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use super::{FolderError, Line, SharedFolder};

pub(super) async fn open(
    _folders: Vec<SharedFolder>,
    _over: Arc<AtomicBool>,
) -> Result<Option<Line>, FolderError> {
    Ok(None)
}
