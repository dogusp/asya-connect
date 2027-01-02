//! The folders a session may use (docs/PORT.md 3.3).
//!
//! - **Linux and macOS** (`folder/unix.rs`): the worker's lock lets it into the folder, and it opens the
//!   files itself. There is nothing to answer, and `asya_connect_ipc` refuses a request as a broken
//!   protocol.
//! - **Windows** (`folder/windows.rs`): the lock can let it into no folder, so the worker asks
//!   ([`FolderRequest`]), and this process opens the files and hands over handles whose rights are
//!   fixed when they are made.
//!
//! [`SessionFolders`] is the same on both, so its caller needs no `cfg`.
//!
//! **Every request may come from a worker that was taken over.** What does not depend on the system is
//! in files of its own, tested on every system:
//!
//! - `check`: which names, and what a read-only folder allows. Nothing is opened before it agreed;
//! - `clerk`: one request after the other, at most
//!   [`MAX_FOLDER_FILES`](asya_connect_ipc::MAX_FOLDER_FILES) files open, which files the
//!   worker let go of, where a listing goes on;
//! - `listing`: what Windows says of the entries of a folder, read as bytes.
//!
//! **A session waits for its own disk only.** All of its requests are answered on one thread of its own,
//! in the order they came. A share that does not answer holds up that session's other requests, and
//! neither the runtime nor another session.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;

use asya_connect_ipc::{
    FolderAnswer, FolderProblem, FolderRequest, FolderResult, MAX_FOLDER_REQUESTS, OwnedRaw,
};
use tokio::sync::mpsc::UnboundedReceiver;

#[cfg(any(windows, test, all(feature = "fuzzing", target_os = "linux")))]
pub(crate) mod check;
#[cfg(any(windows, test))]
mod clerk;
#[cfg(any(windows, test, all(feature = "fuzzing", target_os = "linux")))]
pub(crate) mod listing;
#[cfg(any(windows, test))]
mod mark;
#[cfg_attr(unix, path = "folder/unix.rs")]
#[cfg_attr(windows, path = "folder/windows.rs")]
mod system;

/// A folder the user gave to a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolder {
    /// Where it is. Links in this path are followed: the user chose it.
    pub path: PathBuf,
    /// Whether nothing in it may be written, made, renamed or removed.
    pub read_only: bool,
}

/// Why a session's folders cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum FolderError {
    /// One of them could not be opened.
    #[error("the shared folder could not be opened: {problem}")]
    Folder {
        /// Which, counted from 0.
        index: usize,
        /// Why.
        problem: FolderProblem,
    },
    /// The system could not start the thread that answers.
    #[error("the shared folders could not be used: {0}")]
    Thread(#[source] io::Error),
}

/// A worker asked for more than may wait for an answer. An honest one never does: end the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the session has too many requests for its folders waiting")]
pub struct TooManyRequests;

/// An answer for the worker: `asya_connect_ipc::AsyncMainEndpoint::answer_folder` takes both parts.
#[derive(Debug)]
pub struct FolderReply {
    /// What came of it.
    pub answer: FolderAnswer,
    /// The open file, exactly when the answer is [`FolderResult::Opened`].
    pub file: Option<OwnedRaw>,
}

impl FolderReply {
    fn failed(id: u32, problem: FolderProblem) -> Self {
        Self {
            answer: FolderAnswer {
                id,
                result: FolderResult::Failed(problem),
            },
            file: None,
        }
    }
}

/// The way to the thread that answers, and back.
type Line = (Sender<FolderRequest>, UnboundedReceiver<FolderReply>);

/// Answers a session's requests for its folders. Drop it when the session's worker has ended: what
/// still waits is then not done any more, and what the worker wrote is marked as downloaded.
///
/// ```no_run
/// # async fn example(
/// #     mut endpoint: asya_connect_ipc::AsyncMainEndpoint,
/// #     shared: Vec<asya_connect_broker::SharedFolder>,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use asya_connect_broker::SessionFolders;
/// use asya_connect_ipc::WorkerEvent;
///
/// let mut folders = SessionFolders::open(shared).await?;
/// loop {
///     tokio::select! {
///         event = endpoint.recv() => match event? {
///             WorkerEvent::FolderRequest(request) => folders.ask(request)?,
///             _ => { /* the rest of the session */ }
///         },
///         reply = folders.next() => endpoint.answer_folder(reply.answer, reply.file)?,
///     }
/// }
/// # }
/// ```
pub struct SessionFolders {
    line: Option<Line>,
    /// The numbers of the requests without an answer, in the order they came, which is the order of
    /// the answers.
    waiting: VecDeque<u32>,
    /// Set when the session is over.
    over: Arc<AtomicBool>,
}

impl SessionFolders {
    /// Opens the folders; a request names one by its place in `folders`. On Linux and macOS, and
    /// without any folder, this does nothing.
    ///
    /// # Errors
    ///
    /// [`FolderError`]. Nothing of the session's is open then.
    pub async fn open(folders: Vec<SharedFolder>) -> Result<Self, FolderError> {
        let over = Arc::new(AtomicBool::new(false));
        let line = if folders.is_empty() {
            None
        } else {
            system::open(folders, Arc::clone(&over)).await?
        };
        Ok(Self {
            line,
            waiting: VecDeque::new(),
            over,
        })
    }

    /// Takes a worker's request, as it came. Does not wait; the answer comes from
    /// [`next`](Self::next).
    ///
    /// # Errors
    ///
    /// [`TooManyRequests`] when [`MAX_FOLDER_REQUESTS`] wait already.
    pub fn ask(&mut self, request: FolderRequest) -> Result<(), TooManyRequests> {
        if self.waiting.len() >= MAX_FOLDER_REQUESTS {
            return Err(TooManyRequests);
        }
        self.waiting.push_back(request.id);
        if let Some((questions, _)) = &self.line {
            // Fails when the thread is gone, which `next` then says.
            let _ = questions.send(request);
        }
        Ok(())
    }

    /// The next answer; waits for ever while there is none to come. Every request gets exactly one.
    ///
    /// Cancel safe: no answer is lost when this is dropped.
    pub async fn next(&mut self) -> FolderReply {
        let reply = match &mut self.line {
            Some((_, replies)) => replies.recv().await,
            None => None,
        };
        match (reply, self.waiting.pop_front()) {
            (Some(reply), _) => reply,
            // Nobody answers: no folders, or the thread is gone.
            (None, Some(id)) => FolderReply::failed(id, FolderProblem::Other),
            (None, None) => std::future::pending().await,
        }
    }
}

impl Drop for SessionFolders {
    fn drop(&mut self) {
        // Before the line ends: what is still in it must not be done any more.
        self.over.store(true, Ordering::Release);
    }
}

impl fmt::Debug for SessionFolders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionFolders")
            .field("waiting", &self.waiting.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
