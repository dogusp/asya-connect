//! What a protocol in a session sees of the folders the user gave it (docs/PORT.md 4.4), so that file
//! transfer and folder sharing are written once.
//!
//! - **Linux and macOS** (`folder/unix.rs`): the worker has the folder open and its lock lets it in. It
//!   goes down one name at a time from there and follows no link.
//! - **Windows** (`folder/windows.rs`): the worker asks the main process, which opens the files
//!   (`asya_connect_broker::SessionFolders`). The questions go through the session's loop, which owns
//!   the channel: [`Requests`].
//!
//! [`session_folders`] makes both, and the session's loop serves [`Requests`] on every system; where
//! nobody asks, there is never one.
//!
//! **A path comes from a server, and is not trusted.** It is a list of names and never a text with
//! separators; a name that is no name (`..`, `a/b`) is refused here, whatever the lock would do with it.
//! What a system keeps its names from besides, the main process checks on Windows.

use std::collections::HashMap;
use std::fs::File;
use std::future::pending;
use std::io;

use asya_connect_ipc::{
    EntryInfo, FolderAnswer, FolderEntry, FolderOp, FolderPath, FolderProblem, FolderRequest,
    FolderResult, FromWorker, MAX_FOLDER_REQUESTS, OwnedRaw,
};
use asya_connect_sandbox::{DirAccess, GrantedFolder};
use tokio::sync::{mpsc, oneshot};

#[cfg_attr(unix, path = "folder/unix.rs")]
#[cfg_attr(windows, path = "folder/windows.rs")]
mod system;

/// The most entries a listing gives: the main process's own limit on Windows.
pub const MAX_ENTRIES: usize = 1_000_000;

/// How a file is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct How {
    /// For writing too.
    pub write: bool,
    /// Make it if it is not there.
    pub create: bool,
    /// Make it, and only if it is not there yet.
    pub new: bool,
}

impl How {
    /// A file that is there, for reading.
    pub const READ: Self = Self {
        write: false,
        create: false,
        new: false,
    };
    /// A file that is not there yet, for writing.
    pub const NEW: Self = Self {
        write: true,
        create: true,
        new: true,
    };

    /// Whether it may change the folder. Making an empty file does.
    fn changes(self) -> bool {
        self.write || self.create || self.new
    }
}

/// Why something in a folder was not done.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FolderError {
    /// What the disk, the lock or the user's own choice says.
    #[error("{0}")]
    Problem(#[from] FolderProblem),
    /// The folder holds more than [`MAX_ENTRIES`].
    #[error("the folder holds too many files to list")]
    TooManyEntries,
    /// The session is ending.
    #[error("the session has ended")]
    Ended,
    /// The main process answered something else than was asked (Windows).
    #[error("the answer does not fit the question")]
    WrongAnswer,
}

/// One folder of a session.
///
/// A change that is under way when its future is dropped may still happen.
#[derive(Debug)]
pub struct Folder {
    access: DirAccess,
    system: system::Folder,
}

impl Folder {
    /// What the session may do in it.
    pub fn access(&self) -> DirAccess {
        self.access
    }

    /// Opens a file; never a link, a device or a pipe.
    pub async fn open(&self, path: &FolderPath, how: How) -> Result<File, FolderError> {
        if how.changes() {
            self.may_change()?;
        }
        check(path, FolderProblem::IsAFolder)?;
        self.system.open(path, how).await
    }

    /// Everything in a folder, in no order. A name that is no Unicode text is shown as near to it as it
    /// goes, and cannot be opened.
    pub async fn list(&self, path: &FolderPath) -> Result<Vec<FolderEntry>, FolderError> {
        check_names(path)?;
        self.system.list(path).await
    }

    /// Says what something is, without following it if it is a link.
    pub async fn look(&self, path: &FolderPath) -> Result<EntryInfo, FolderError> {
        check_names(path)?;
        self.system.look(path).await
    }

    /// Makes a folder in one that is there.
    pub async fn make_folder(&self, path: &FolderPath) -> Result<(), FolderError> {
        self.may_change()?;
        check(path, FolderProblem::Exists)?;
        self.system.make_folder(path).await
    }

    /// Moves a file or folder within this folder; over a file that is there only with `replace`.
    pub async fn rename(
        &self,
        from: &FolderPath,
        to: &FolderPath,
        replace: bool,
    ) -> Result<(), FolderError> {
        self.may_change()?;
        check(from, FolderProblem::NotAllowed)?;
        check(to, FolderProblem::NotAllowed)?;
        self.system.rename(from, to, replace).await
    }

    /// Removes a file or an empty folder.
    pub async fn remove(&self, path: &FolderPath) -> Result<(), FolderError> {
        self.may_change()?;
        check(path, FolderProblem::NotAllowed)?;
        self.system.remove(path).await
    }

    /// The lock or the main process refuses it too; this says why.
    fn may_change(&self) -> Result<(), FolderProblem> {
        match self.access {
            DirAccess::ReadOnly => Err(FolderProblem::ReadOnly),
            DirAccess::ReadWrite => Ok(()),
        }
    }
}

/// Each name is one name and leads nowhere else.
fn check_names(path: &FolderPath) -> Result<(), FolderProblem> {
    let is_name =
        |name: &str| !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0']);
    if path.iter().all(|name| is_name(name)) {
        Ok(())
    } else {
        Err(FolderProblem::NotAllowed)
    }
}

/// [`check_names`], for what cannot be done to the folder itself: `itself` if the path is that.
fn check(path: &FolderPath, itself: FolderProblem) -> Result<(), FolderProblem> {
    if path.is_empty() {
        return Err(itself);
    }
    check_names(path)
}

/// Takes the folders this worker was started with, in their order. Before the lock, which needs them,
/// and before anything else opens a file. Empty on Windows.
///
/// # Errors
///
/// The system's error when one that was promised is not there.
pub fn receive(access: &[DirAccess]) -> io::Result<Vec<GrantedFolder>> {
    system::receive(access)
}

/// The session's folders, and what the session's loop has to pass on for them. `granted` is what
/// [`receive`] gave.
pub fn session_folders(
    access: &[DirAccess],
    granted: Vec<GrantedFolder>,
) -> (Vec<Folder>, Requests) {
    let (asker, asked) = mpsc::channel(1);
    let folders = system::folders(access.len(), granted, &Asker(asker))
        .into_iter()
        .zip(access)
        .map(|(system, access)| Folder {
            access: *access,
            system,
        })
        .collect();
    let requests = Requests {
        asked: Some(asked),
        next: 0,
        waiting: HashMap::new(),
    };
    (folders, requests)
}

/// What the main process answered: the file comes with [`FolderResult::Opened`].
type Answer = (FolderResult, Option<OwnedRaw>);

/// A question on its way to the session's loop.
#[derive(Debug)]
struct Question {
    /// Its number is the loop's to give.
    request: FolderRequest,
    answer: oneshot::Sender<Answer>,
}

/// Asks the main process through the session's loop.
#[derive(Debug, Clone)]
#[cfg_attr(unix, allow(dead_code, reason = "nobody asks there but the tests"))]
struct Asker(mpsc::Sender<Question>);

#[cfg_attr(unix, allow(dead_code, reason = "nobody asks there but the tests"))]
impl Asker {
    async fn ask(
        &self,
        folder: u8,
        path: &FolderPath,
        what: FolderOp,
    ) -> Result<Answer, FolderError> {
        let request = FolderRequest {
            id: 0,
            folder,
            path: path.clone(),
            what,
        };
        // Two paths of a rename can be too long together for one message. Found out here, where only
        // this question fails.
        let message = FromWorker::FolderRequest(request.clone());
        if message.encode().is_err() {
            return Err(FolderProblem::NotAllowed.into());
        }
        let (answer, answered) = oneshot::channel();
        self.0
            .send(Question { request, answer })
            .await
            .map_err(|_| FolderError::Ended)?;
        match answered.await {
            Ok((FolderResult::Failed(problem), _)) => Err(problem.into()),
            Ok(answer) => Ok(answer),
            Err(_) => Err(FolderError::Ended),
        }
    }
}

/// An answer to a question that nobody asked. The main process does not do that: end the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an answer came that no folder request waits for")]
pub struct NotAsked;

/// The session's folders' questions for the main process, for the session's loop.
#[derive(Debug)]
pub struct Requests {
    /// `None` once every [`Folder`] is gone, or where none asks.
    asked: Option<mpsc::Receiver<Question>>,
    next: u32,
    waiting: HashMap<u32, oneshot::Sender<Answer>>,
}

impl Requests {
    /// The next one to send. Waits while there is none, and while as many are unanswered as may be
    /// ([`MAX_FOLDER_REQUESTS`]): the loop must go on reading meanwhile. May be dropped while it waits.
    pub async fn next(&mut self) -> FolderRequest {
        if self.waiting.len() >= MAX_FOLDER_REQUESTS {
            return pending().await;
        }
        let question = match &mut self.asked {
            Some(asked) => asked.recv().await,
            None => None,
        };
        let Some(Question {
            mut request,
            answer,
        }) = question
        else {
            self.asked = None;
            return pending().await;
        };
        // As few as wait, a free number is soon found.
        while self.waiting.contains_key(&self.next) {
            self.next = self.next.wrapping_add(1);
        }
        request.id = self.next;
        self.next = self.next.wrapping_add(1);
        self.waiting.insert(request.id, answer);
        request
    }

    /// Passes an answer on to whoever asked; if they no longer wait, a file that came is closed.
    ///
    /// # Errors
    ///
    /// [`NotAsked`].
    pub fn answered(
        &mut self,
        answer: FolderAnswer,
        file: Option<OwnedRaw>,
    ) -> Result<(), NotAsked> {
        let waiting = self.waiting.remove(&answer.id).ok_or(NotAsked)?;
        let _ = waiting.send((answer.result, file));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
