//! What goes from [`Files`](crate::Files) to the client, and what comes back.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;

use crate::entry::Entry;
use crate::error::{FileError, ServerText};
use crate::handle::{Closing, Handle};
use crate::wire::{Answer, Attributes, Expects, OwnPath, Room, status};

/// One thing for [`Client::run`](crate::Client::run) to do. Only [`Files`](crate::Files) makes them.
pub struct Job(pub(crate) Work);

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Neither paths nor data.
        f.write_str(match self.0 {
            Work::Ask(_) => "Job(a request)",
            Work::Chore(_) => "Job(several steps)",
        })
    }
}

pub(crate) enum Work {
    Ask(Ask),
    /// Steps that are finished also when nobody waits for them any more. The client polls it.
    Chore(Chore),
}

pub(crate) type Chore = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A request, encoded; its id is put in when it is sent.
pub(crate) struct Ask {
    pub(crate) packet: Vec<u8>,
    pub(crate) expects: Expects,
    /// How long its answer may take.
    pub(crate) patience: Duration,
    /// The handle in it, which so stays open until this is sent.
    pub(crate) handle: Option<Arc<Handle>>,
    /// It closes that handle.
    pub(crate) closes: bool,
    pub(crate) reply: oneshot::Sender<Answered>,
}

pub(crate) type Answered = Result<Reply, FileError>;

/// An [`Answer`] that owns what it holds. Its `Debug` shows as little as that of an answer.
#[derive(Debug)]
pub(crate) enum Reply {
    Done,
    /// Anything but success.
    Status {
        code: u32,
        text: ServerText,
    },
    Handle(Arc<Handle>),
    Data(Data),
    Items(Vec<Entry>),
    Path(OwnPath),
    Attributes(Attributes),
    Room(Room),
    /// What only the client itself asks for.
    Own,
}

/// What is in a file; shows only its length.
pub(crate) struct Data(pub(crate) Vec<u8>);

impl fmt::Debug for Data {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Data({} bytes)", self.0.len())
    }
}

impl Reply {
    pub(crate) fn new(answer: Answer<'_>, closing: &Arc<Closing>) -> Self {
        match answer {
            Answer::Status(status) if status.code == status::OK => Reply::Done,
            Answer::Status(status) => Reply::Status {
                code: status.code,
                text: ServerText::new(status.message),
            },
            Answer::Handle(handle) => Reply::Handle(Arc::new(Handle::new(handle, closing))),
            Answer::Data(data) => Reply::Data(Data(data.0.to_vec())),
            Answer::Items(items) => Reply::Items(
                items
                    .map(|item| Entry::new(item.name, &item.attributes))
                    .collect(),
            ),
            Answer::Path(path) => Reply::Path(OwnPath(path.to_vec())),
            Answer::Attributes(attributes) => Reply::Attributes(attributes),
            Answer::Room(room) => Reply::Room(room),
            Answer::Version(_) | Answer::Limits(_) => Reply::Own,
        }
    }

    pub(crate) fn done(self) -> Result<(), FileError> {
        match self {
            Reply::Done => Ok(()),
            other => Err(other.failure()),
        }
    }

    pub(crate) fn handle(self) -> Result<Arc<Handle>, FileError> {
        match self {
            Reply::Handle(handle) => Ok(handle),
            other => Err(other.failure()),
        }
    }

    pub(crate) fn path(self) -> Result<Vec<u8>, FileError> {
        match self {
            Reply::Path(path) => Ok(path.0),
            other => Err(other.failure()),
        }
    }

    pub(crate) fn attributes(self) -> Result<Attributes, FileError> {
        match self {
            Reply::Attributes(attributes) => Ok(attributes),
            other => Err(other.failure()),
        }
    }

    /// Why this is not what was asked for. An answer of another kind never comes here:
    /// [`decode`](crate::wire::decode) refused it.
    pub(crate) fn failure(self) -> FileError {
        match self {
            Reply::Status { code, text } => FileError::from_status(code, text),
            _ => FileError::Nonsense,
        }
    }
}

/// An answer that is on its way. Dropping it gives it up.
#[derive(Debug)]
pub(crate) struct Waiting(pub(crate) oneshot::Receiver<Answered>);

impl Waiting {
    /// The answer. Dropping the future loses nothing. Not to be called again after it gave one.
    pub(crate) async fn answer(&mut self) -> Answered {
        (&mut self.0).await.unwrap_or(Err(FileError::Ended))
    }

    /// The answer, if it is there. The same holds.
    pub(crate) fn answer_now(&mut self) -> Option<Answered> {
        match self.0.try_recv() {
            Ok(answer) => Some(answer),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => Some(Err(FileError::Ended)),
        }
    }
}
