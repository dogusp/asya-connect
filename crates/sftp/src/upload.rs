//! Writing a file on the server.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::OwnedSemaphorePermit;

use crate::MAX_FILE;
use crate::error::FileError;
use crate::files::{Files, RIGHTS};
use crate::handle::Handle;
use crate::job::{Answered, Reply, Waiting};
use crate::window::Window;
use crate::wire::{Attributes, Contents, Request};

/// A file being written ([`Files::put`]). Dropping it closes the file and leaves it as it is.
///
/// Its bytes are given in order with [`Upload::write`], and [`Upload::finish`] completes it. After an
/// error, [`Upload::arrived`] says up to where the server has everything.
#[derive(Debug)]
pub struct Upload {
    files: Files,
    /// None when it is finished or failed.
    open: Option<(Arc<Handle>, OwnedSemaphorePermit)>,
    /// What was sent and has no answer yet, in the file's order.
    parts: VecDeque<Part>,
    window: Window,
    /// Where the next byte goes.
    position: u64,
    /// The server has everything before this.
    arrived: u64,
    /// How long the file was when it was opened.
    found: u64,
    failed: Option<FileError>,
}

#[derive(Debug)]
struct Part {
    end: u64,
    length: u64,
    sent: Waiting,
}

/// How a file was completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "its rights may not be what was asked for"]
pub struct Finished {
    /// How long it is.
    pub length: u64,
    /// The server did not set the mode: a new file keeps 0600.
    pub mode_refused: bool,
}

impl Upload {
    pub(crate) fn new(
        files: Files,
        handle: Arc<Handle>,
        offset: u64,
        found: u64,
        permit: OwnedSemaphorePermit,
    ) -> Result<Self, FileError> {
        if offset > MAX_FILE {
            return Err(FileError::TooLarge { most: MAX_FILE });
        }
        Ok(Upload {
            window: Window::new(files.requests, files.bytes),
            files,
            open: Some((handle, permit)),
            parts: VecDeque::new(),
            position: offset,
            arrived: offset,
            found,
            failed: None,
        })
    }

    /// How many bytes go into one request: the best size for [`Upload::write`].
    pub fn piece(&self) -> usize {
        usize::try_from(self.files.limits.write).unwrap_or(usize::MAX)
    }

    /// Where the next byte goes.
    pub fn position(&self) -> u64 {
        self.position
    }

    /// The server said of everything before this that it was written. What lies behind may have holes
    /// and is to be sent again when the file is gone on with.
    pub fn arrived(&self) -> u64 {
        self.arrived
    }

    /// Writes `data` at [`Upload::position`]. Waits for as long as 64 requests or 4 MiB have no answer.
    /// If the future is dropped, [`Upload::position`] says how much of it was taken.
    ///
    /// An error can be that of an earlier call, as answers are not waited for. After it every further
    /// call gives the same.
    ///
    /// # Errors
    ///
    /// [`FileError::NoSpace`] where the server lets that be seen, [`FileError::TooLarge`],
    /// [`FileError::Timeout`], or what the server says.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), FileError> {
        self.check()?;
        let sent = self.send(data).await;
        self.keep(sent).await
    }

    /// Completes the file: waits until everything was written, sets its rights to `mode`, flushes it to
    /// the server's disk where the server can (`fsync@openssh.com`), and closes it. A file that was gone
    /// on with and was longer than now is cut.
    ///
    /// # Errors
    ///
    /// As [`Upload::write`]. That the server does not set the rights is none:
    /// [`Finished::mode_refused`].
    pub async fn finish(&mut self, mode: Option<u32>) -> Result<Finished, FileError> {
        self.check()?;
        let finished = self.complete(mode).await;
        self.keep(finished).await
    }

    fn check(&self) -> Result<(), FileError> {
        match (&self.failed, &self.open) {
            (Some(error), _) => Err(error.clone()),
            (None, None) => Err(FileError::Ended),
            (None, Some(_)) => Ok(()),
        }
    }

    /// Keeps an error for every further call, and closes the file after it.
    async fn keep<T>(&mut self, done: Result<T, FileError>) -> Result<T, FileError> {
        let error = match done {
            Ok(done) => return Ok(done),
            Err(error) => error,
        };
        // First of all, so that nothing goes on after it even if this future is dropped below. Answers
        // behind the one that failed say nothing of what has no gap.
        self.failed = Some(error.clone());
        self.parts.clear();
        let Some((handle, _permit)) = self.open.take() else {
            return Err(error);
        };
        let length = u64::from(self.files.limits.write);
        let error = self.files.or_no_space(error, &handle, length).await;
        self.failed = Some(error.clone());
        Err(error)
    }

    async fn send(&mut self, data: &[u8]) -> Result<(), FileError> {
        for piece in data.chunks(self.piece()) {
            let length = u64::try_from(piece.len()).unwrap_or(u64::MAX);
            let end = self.position.saturating_add(length);
            if end > MAX_FILE {
                return Err(FileError::TooLarge { most: MAX_FILE });
            }
            while let Some(answer) = self
                .parts
                .front_mut()
                .and_then(|part| part.sent.answer_now())
            {
                self.settle(answer)?;
            }
            while !self
                .window
                .has_room(self.parts.len(), self.under_way(), length)
            {
                self.wait().await?;
            }
            let Some((handle, _)) = &self.open else {
                return Err(FileError::Ended);
            };
            let request = Request::Write {
                handle: handle.bytes(),
                offset: self.position,
                data: Contents(piece),
            };
            let sent = self.files.post(&request, Some(handle)).await?;
            self.parts.push_back(Part { end, length, sent });
            self.position = end;
        }
        Ok(())
    }

    fn under_way(&self) -> u64 {
        self.parts.iter().map(|part| part.length).sum()
    }

    /// Waits for the oldest answer. Whether there was one to wait for.
    async fn wait(&mut self) -> Result<bool, FileError> {
        let Some(part) = self.parts.front_mut() else {
            return Ok(false);
        };
        let answer = part.sent.answer().await;
        self.settle(answer)?;
        Ok(true)
    }

    /// Enters the answer to the oldest part.
    fn settle(&mut self, answer: Answered) -> Result<(), FileError> {
        let part = self.parts.pop_front();
        answer?.done()?;
        if let Some(part) = part {
            self.arrived = part.end;
        }
        self.window.answered();
        Ok(())
    }

    async fn complete(&mut self, mode: Option<u32>) -> Result<Finished, FileError> {
        while self.wait().await? {}
        let Some((handle, _)) = &self.open else {
            return Err(FileError::Ended);
        };
        let set = |attributes| Request::FileSetStat {
            handle: handle.bytes(),
            attributes,
        };
        if self.found > self.position {
            let cut = set(Attributes {
                size: Some(self.position),
                ..Attributes::default()
            });
            self.files.ask(&cut, Some(handle)).await?.done()?;
        }
        let mode_refused = match mode {
            Some(mode) => {
                let mode = set(Attributes::with_mode(mode & RIGHTS));
                matches!(
                    self.files.ask(&mode, Some(handle)).await?,
                    Reply::Status { .. }
                )
            }
            None => false,
        };
        self.files.sync(handle).await?;
        // From here on the handle is nobody's: the server may give its number to another file.
        let Some((handle, _permit)) = self.open.take() else {
            return Err(FileError::Ended);
        };
        let close = Request::Close {
            handle: handle.bytes(),
        };
        self.files.ask(&close, Some(&handle)).await?.done()?;
        Ok(Finished {
            length: self.position,
            mode_refused,
        })
    }
}
