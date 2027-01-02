//! Reading a file of the server.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::OwnedSemaphorePermit;

use crate::MAX_FILE;
use crate::error::FileError;
use crate::files::Files;
use crate::handle::Handle;
use crate::job::{Data, Reply, Waiting};
use crate::window::Window;
use crate::wire::{Attributes, Request, status};

/// A server that answers with less than was asked for, in the middle of a file, is asked for that much
/// from then on, but for no less than this.
const LEAST_READ: u32 = 4 * 1024;
/// How far a file may go beyond the size the server stated: ten times as much and 1 GiB (docs/SSH.md
/// section 9.3).
const BEYOND_FACTOR: u64 = 10;
const BEYOND: u64 = 1 << 30;

/// A file being read ([`Files::get`]). Dropping it closes the file.
///
/// Answers may come in any order; what [`Download::next`] gives is in the file's order and without a
/// gap. Only 4 MiB are asked for and not taken yet, so whoever takes nothing holds the server back.
///
/// A file that ends before the size the server stated ends in [`FileError::Short`] and never like a
/// whole one: the two cannot be taken for each other.
#[derive(Debug)]
pub struct Download {
    files: Files,
    /// None when there is no more to read.
    open: Option<(Arc<Handle>, OwnedSemaphorePermit)>,
    attributes: Attributes,
    /// What was asked for and not given out yet, in the file's order.
    parts: VecDeque<Part>,
    window: Window,
    /// How much is asked for at once.
    piece: u32,
    /// Where the next part begins.
    next: u64,
    /// Everything before this was given out.
    position: u64,
    /// The server may not send anything beyond this.
    most: u64,
    /// It answered a request with data of no bytes, which is let pass once.
    empty: bool,
    failed: Option<FileError>,
}

/// A part of the file.
#[derive(Debug)]
struct Part {
    offset: u64,
    length: u32,
    /// What came of it. A server may give a part in pieces.
    data: Data,
    /// The rest was asked for.
    asked: Option<Waiting>,
}

impl Part {
    fn rest(&self) -> (u64, u32) {
        let here = u32::try_from(self.data.0.len()).unwrap_or(u32::MAX);
        (
            self.offset.saturating_add(u64::from(here)),
            self.length.saturating_sub(here),
        )
    }
}

impl Download {
    pub(crate) fn new(
        files: Files,
        handle: Arc<Handle>,
        attributes: Attributes,
        offset: u64,
        permit: OwnedSemaphorePermit,
    ) -> Result<Self, FileError> {
        let most = attributes.size.map_or(MAX_FILE, |size| {
            size.saturating_mul(BEYOND_FACTOR)
                .saturating_add(BEYOND)
                .min(MAX_FILE)
        });
        if offset > most {
            return Err(FileError::TooLarge { most });
        }
        Ok(Download {
            window: Window::new(files.requests, files.bytes),
            piece: files.limits.read,
            files,
            open: Some((handle, permit)),
            attributes,
            parts: VecDeque::new(),
            next: offset,
            position: offset,
            most,
            empty: false,
            failed: None,
        })
    }

    /// What the server said of the file when it was opened. The file is read to its end, wherever that is:
    /// its size is for a progress line, and to tell a file that is short.
    pub fn attributes(&self) -> &Attributes {
        &self.attributes
    }

    /// Everything before this was given out.
    pub fn position(&self) -> u64 {
        self.position
    }

    /// The next bytes, from [`Download::position`] on; none at the end of a file that has at least the
    /// size the server stated, or of which it stated none. The future can be dropped and the call made
    /// again. After an error every further call gives the same.
    ///
    /// # Errors
    ///
    /// What the server says; [`FileError::Timeout`]; [`FileError::TooLarge`] when it sends far more than it
    /// stated; [`FileError::Short`] at an end before the stated size, after the last bytes were given out.
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, FileError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let found = self.read().await;
        if let Err(error) = &found {
            self.failed = Some(error.clone());
            self.end();
        }
        found
    }

    async fn read(&mut self) -> Result<Option<Vec<u8>>, FileError> {
        loop {
            let Some((handle, _)) = &self.open else {
                return Ok(None);
            };
            while self.has_room() {
                let request = Request::Read {
                    handle: handle.bytes(),
                    offset: self.next,
                    length: self.piece,
                };
                let asked = self.files.post(&request, Some(handle)).await?;
                self.parts.push_back(Part {
                    offset: self.next,
                    length: self.piece,
                    data: Data(Vec::new()),
                    asked: Some(asked),
                });
                self.next += u64::from(self.piece);
            }
            let Some(part) = self.parts.front_mut() else {
                return Ok(None);
            };
            let (offset, length) = part.rest();
            let Some(asked) = &mut part.asked else {
                let request = Request::Read {
                    handle: handle.bytes(),
                    offset,
                    length,
                };
                part.asked = Some(self.files.post(&request, Some(handle)).await?);
                continue;
            };
            let answer = asked.answer().await;
            part.asked = None;
            match answer? {
                Reply::Data(Data(data)) if data.is_empty() => {
                    if self.empty {
                        return Err(FileError::Nonsense);
                    }
                    self.empty = true;
                }
                Reply::Data(Data(mut data)) => {
                    // No longer than what was asked for: `wire::decode` saw to it.
                    let count = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    if part.data.0.is_empty() {
                        part.data.0 = data;
                    } else {
                        part.data.0.append(&mut data);
                    }
                    let (end, missing) = part.rest();
                    if end > self.most {
                        return Err(FileError::TooLarge { most: self.most });
                    }
                    if missing == 0 {
                        self.window.answered();
                        return Ok(self.give());
                    }
                    // A file gives less than was asked for only at its end (draft section 6.4). Where
                    // that is also the stated one, it need not be asked for again.
                    if self.attributes.size == Some(end) {
                        return self.give_last();
                    }
                    self.piece = self.piece.min(count.max(LEAST_READ));
                }
                Reply::Status {
                    code: status::EOF, ..
                } => return self.give_last(),
                other => return Err(other.failure()),
            }
        }
    }

    /// Whether the next part is to be asked for. Beyond the stated size one at a time, and only when
    /// everything before it came: mostly there is nothing.
    fn has_room(&self) -> bool {
        let bytes = self.parts.iter().map(|part| u64::from(part.length)).sum();
        let beyond = self.attributes.size.is_some_and(|size| self.next >= size);
        self.window
            .has_room(self.parts.len(), bytes, u64::from(self.piece))
            && (self.parts.is_empty() || !beyond)
    }

    /// Gives out the first part.
    fn give(&mut self) -> Option<Vec<u8>> {
        let Data(data) = self.parts.pop_front()?.data;
        self.position = self
            .position
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        Some(data)
    }

    /// The same, when the file ends with it. What was asked for behind it is not waited for. That the file
    /// is short is told by itself, after its last bytes.
    fn give_last(&mut self) -> Result<Option<Vec<u8>>, FileError> {
        let last = self.give().filter(|data| !data.is_empty());
        self.end();
        let arrived = self.position;
        let Some(stated) = self.attributes.size.filter(|stated| *stated > arrived) else {
            return Ok(last);
        };
        let short = FileError::Short { stated, arrived };
        if last.is_none() {
            return Err(short);
        }
        self.failed = Some(short);
        Ok(last)
    }

    fn end(&mut self) {
        self.parts.clear();
        self.open = None;
    }
}
