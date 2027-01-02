//! The entries of a folder, page by page.

use std::collections::VecDeque;
use std::mem;
use std::sync::Arc;

use tokio::sync::OwnedSemaphorePermit;

use crate::entry::Entry;
use crate::error::FileError;
use crate::files::Files;
use crate::handle::Handle;
use crate::job::{Reply, Waiting};
use crate::wire::{OwnPath, Request, status};

/// The most entries of one page.
const LARGEST_PAGE: usize = 1024;
/// Answers in a row that hold nothing but `.` and `..`. A folder has each once, so they fill two at
/// most.
const MOST_BARREN: u8 = 2;

/// An open folder ([`Files::list`]). It holds one answer of the server at most and asks for the next only
/// when a page needs it, so a folder without an end costs nothing that is not looked at. Dropping it
/// closes it.
///
/// `Debug` says how long its path and the names in it are, and not what they say.
#[derive(Debug)]
pub struct Listing {
    files: Files,
    folder: OwnPath,
    /// None when the server has no more; the folder is closed then.
    open: Option<(Arc<Handle>, OwnedSemaphorePermit)>,
    /// The next entries were asked for.
    asked: Option<Waiting>,
    /// What came and is in no page yet.
    entries: VecDeque<Entry>,
    /// The page being put together. It is kept here so that a dropped future loses nothing.
    page: Vec<Entry>,
    barren: u8,
}

/// Part of a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The entries, in the server's order, without `.` and `..`. Of links it is said where they lead.
    pub entries: Vec<Entry>,
    /// Nothing comes after it.
    pub last: bool,
}

impl Listing {
    pub(crate) fn new(
        files: Files,
        folder: &[u8],
        handle: Arc<Handle>,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        Listing {
            files,
            folder: OwnPath(folder.to_vec()),
            open: Some((handle, permit)),
            asked: None,
            entries: VecDeque::new(),
            page: Vec::new(),
            barren: 0,
        }
    }

    /// The next page, of `most` entries (1 to 1,024). Only the last one can have fewer. Where its links
    /// lead is asked now, for these entries only.
    ///
    /// The future can be dropped and the page asked for again. After the last page, or an error, every
    /// further one is empty and the last.
    ///
    /// # Errors
    ///
    /// What the server says, or [`FileError::Nonsense`] if it goes on answering without an entry.
    pub async fn next(&mut self, most: usize) -> Result<Page, FileError> {
        let most = most.clamp(1, LARGEST_PAGE);
        if let Err(error) = self.fill(most).await {
            self.open = None;
            self.entries.clear();
            self.page.clear();
            return Err(error);
        }
        self.files
            .follow_links(&self.folder.0, &mut self.page)
            .await?;
        Ok(Page {
            entries: mem::take(&mut self.page),
            last: self.open.is_none() && self.entries.is_empty(),
        })
    }

    async fn fill(&mut self, most: usize) -> Result<(), FileError> {
        loop {
            while self.page.len() < most
                && let Some(entry) = self.entries.pop_front()
            {
                self.page.push(entry);
            }
            // Asked also for a page that is full just so: it may be the last one.
            if !self.entries.is_empty() {
                return Ok(());
            }
            let Some((handle, _)) = &self.open else {
                return Ok(());
            };
            if self.asked.is_none() {
                let request = Request::ReadFolder {
                    handle: handle.bytes(),
                };
                self.asked = Some(self.files.post(&request, Some(handle)).await?);
            }
            let Some(asked) = &mut self.asked else {
                return Ok(());
            };
            let answer = asked.answer().await;
            self.asked = None;
            match answer? {
                // OpenSSH's client takes an answer of no entries for the end as well.
                Reply::Items(items) if items.is_empty() => self.open = None,
                Reply::Items(items) => {
                    self.entries
                        .extend(items.into_iter().filter(|item| !is_dots(&item.name)));
                    if !self.entries.is_empty() {
                        self.barren = 0;
                    } else if self.barren == MOST_BARREN {
                        return Err(FileError::Nonsense);
                    } else {
                        self.barren += 1;
                    }
                }
                Reply::Status {
                    code: status::EOF, ..
                } => self.open = None,
                other => return Err(other.failure()),
            }
        }
    }
}

fn is_dots(name: &[u8]) -> bool {
    matches!(name, b"." | b"..")
}
