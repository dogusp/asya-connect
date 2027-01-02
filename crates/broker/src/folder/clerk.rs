//! Answers the requests of one session, one after the other: what is the same whatever the disk.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use asya_connect_ipc::{
    EntryInfo, FolderAnswer, FolderEntry, FolderProblem, FolderRequest, FolderResult,
    MAX_FOLDER_ENTRIES, MAX_FOLDER_FILES, OwnedRaw,
};
use tokio::sync::mpsc::UnboundedSender;

use super::FolderReply;
use super::check::{Asked, Entry, Grant, How, Place, check};

/// How long after a worker closed a file it is noticed at the latest. Until then it counts as open,
/// and the folders above it cannot be renamed by others.
const TICK: Duration = Duration::from_millis(500);

/// How long after the end of a session its files may still be held by the worker.
const LAST_HOLD: Duration = Duration::from_secs(10);

/// How many listings that are not at their end are kept. One more begins at the front again.
const MAX_LISTINGS: usize = 4;

/// How many entries of one folder are read. Far more than any folder a person uses; but a share's server
/// can go on for ever.
const MAX_LISTED: usize = 1_000_000;

/// The first pause before something another program is in the way of is tried again; each is twice
/// the one before. All of them together are about a third of a second: a virus scanner opens what was
/// just written, and a download is renamed in that moment.
const FIRST_PAUSE: Duration = Duration::from_millis(10);
const TRIES: u32 = 6;

/// A file that was opened.
pub(super) struct Opened<F> {
    /// What stays here, to know when the worker let go of it.
    pub(super) kept: F,
    /// What the worker gets.
    pub(super) handed: OwnedRaw,
}

/// What a clerk asks of the system. Every place was checked ([`check`]); what is on the way there,
/// and at its end, is for the system to check.
pub(super) trait Disk {
    /// A file a worker has, or had.
    type File;
    /// A listing under way.
    type Listing;

    fn open(&mut self, file: &Entry, how: How) -> Result<Opened<Self::File>, FolderProblem>;
    /// Whether the worker still has the file.
    fn is_held(&self, file: &Self::File) -> bool;
    /// The worker has closed the file, or is gone.
    fn let_go(&mut self, file: Self::File);
    fn list(&self, place: &Place) -> Result<Self::Listing, FolderProblem>;
    /// The next part of a listing; `None` at its end. A part can be empty.
    fn more(&self, listing: &mut Self::Listing) -> Result<Option<Vec<FolderEntry>>, FolderProblem>;
    fn look(&self, place: &Place) -> Result<EntryInfo, FolderProblem>;
    fn make_folder(&self, entry: &Entry) -> Result<(), FolderProblem>;
    fn rename(&self, from: &Entry, to: &Entry, replace: bool) -> Result<(), FolderProblem>;
    fn remove(&self, entry: &Entry) -> Result<(), FolderProblem>;
}

/// A listing of which the worker has not asked for everything.
struct Progress<L> {
    place: Place,
    /// How many entries were read, a part without any counted as one.
    read: usize,
    /// How many entries were given.
    given: u32,
    /// Those read and not given.
    ready: VecDeque<FolderEntry>,
    /// `None` at its end.
    listing: Option<L>,
}

/// One session's side of its folders.
pub(super) struct Clerk<D: Disk> {
    disk: D,
    grants: Vec<Grant>,
    files: Vec<D::File>,
    listings: VecDeque<Progress<D::Listing>>,
    /// Set when the session is over, by others.
    over: Arc<AtomicBool>,
}

impl<D: Disk> Clerk<D> {
    pub(super) fn new(disk: D, grants: Vec<Grant>, over: Arc<AtomicBool>) -> Self {
        Self {
            disk,
            grants,
            files: Vec::new(),
            listings: VecDeque::new(),
            over,
        }
    }

    /// Does what is asked, and says what came of it.
    pub(super) fn answer(&mut self, request: &FolderRequest) -> FolderReply {
        self.sweep();
        let (result, file) = match self.result_of(request) {
            Ok(done) => done,
            Err(problem) => return FolderReply::failed(request.id, problem),
        };
        FolderReply {
            answer: FolderAnswer {
                id: request.id,
                result,
            },
            file,
        }
    }

    fn result_of(
        &mut self,
        request: &FolderRequest,
    ) -> Result<(FolderResult, Option<OwnedRaw>), FolderProblem> {
        let result = match check(request, &self.grants)? {
            Asked::Open { file, how } => {
                // Before it is opened, which can make it.
                if self.files.len() >= MAX_FOLDER_FILES {
                    return Err(FolderProblem::TooManyOpen);
                }
                let Opened { kept, handed } = patiently(|| self.disk.open(&file, how))?;
                self.files.push(kept);
                return Ok((FolderResult::Opened, Some(handed)));
            }
            Asked::List { place, after } => self.list(place, after)?,
            Asked::Look { place } => FolderResult::Looked(self.disk.look(&place)?),
            Asked::MakeFolder { entry } => {
                self.disk.make_folder(&entry)?;
                FolderResult::Done
            }
            Asked::Rename { from, to, replace } => {
                // A folder with something open in it is not renamed.
                self.listings.clear();
                patiently(|| self.disk.rename(&from, &to, replace))?;
                FolderResult::Done
            }
            Asked::Remove { entry } => {
                self.listings.clear();
                patiently(|| self.disk.remove(&entry))?;
                FolderResult::Done
            }
        };
        Ok((result, None))
    }

    /// The entries behind the first `after`. Goes on where the last answer ended, and otherwise from
    /// the front: what was made or removed meanwhile can then be missing, or come twice.
    fn list(&mut self, place: Place, after: u32) -> Result<FolderResult, FolderProblem> {
        let known = self
            .listings
            .iter()
            .position(|known| known.given == after && known.place == place);
        let mut progress = match known.and_then(|at| self.listings.remove(at)) {
            Some(progress) => progress,
            None => {
                let listing = self.disk.list(&place)?;
                let mut progress = Progress {
                    place,
                    read: 0,
                    given: 0,
                    ready: VecDeque::new(),
                    listing: Some(listing),
                };
                while progress.given < after && self.fill(&mut progress, 1)? {
                    progress.ready.pop_front();
                    progress.given += 1;
                }
                progress
            }
        };
        // One more than fits, to know whether there is more.
        let more = self.fill(&mut progress, MAX_FOLDER_ENTRIES + 1)?;
        let count = progress.ready.len().min(MAX_FOLDER_ENTRIES);
        let entries: Vec<FolderEntry> = progress.ready.drain(..count).collect();
        progress.given = progress
            .given
            .saturating_add(u32::try_from(count).unwrap_or(u32::MAX));
        if more {
            if self.listings.len() >= MAX_LISTINGS {
                self.listings.pop_front();
            }
            self.listings.push_back(progress);
        }
        Ok(FolderResult::Listed {
            entries: entries.try_into().map_err(|_| FolderProblem::Other)?,
            more,
        })
    }

    /// Reads on until `count` entries are ready; `false` if there are not as many. Fails when the
    /// session is over, which nobody is told any more, and behind [`MAX_LISTED`] entries: a folder is
    /// never shown as if it ended there.
    fn fill(
        &self,
        progress: &mut Progress<D::Listing>,
        count: usize,
    ) -> Result<bool, FolderProblem> {
        while progress.ready.len() < count {
            let Some(listing) = &mut progress.listing else {
                return Ok(false);
            };
            if self.over.load(Ordering::Acquire) || progress.read >= MAX_LISTED {
                return Err(FolderProblem::Other);
            }
            match self.disk.more(listing)? {
                Some(entries) => {
                    progress.read += entries.len().max(1);
                    progress.ready.extend(entries);
                }
                None => progress.listing = None,
            }
        }
        Ok(true)
    }

    /// Lets go of the files the worker has closed.
    fn sweep(&mut self) {
        let (held, closed): (Vec<D::File>, Vec<D::File>) = std::mem::take(&mut self.files)
            .into_iter()
            .partition(|file| self.disk.is_held(file));
        self.files = held;
        for file in closed {
            self.disk.let_go(file);
        }
    }

    /// Nothing was asked for a while.
    fn rest(&mut self) {
        // They keep the folders above from being renamed, and begin anew if they are asked for.
        self.listings.clear();
        self.sweep();
    }

    /// Whether there is nothing to look after between two requests.
    fn is_idle(&self) -> bool {
        self.files.is_empty() && self.listings.is_empty()
    }

    /// The session is over. Its worker has ended or is about to, and the system then closes what it had
    /// open; what is still held after `patience` is let go of all the same.
    fn end(mut self, patience: Duration) {
        self.listings.clear();
        let until = Instant::now() + patience;
        loop {
            self.sweep();
            if self.files.is_empty() || Instant::now() >= until {
                break;
            }
            std::thread::sleep(TICK / 10);
        }
        for file in std::mem::take(&mut self.files) {
            self.disk.let_go(file);
        }
    }
}

/// Answers until the session is over. What was asked before its end and not done yet is not done any
/// more.
pub(super) fn serve<D: Disk>(
    mut clerk: Clerk<D>,
    questions: &Receiver<FolderRequest>,
    replies: &UnboundedSender<FolderReply>,
) {
    loop {
        let next = if clerk.is_idle() {
            questions.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else {
            questions.recv_timeout(TICK)
        };
        if clerk.over.load(Ordering::Acquire) {
            break;
        }
        match next {
            Ok(request) => {
                if replies.send(clerk.answer(&request)).is_err() {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => clerk.rest(),
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    clerk.end(LAST_HOLD);
}

/// Tries again, for a moment, what another program is in the way of.
fn patiently<T>(mut action: impl FnMut() -> Result<T, FolderProblem>) -> Result<T, FolderProblem> {
    let mut pause = FIRST_PAUSE;
    for _ in 1..TRIES {
        match action() {
            Err(FolderProblem::InUse) => {
                std::thread::sleep(pause);
                pause *= 2;
            }
            result => return result,
        }
    }
    action()
}

#[cfg(test)]
pub(super) mod tests;
