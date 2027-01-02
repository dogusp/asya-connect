//! What everybody but the client itself holds: one call for each thing that can be asked.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::client::{ClientLimits, Limits, ServerInfo};
use crate::download::Download;
use crate::entry::{Entry, Kind, LinkTo, Mark, Partial, may_be_a_file, same_file};
use crate::error::FileError;
use crate::handle::Handle;
use crate::job::{Answered, Ask, Job, Reply, Waiting, Work};
use crate::listing::Listing;
use crate::upload::Upload;
use crate::wire::{Attributes, Extensions, MAX_PATH, Request, encode, open, status};

/// Transfers at a time (docs/SSH.md section 9.1). The next one waits.
const TRANSFERS: usize = 2;
/// Folders that are listed at a time. The next one is refused: a listing can stay open for as long as
/// nobody asks for its next page, so waiting for one could take for ever.
const LISTINGS: usize = 8;
/// Replacements in several steps at a time.
const CHORES: usize = 4;
/// Links that are looked at together (docs/SSH.md section 9.1).
const LINKS: usize = 32;
/// Names that are tried for a file that is moved aside.
const NAMES_ASIDE: u8 = 10;
/// How much of a file's own name is kept in such a name, so that it stays within the 255 bytes file
/// systems allow.
const KEPT_OF_NAME: usize = 200;
/// The bits of a mode that are rights.
pub(crate) const RIGHTS: u32 = 0o7777;
/// The rights of a file while it arrives.
const ARRIVING: u32 = 0o600;

/// The way to ask a [`Client`](crate::Client). A clone asks the same one.
///
/// Paths and names are the server's bytes, never text. A path that does not begin with a slash counts
/// from the home folder (draft section 6.2). Every future here can be dropped at any moment: what was
/// not sent is not sent, and what the server had already done stays done.
#[derive(Debug, Clone)]
pub struct Files {
    jobs: mpsc::Sender<Job>,
    can: Extensions,
    pub(crate) limits: Limits,
    /// The most requests and the most bytes of one transfer.
    pub(crate) requests: usize,
    pub(crate) bytes: u64,
    answer: Duration,
    flush: Duration,
    transfers: Arc<Semaphore>,
    listings: Arc<Semaphore>,
    chores: Arc<Semaphore>,
}

/// How a renaming ended.
///
/// `Debug` says how long the path is, and not what it says.
#[derive(Clone, PartialEq, Eq)]
#[must_use = "a file can have been left behind"]
pub struct Renamed {
    /// Where the file lies that was replaced, if it could not be removed: only on servers without
    /// `posix-rename@openssh.com`.
    pub left_behind: Option<Vec<u8>>,
}

impl fmt::Debug for Renamed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Renamed")
            .field("left_behind", &self.left_behind.as_ref().map(Vec::len))
            .finish()
    }
}

impl Files {
    pub(crate) fn new(jobs: mpsc::Sender<Job>, server: &ServerInfo, limits: &ClientLimits) -> Self {
        Files {
            jobs,
            can: server.can,
            limits: server.limits,
            requests: usize::from(limits.requests),
            bytes: u64::from(limits.bytes),
            answer: limits.answer,
            flush: limits.flush,
            transfers: Arc::new(Semaphore::new(TRANSFERS)),
            listings: Arc::new(Semaphore::new(LISTINGS)),
            chores: Arc::new(Semaphore::new(CHORES)),
        }
    }

    /// Opens a folder; its entries come page by page with [`Listing::next`].
    ///
    /// # Errors
    ///
    /// [`FileError::Busy`] when eight are open, or what the server says.
    pub async fn list(&self, path: &[u8]) -> Result<Listing, FileError> {
        check_path(path)?;
        let permit = Arc::clone(&self.listings)
            .try_acquire_owned()
            .map_err(|_| FileError::Busy)?;
        let handle = self
            .ask(&Request::OpenFolder { path }, None)
            .await?
            .handle()?;
        Ok(Listing::new(self.clone(), path, handle, permit))
    }

    /// What one thing is. A link is the link, with where it leads, or with `follow` what it leads to.
    /// The entry's name is the last part of `path`, and empty for `/`.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn look(&self, path: &[u8], follow: bool) -> Result<Entry, FileError> {
        check_path(path)?;
        let request = if follow {
            Request::Stat { path }
        } else {
            Request::LinkStat { path }
        };
        let attributes = self.ask(&request, None).await?.attributes()?;
        let mut entry = Entry::new(name_of(path), &attributes);
        if entry.is_link() {
            let link = self.ask_of_link(path).await?;
            link.answered(&mut entry).await?;
        }
        Ok(entry)
    }

    /// The full path of `path` (`SSH_FXP_REALPATH`); `.` is the home folder. Of a path that is not there
    /// servers say different things: OpenSSH's gives an answer as long as only the last part is missing.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn real_path(&self, path: &[u8]) -> Result<Vec<u8>, FileError> {
        check_path(path)?;
        self.ask(&Request::RealPath { path }, None).await?.path()
    }

    /// Makes a folder. The server's umask takes from `mode` what it takes.
    ///
    /// # Errors
    ///
    /// [`FileError::Exists`] if the name is taken, or what the server says.
    pub async fn make_folder(&self, path: &[u8], mode: u32) -> Result<(), FileError> {
        check_path(path)?;
        let mode = mode & RIGHTS;
        let made = self.ask(&Request::MakeFolder { path, mode }, None).await?;
        self.or_exists(made.done(), path).await
    }

    /// Renames or moves `from` to `to`.
    ///
    /// Without `replace` by `SSH_FXP_RENAME`, which fails if `to` is there (draft section 6.5). With it by
    /// `posix-rename@openssh.com`, in one step. A server without that extension gets three: what is at
    /// `to` is moved aside, `from` takes its place, and the old one is removed; if the second step
    /// fails, the first is undone. These go on to their end also when this future is dropped.
    ///
    /// No step follows a link at `from` or `to`: links are renamed and removed as links. But each step
    /// has only names. Somebody else who may write in the folder can put something of their own at
    /// `from` right before, or at the name the old file was moved to, and that is renamed or removed then.
    ///
    /// # Errors
    ///
    /// [`FileError::Exists`] if `to` is there and is not to be replaced, or is a folder.
    /// [`FileError::Displaced`] if the old file could not be given its name again.
    /// Or what the server says.
    pub async fn rename(
        &self,
        from: &[u8],
        to: &[u8],
        replace: bool,
    ) -> Result<Renamed, FileError> {
        check_path(from)?;
        check_path(to)?;
        if !replace {
            self.rename_only(from, to).await?;
            return Ok(Renamed { left_behind: None });
        }
        if self.can.posix_rename {
            self.ask(&Request::PosixRename { from, to }, None)
                .await?
                .done()?;
            return Ok(Renamed { left_behind: None });
        }
        let permit = Arc::clone(&self.chores)
            .acquire_owned()
            .await
            .map_err(|_| FileError::Ended)?;
        let (tell, told) = oneshot::channel();
        let files = self.clone();
        let (from, to) = (from.to_vec(), to.to_vec());
        let chore = Box::pin(async move {
            let renamed = files.replace_in_steps(&from, &to).await;
            drop(permit);
            // Whoever asked may be gone.
            let _ = tell.send(renamed);
        });
        self.jobs
            .send(Job(Work::Chore(chore)))
            .await
            .map_err(|_| FileError::Ended)?;
        told.await.unwrap_or(Err(FileError::Ended))
    }

    /// Removes one thing: a folder, which has to be empty, or anything else. Of a link the link.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn remove(&self, path: &[u8], folder: bool) -> Result<(), FileError> {
        check_path(path)?;
        let request = if folder {
            Request::RemoveFolder { path }
        } else {
            Request::Remove { path }
        };
        self.ask(&request, None).await?.done()
    }

    /// Changes the rights, the time of the last change, or both. Version 3 has the time of the last use
    /// only together with that of the last change, so both become `modified`.
    ///
    /// Of a link what it leads to, if `follow` is true: for a link the user chose as one. Otherwise a
    /// link is an error, as somebody put it where the user saw something else, and it can lead to a
    /// file of the user's that nobody else may read. It is looked at right before.
    ///
    /// # A link that comes after the look
    ///
    /// `lsetstat@openssh.com` (OpenSSH's `PROTOCOL` section 4.7) follows none, and is used where the server
    /// has it. What changes then is at most the time of that link. `SSH_FXP_SETSTAT` follows links, and
    /// there is no handle to check. It is what is left for a server without the extension, and for one that
    /// has it and fails with it without a reason: with glibc before 2.32 the system cannot change rights
    /// without following, even those of a file (RHEL 8, Debian 11, Ubuntu 20.04). Before it the thing is
    /// looked at again. So there a link is followed that comes just between a look and the change.
    ///
    /// # Errors
    ///
    /// [`FileError::Changed`] for a link that is not to be followed, or what the server says. It may have
    /// done one of the two.
    pub async fn set(
        &self,
        path: &[u8],
        follow: bool,
        mode: Option<u32>,
        modified: Option<u32>,
    ) -> Result<(), FileError> {
        check_path(path)?;
        let attributes = Attributes {
            mode: mode.map(|mode| mode & RIGHTS),
            times: modified.map(|modified| (modified, modified)),
            ..Attributes::default()
        };
        if attributes == Attributes::default() {
            return Ok(());
        }
        if follow {
            return self
                .ask(&Request::SetStat { path, attributes }, None)
                .await?
                .done();
        }
        let no_link = |found: &Attributes| !matches!(Kind::of(found), Kind::Link { .. });
        self.set_here(path, attributes, no_link).await
    }

    /// Changes what is at `path` itself ([`Files::set`]), if `fits` says of it that it is the right thing.
    /// It can be asked twice, and the change can be half done by then.
    pub(crate) async fn set_here(
        &self,
        path: &[u8],
        attributes: Attributes,
        fits: impl Fn(&Attributes) -> bool + Sync,
    ) -> Result<(), FileError> {
        if !fits(&self.link_stat(path).await?) {
            return Err(FileError::Changed);
        }
        if self.can.lsetstat {
            let request = Request::LinkSetStat { path, attributes };
            match self.ask(&request, None).await?.done() {
                Err(error) if error.is_vague() || error == FileError::NotSupported => {}
                done => return done,
            }
            // It fails so for a link that is there by now too.
            if !fits(&self.link_stat(path).await?) {
                return Err(FileError::Changed);
            }
        }
        self.ask(&Request::SetStat { path, attributes }, None)
            .await?
            .done()
    }

    async fn link_stat(&self, path: &[u8]) -> Result<Attributes, FileError> {
        self.ask(&Request::LinkStat { path }, None)
            .await?
            .attributes()
    }

    /// Opens a file to be read from `offset` on. A link is followed. Waits while two transfers run.
    ///
    /// `expected` is what the file was when an earlier part of it was read. It is compared with the file
    /// that is open, not with what the path leads to. Somebody else who may write in the folder can
    /// still make one of the same size and time: then the parts do not fit together, which is no more than
    /// they could do with the whole file.
    ///
    /// # Errors
    ///
    /// [`FileError::Changed`] if it is no longer that, or ends before `offset`;
    /// [`FileError::NotAFile`]; or what the server says.
    pub async fn get(
        &self,
        path: &[u8],
        offset: u64,
        expected: Option<Mark>,
    ) -> Result<Download, FileError> {
        check_path(path)?;
        let permit = self.transfer().await?;
        // Before it is opened: to open a pipe stops a server that does one thing after the other.
        let found = self.ask(&Request::Stat { path }, None).await?;
        check_file(&found.attributes()?)?;
        let request = Request::Open {
            path,
            flags: open::READ,
            mode: None,
        };
        let handle = self.ask(&request, None).await?.handle()?;
        let attributes = self.what_is_open(&handle, path).await?;
        check_file(&attributes)?;
        if expected.is_some_and(|mark| Mark::of(&attributes) != Some(mark))
            || attributes.size.is_some_and(|size| size < offset)
        {
            return Err(FileError::Changed);
        }
        Download::new(self.clone(), handle, attributes, offset, permit)
    }

    /// Opens a file to be written. Waits while two transfers run.
    ///
    /// Without `partial` it is a new file, made with the rights 0600: it is an error if the name is taken,
    /// by a link too. With it the upload goes on at its `offset` in the file that an earlier one left
    /// ([`Upload::partial`]).
    ///
    /// # Going on, where others may write
    ///
    /// Version 3 follows links when it opens a file, and has no way not to (draft section 6.3 has no such
    /// flag). In a folder where somebody else may write, such as `/tmp`, they could put a link to a file
    /// of the user's in the place of the partial one, and it would be written over. So `path` is looked
    /// at first without following it (`SSH_FXP_LSTAT`), and has to be a regular file with the owner, a size
    /// and a time the partial one can have. After it was opened, the open file (`SSH_FXP_FSTAT`) has to be
    /// the one that was looked at, in kind, size, owner and time. Nothing was written until then, and
    /// opening alone changes nothing. Anything else is [`FileError::Changed`]: start again with a new file
    /// of another name, and leave alone what is there.
    ///
    /// What is left: somebody who puts a link, or a second name (a hard link), of a file of the user's there
    /// whose owner, size and time all are what they should be; and somebody who puts a pipe there
    /// between the look and the opening, which stops the file service until [`FileError::Timeout`].
    ///
    /// # Errors
    ///
    /// [`FileError::Exists`]; [`FileError::Changed`]; or what the server says.
    pub async fn put(&self, path: &[u8], partial: Option<Partial>) -> Result<Upload, FileError> {
        check_path(path)?;
        let permit = self.transfer().await?;
        if let Some(partial) = partial {
            return self.go_on(path, partial, permit).await;
        }
        let request = Request::Open {
            path,
            flags: open::WRITE | open::CREATE | open::EXCLUSIVE,
            mode: Some(ARRIVING),
        };
        let opened = self.ask(&request, None).await?.handle();
        let handle = self.or_exists(opened, path).await?;
        // Only to know it again after a loss. The file is made by now, so a failure is not told here: it
        // would leave a file behind that nobody knows of. If the service is over, the next call says so.
        let attributes = match self.file_stat(&handle).await {
            Ok(reply) => reply.attributes().ok(),
            Err(_) => None,
        };
        Upload::new(self.clone(), path, handle, 0, attributes, permit)
    }

    /// See [`Files::put`].
    async fn go_on(
        &self,
        path: &[u8],
        partial: Partial,
        permit: OwnedSemaphorePermit,
    ) -> Result<Upload, FileError> {
        // A name that is gone is another thing by now too. And without these two requests nothing can be
        // known again.
        let or_changed = |error| match error {
            FileError::NotFound | FileError::NotSupported => FileError::Changed,
            error => error,
        };
        let found = self.ask(&Request::LinkStat { path }, None).await?;
        let found = found.attributes().map_err(or_changed)?;
        if !partial.can_be(&found) {
            return Err(FileError::Changed);
        }
        let request = Request::Open {
            path,
            flags: open::WRITE,
            mode: None,
        };
        let opened = self.ask(&request, None).await?;
        let handle = opened.handle().map_err(or_changed)?;
        // Never by the path, as `what_is_open` does where it must: that would be asked of a link again.
        let opened = self.file_stat(&handle).await?;
        let opened = opened.attributes().map_err(or_changed)?;
        if !same_file(&found, &opened) {
            return Err(FileError::Changed);
        }
        let offset = partial.offset;
        Upload::new(self.clone(), path, handle, offset, Some(opened), permit)
    }

    /// Asks and waits for the answer.
    pub(crate) async fn ask(
        &self,
        request: &Request<'_>,
        handle: Option<&Arc<Handle>>,
    ) -> Answered {
        self.post(request, handle).await?.answer().await
    }

    /// Asks. Waits only until the request has its place in the queue.
    ///
    /// `handle` is the one in the request: it stays open until the request was sent.
    pub(crate) async fn post(
        &self,
        request: &Request<'_>,
        handle: Option<&Arc<Handle>>,
    ) -> Result<Waiting, FileError> {
        let place = self.jobs.reserve().await.map_err(|_| FileError::Ended)?;
        let mut packet = Vec::new();
        encode(request, 0, &mut packet);
        let closes = matches!(request, Request::Close { .. });
        let waits_for_disk = closes || matches!(request, Request::Sync { .. });
        let (reply, waiting) = oneshot::channel();
        place.send(Job(Work::Ask(Ask {
            packet,
            expects: request.expects(),
            patience: if waits_for_disk {
                self.flush
            } else {
                self.answer
            },
            handle: handle.cloned(),
            closes,
            reply,
        })));
        Ok(Waiting(waiting))
    }

    /// Flushes a file to the server's disk, where the server can.
    pub(crate) async fn sync(&self, handle: &Arc<Handle>) -> Result<(), FileError> {
        if !self.can.fsync {
            return Ok(());
        }
        let request = Request::Sync {
            handle: handle.bytes(),
        };
        match self.ask(&request, Some(handle)).await?.done() {
            Err(FileError::NotSupported) => Ok(()),
            done => done,
        }
    }

    /// Replaces a failure without a reason by [`FileError::NoSpace`], if the disk of this file has less
    /// room than `length`.
    pub(crate) async fn or_no_space(
        &self,
        error: FileError,
        handle: &Arc<Handle>,
        length: u64,
    ) -> FileError {
        if !error.is_vague() || !self.can.fstatvfs {
            return error;
        }
        let request = Request::Room {
            handle: handle.bytes(),
        };
        match self.ask(&request, Some(handle)).await {
            Ok(Reply::Room(room)) if room.bytes() < length => FileError::NoSpace,
            _ => error,
        }
    }

    /// Asks where the link at `path` leads: `SSH_FXP_READLINK` and `SSH_FXP_STAT`.
    async fn ask_of_link(&self, path: &[u8]) -> Result<LinkAnswers, FileError> {
        Ok(LinkAnswers {
            link: self.post(&Request::ReadLink { path }, None).await?,
            target: self.post(&Request::Stat { path }, None).await?,
        })
    }

    /// Looks where the links among `entries` of `folder` lead, 32 at a time. What the server does not
    /// tell of one stays open; only the end of the file service is an error.
    pub(crate) async fn follow_links(
        &self,
        folder: &[u8],
        entries: &mut [Entry],
    ) -> Result<(), FileError> {
        let mut links: Vec<&mut Entry> =
            entries.iter_mut().filter(|entry| entry.is_link()).collect();
        for group in links.chunks_mut(LINKS) {
            let mut asked = Vec::with_capacity(group.len());
            for link in group.iter() {
                let path = join(folder, &link.name);
                asked.push(if path.len() > MAX_PATH {
                    None
                } else {
                    Some(self.ask_of_link(&path).await?)
                });
            }
            for (link, answers) in group.iter_mut().zip(asked) {
                if let Some(answers) = answers {
                    answers.answered(link).await?;
                }
            }
        }
        Ok(())
    }

    async fn transfer(&self) -> Result<OwnedSemaphorePermit, FileError> {
        Arc::clone(&self.transfers)
            .acquire_owned()
            .await
            .map_err(|_| FileError::Ended)
    }

    /// What an open file is. By its handle, so that it is the one that was opened whatever happened to
    /// its path; by the path where a server cannot do that.
    async fn what_is_open(
        &self,
        handle: &Arc<Handle>,
        path: &[u8],
    ) -> Result<Attributes, FileError> {
        match self.file_stat(handle).await?.attributes() {
            Err(FileError::NotSupported) => {
                self.ask(&Request::Stat { path }, None).await?.attributes()
            }
            attributes => attributes,
        }
    }

    async fn file_stat(&self, handle: &Arc<Handle>) -> Answered {
        let request = Request::FileStat {
            handle: handle.bytes(),
        };
        self.ask(&request, Some(handle)).await
    }

    /// Replaces a failure without a reason by [`FileError::Exists`], if something is at `path`.
    async fn or_exists<T>(&self, done: Result<T, FileError>, path: &[u8]) -> Result<T, FileError> {
        if !done.as_ref().is_err_and(FileError::is_vague) {
            return done;
        }
        match self.ask(&Request::LinkStat { path }, None).await {
            Ok(Reply::Attributes(_)) => Err(FileError::Exists),
            _ => done,
        }
    }

    async fn rename_only(&self, from: &[u8], to: &[u8]) -> Result<(), FileError> {
        let renamed = self.ask(&Request::Rename { from, to }, None).await?;
        self.or_exists(renamed.done(), to).await
    }

    /// See [`Files::rename`].
    async fn replace_in_steps(&self, from: &[u8], to: &[u8]) -> Result<Renamed, FileError> {
        if from == to {
            return Ok(Renamed { left_behind: None });
        }
        // Nothing is moved aside for a file that is not there.
        self.ask(&Request::LinkStat { path: from }, None)
            .await?
            .attributes()?;
        let there = self.ask(&Request::LinkStat { path: to }, None).await?;
        match there.attributes() {
            Ok(there) if Kind::of(&there) == Kind::Folder => return Err(FileError::Exists),
            Ok(_) => {}
            Err(FileError::NotFound) => {
                self.rename_only(from, to).await?;
                return Ok(Renamed { left_behind: None });
            }
            Err(error) => return Err(error),
        }
        let aside = self.move_aside(to).await?;
        let Err(why) = self.rename_only(from, to).await else {
            let removed = self.remove(&aside, false).await;
            return Ok(Renamed {
                left_behind: removed.is_err().then_some(aside),
            });
        };
        match self.rename_only(&aside, to).await {
            Ok(()) => Err(why),
            Err(_) => Err(FileError::Displaced {
                at: aside,
                why: Box::new(why),
            }),
        }
    }

    /// Gives what is at `path` a name nobody has, in the same folder.
    async fn move_aside(&self, path: &[u8]) -> Result<Vec<u8>, FileError> {
        for number in 0..NAMES_ASIDE {
            let aside = name_aside(path, number);
            check_path(&aside)?;
            match self.rename_only(path, &aside).await {
                Ok(()) => return Ok(aside),
                Err(FileError::Exists) => {}
                Err(error) => return Err(error),
            }
        }
        Err(FileError::Exists)
    }
}

/// What was asked about a link.
struct LinkAnswers {
    link: Waiting,
    target: Waiting,
}

impl LinkAnswers {
    /// Enters the answers; what the server does not tell stays open.
    async fn answered(mut self, entry: &mut Entry) -> Result<(), FileError> {
        entry.link = match self.link.answer().await {
            Ok(Reply::Path(link)) => Some(link.0),
            Err(FileError::Ended) => return Err(FileError::Ended),
            _ => None,
        };
        let to = match self.target.answer().await {
            Ok(Reply::Attributes(target)) => match Kind::of(&target) {
                Kind::File => LinkTo::File,
                Kind::Folder => LinkTo::Folder,
                Kind::Link { .. } | Kind::Other => LinkTo::Unknown,
            },
            Ok(Reply::Status {
                code: status::NO_SUCH_FILE | status::NO_SUCH_PATH,
                ..
            }) => LinkTo::Nothing,
            Err(FileError::Ended) => return Err(FileError::Ended),
            _ => LinkTo::Unknown,
        };
        entry.kind = Kind::Link { to };
        Ok(())
    }
}

fn check_path(path: &[u8]) -> Result<(), FileError> {
    if path.is_empty() || path.len() > MAX_PATH || path.contains(&0) {
        Err(FileError::BadPath)
    } else {
        Ok(())
    }
}

fn check_file(attributes: &Attributes) -> Result<(), FileError> {
    if may_be_a_file(attributes) {
        Ok(())
    } else {
        Err(FileError::NotAFile)
    }
}

/// The path of `name` in `folder`.
fn join(folder: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = folder.to_vec();
    if !folder.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    path
}

/// A path without the slashes at its end, in two: its folder with the slash, and its last part.
fn split(path: &[u8]) -> (&[u8], &[u8]) {
    let end = path.iter().rposition(|byte| *byte != b'/');
    let path = &path[..end.map_or(0, |last| last + 1)];
    let name = path.iter().rposition(|byte| *byte == b'/');
    path.split_at(name.map_or(0, |slash| slash + 1))
}

fn name_of(path: &[u8]) -> &[u8] {
    split(path).1
}

/// Where a file lies while another takes its place: `.report.pdf.0.old` beside `report.pdf`.
fn name_aside(path: &[u8], number: u8) -> Vec<u8> {
    let (folder, name) = split(path);
    let mut end = name.len().min(KEPT_OF_NAME);
    // Not in the middle of a character, where the name is UTF-8 and was cut.
    while end < name.len() && end > 0 && name[end] & 0xc0 == 0x80 {
        end -= 1;
    }
    let mut aside = folder.to_vec();
    aside.push(b'.');
    aside.extend_from_slice(&name[..end]);
    aside.extend_from_slice(format!(".{number}.old").as_bytes());
    aside
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_split_at_its_last_part() {
        for (path, folder, name) in [
            ("/srv/www/a.txt", "/srv/www/", "a.txt"),
            ("/srv/www/", "/srv/", "www"),
            ("a.txt", "", "a.txt"),
            ("/", "", ""),
            ("///", "", ""),
            ("/a", "/", "a"),
        ] {
            let (found_folder, found_name) = split(path.as_bytes());
            assert_eq!(found_folder, folder.as_bytes(), "{path}");
            assert_eq!(found_name, name.as_bytes(), "{path}");
        }
    }

    #[test]
    fn a_name_is_joined_with_one_slash() {
        assert_eq!(join(b"/", b"etc"), b"/etc");
        assert_eq!(join(b"/srv", b"www"), b"/srv/www");
        assert_eq!(join(b"/srv/", b"www"), b"/srv/www");
    }

    #[test]
    fn a_name_aside_stays_in_its_folder_and_short() {
        assert_eq!(name_aside(b"/srv/report.pdf", 0), b"/srv/.report.pdf.0.old");
        assert_eq!(name_aside(b"report.pdf", 3), b".report.pdf.3.old");
        let long = "ğ".repeat(127);
        let aside = name_aside(format!("/srv/a{long}").as_bytes(), 9);
        let name = name_of(&aside);
        assert!(name.len() <= 255);
        assert!(std::str::from_utf8(name).is_ok());
    }

    #[test]
    fn what_is_no_path_is_refused() {
        for path in [&b""[..], b"/srv/\0", &[b'a'; MAX_PATH + 1]] {
            assert_eq!(check_path(path), Err(FileError::BadPath));
        }
        assert_eq!(check_path(&[b'a'; MAX_PATH]), Ok(()));
    }
}
