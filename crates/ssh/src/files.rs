//! The server's files: SFTP in a channel of its own, and what the main process wants of it (docs/SSH.md
//! section 9).
//!
//! The protocol is `asya-connect-sftp`. Here are the jobs: each is a task, and each has **exactly one end**,
//! whatever happens: what was asked for, or [`FileEvent::Trouble`]. Also one that is told to stop, whose
//! local file is closed by then, and one that the connection was lost under.
//!
//! A transfer moves bytes between the server and one file that the main process opened. Nothing here knows
//! that file's name, and nothing here opens another.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::fs::File;
use std::pin::pin;
use std::time::Duration;

use asya_connect_sftp as sftp;
use asya_connect_sftp::{Client, ClientLimits, FileError, ServerInfo, SftpError, Upload};
use asya_connect_ssh_wire::{
    ChannelRefused, Extensions, FileCommand, FileEvent, FileFailure, JobId, Limits, LinkTo,
    MAX_PAGE_ENTRIES, Mark, NoSftp, NoteCode, Partial, Plain, RemoteEntry, RemoteKind, RemoteName,
    RemotePath, SshEvent,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

use crate::Out;
use crate::channels::{Opener, Over, Pumped};
use crate::disk::{Disk, Local};

/// The subsystem (RFC 4254 section 6.5).
const SFTP: &str = "sftp";

/// What the main process wants and the service has not taken yet. It takes everything at once.
const ORDERS: usize = 16;

/// The most jobs at once, those that wait for their turn and listings that wait for their next page among
/// them.
const MAX_JOBS: usize = 128;

/// Between two words on how far a transfer is.
const PROGRESS: Duration = Duration::from_millis(250);

/// How long the end of a connection waits for its jobs.
const SETTLE: Duration = Duration::from_millis(500);

/// How much later than the end of the file service the end of its connection may be seen.
const SAME_END: Duration = Duration::from_millis(100);

/// The rights that a file or a folder can be made with. Never set-user-ID and its kind (docs/SSH.md section
/// 9.3).
const PLAIN_RIGHTS: u32 = 0o777;

/// Where a file service begins that does not tell its home folder: a path that does not begin with a slash
/// counts from there (draft-ietf-secsh-filexfer-02 section 6.2).
const HOME: &[u8] = b".";

/// A command, and the file that came beside it.
struct Order {
    command: FileCommand,
    file: Option<File>,
}

struct Service {
    orders: mpsc::Sender<Order>,
    task: JoinHandle<()>,
}

/// The files of a session.
pub(crate) struct Files {
    out: Out,
    opener: Opener,
    disk: Disk,
    service: Option<Service>,
}

impl Files {
    pub(crate) fn new(out: Out, opener: Opener, disk: Disk) -> Self {
        Self {
            out,
            opener,
            disk,
            service: None,
        }
    }

    pub(crate) async fn take(&mut self, command: FileCommand, file: Option<File>) {
        if command == FileCommand::Open {
            self.open();
            return;
        }
        let order = Order { command, file };
        let left = match &self.service {
            Some(service) => service.orders.send(order).await.err().map(|left| left.0),
            None => Some(order),
        };
        if let Some(order) = left {
            refuse(order, &self.out, &self.disk).await;
        }
    }

    fn open(&mut self) {
        if let Some(service) = &self.service
            && !service.orders.is_closed()
        {
            // It runs, or is beginning, and has said so or will.
            return;
        }
        let (orders, taken) = mpsc::channel(ORDERS);
        let (opener, out, disk) = (self.opener.clone(), self.out.clone(), self.disk.clone());
        let task = tokio::spawn(serve(opener, out, disk, taken));
        self.service = Some(Service { orders, task });
    }

    /// After the connection was lost: waits until the jobs said so, which a slow disk can hold up.
    pub(crate) async fn settle(&mut self) {
        if let Some(service) = &mut self.service
            && timeout(SETTLE, &mut service.task).await.is_ok()
        {
            self.service = None;
        }
    }
}

/// The job that a command begins. `None` for those about one that is there.
fn begins(command: &FileCommand) -> Option<JobId> {
    match command {
        FileCommand::Open | FileCommand::More { .. } | FileCommand::Stop { .. } => None,
        command => command.job(),
    }
}

/// How a job ends that got nowhere.
fn trouble(job: JobId, what: FileFailure) -> FileEvent {
    FileEvent::Trouble {
        job,
        what,
        bytes: 0,
        partial: None,
    }
}

async fn say(out: &Out, event: FileEvent) {
    // If nobody listens, the session is at its end.
    let _ = out.send(SshEvent::Files(event)).await;
}

/// Ends a job that no file service takes.
async fn refuse(order: Order, out: &Out, disk: &Disk) {
    end_unbegun(order, FileFailure::Lost, out, disk).await;
}

async fn end_unbegun(order: Order, why: FileFailure, out: &Out, disk: &Disk) {
    let Order { command, file } = order;
    let Some(job) = begins(&command) else {
        return;
    };
    // What the other side can go on with is there as it was.
    let (bytes, partial) = match &command {
        FileCommand::Get { offset, .. } => (*offset, None),
        FileCommand::Put { partial, .. } => (partial.map_or(0, |partial| partial.offset), *partial),
        _ => (0, None),
    };
    if let Some(file) = file {
        let _ = Local::new(disk.clone(), file, 0).close().await;
    }
    let what = why;
    say(
        out,
        FileEvent::Trouble {
            job,
            what,
            bytes,
            partial,
        },
    )
    .await;
}

/// Runs the file service of the connection of now, until one of the two ends.
async fn serve(opener: Opener, out: Out, disk: Disk, mut orders: mpsc::Receiver<Order>) {
    let over = opener.line().map(|line| line.over);
    let why = match &over {
        Some(over) => run(&opener, over, &out, &disk, &mut orders).await,
        None => Some(NoSftp::Ended),
    };
    // From here on nothing is taken, so that another service can begin.
    orders.close();
    while let Some(order) = orders.recv().await {
        refuse(order, &out, &disk).await;
    }
    let Some(why) = why else {
        return;
    };
    // The end of the connection is told by itself, and says more.
    if let Some(over) = &over
        && timeout(SAME_END, over.wait()).await.is_ok()
    {
        return;
    }
    say(&out, FileEvent::Failed { why }).await;
}

/// Why it is over; `None` if nobody wants it any more.
async fn run(
    opener: &Opener,
    over: &Over,
    out: &Out,
    disk: &Disk,
    orders: &mut mpsc::Receiver<Order>,
) -> Option<NoSftp> {
    let (client, server) = tokio::select! {
        begun = begin(opener) => match begun {
            Ok(begun) => begun,
            Err(why) => return Some(why),
        },
        () = refuse_all(orders, out, disk) => return None,
        () = over.wait() => return Some(NoSftp::Ended),
    };
    let (files, requests) = client.files();
    let mut jobs = Jobs {
        files,
        out: out.clone(),
        disk: disk.clone(),
        running: JoinSet::new(),
        known: HashMap::new(),
    };
    let why = {
        let mut running = pin!(client.run(requests));
        let home = tokio::select! {
            home = jobs.files.real_path(HOME) => home,
            end = &mut running => return Some(ended(&end)),
            () = refuse_all(orders, out, disk) => return None,
            () = over.wait() => return Some(NoSftp::Ended),
        };
        let home = match home {
            Ok(home) => path(home),
            Err(FileError::Ended) => return Some(NoSftp::Ended),
            Err(FileError::Timeout) => return Some(NoSftp::NoAnswer),
            Err(_) => None,
        };
        let Some(home) = home.or_else(|| path(HOME.to_vec())) else {
            return Some(NoSftp::Ended);
        };
        let code = NoteCode::SftpVersion(server.version);
        let _ = out.send(SshEvent::Note { code }).await;
        say(out, ready(&server, home)).await;
        loop {
            tokio::select! {
                order = orders.recv() => match order {
                    Some(order) => jobs.take(order).await,
                    None => return None,
                },
                Some(done) = jobs.running.join_next() => {
                    // An error is a fault of ours in the task, which the process does not outlive.
                    if let Ok(job) = done {
                        jobs.known.remove(&job);
                    }
                }
                end = &mut running => break ended(&end),
                () = over.wait() => break NoSftp::Ended,
            }
        }
        // The client is dropped here, and every request with it.
    };
    jobs.end().await;
    Some(why)
}

/// While there is no service yet, every job is refused. Returns when nobody commands any more.
async fn refuse_all(orders: &mut mpsc::Receiver<Order>, out: &Out, disk: &Disk) {
    while let Some(order) = orders.recv().await {
        refuse(order, out, disk).await;
    }
}

async fn begin(opener: &Opener) -> Result<(Client<Pumped>, ServerInfo), NoSftp> {
    let channel = opener.subsystem(SFTP).await.map_err(|why| match why {
        ChannelRefused::TooSlow => NoSftp::NoAnswer,
        ChannelRefused::NoConnection => NoSftp::Ended,
        ChannelRefused::Prohibited
        | ChannelRefused::ConnectFailed
        | ChannelRefused::UnknownType
        | ChannelRefused::Shortage
        | ChannelRefused::Other => NoSftp::Refused,
    })?;
    Client::start(channel, ClientLimits::default())
        .await
        .map_err(|end| ended(&end))
}

fn ended(end: &SftpError) -> NoSftp {
    match end {
        SftpError::NoAnswer => NoSftp::NoAnswer,
        SftpError::NotSftp { text } => NoSftp::NotSftp { text: *text },
        SftpError::TooOld { version } => NoSftp::TooOld { version: *version },
        SftpError::Broken(_) => NoSftp::NotSftp { text: false },
        SftpError::Ended | SftpError::Io(_) | SftpError::Unneeded => NoSftp::Ended,
    }
}

/// What the server can do. Where it says no limit of its own, or a larger one than ours, these are ours
/// already ([`sftp::Limits`]); the 1 is only so that none can be 0, which no message may have.
fn ready(server: &ServerInfo, home: RemotePath) -> FileEvent {
    let sftp::Limits {
        packet,
        read,
        write,
        handles,
    } = server.limits;
    FileEvent::Ready {
        version: server.version,
        limits: Limits {
            packet: packet.max(1),
            read: read.max(1),
            write: write.max(1),
            handles,
        },
        can: Extensions {
            posix_rename: server.can.posix_rename,
            fsync: server.can.fsync,
            hardlink: server.can.hardlink,
            statvfs: server.can.statvfs,
        },
        home,
    }
}

/// A job that runs.
struct Known {
    /// Used, or dropped, it ends the job.
    stop: oneshot::Sender<()>,
    /// For a listing: its next page is wanted.
    more: mpsc::Sender<()>,
}

/// What a job hears.
struct Ears {
    stop: oneshot::Receiver<()>,
    more: mpsc::Receiver<()>,
}

struct Jobs {
    files: sftp::Files,
    out: Out,
    disk: Disk,
    running: JoinSet<JobId>,
    known: HashMap<JobId, Known>,
}

impl Jobs {
    async fn take(&mut self, order: Order) {
        match &order.command {
            FileCommand::Stop { job } => {
                // One that is not there said its end already.
                if let Some(known) = self.known.remove(job) {
                    let _ = known.stop.send(());
                }
                return;
            }
            FileCommand::More { job } => {
                if let Some(known) = self.known.get(job) {
                    // Asked for twice before it came, it is still one page.
                    let _ = known.more.try_send(());
                }
                return;
            }
            _ => {}
        }
        let Some(job) = begins(&order.command) else {
            return;
        };
        if self.running.len() >= MAX_JOBS {
            end_unbegun(order, FileFailure::Busy, &self.out, &self.disk).await;
            return;
        }
        if self.known.contains_key(&job) {
            // The number is taken, and a word on it would be taken for the end of the one that runs.
            return;
        }
        let (stop, stopped) = oneshot::channel();
        let (more, wanted) = mpsc::channel(1);
        self.known.insert(job, Known { stop, more });
        let ears = Ears {
            stop: stopped,
            more: wanted,
        };
        let (files, out, disk) = (self.files.clone(), self.out.clone(), self.disk.clone());
        self.running.spawn(async move {
            let end = work(job, order, &files, &out, &disk, ears).await;
            // What it had open on the server is closed before its end is said.
            drop(files);
            say(&out, end).await;
            job
        });
    }

    /// Ends all of them, and waits until each has said so.
    async fn end(mut self) {
        self.known.clear();
        while self.running.join_next().await.is_some() {}
    }
}

/// Does one job. What it gives is the job's end.
async fn work(
    job: JobId,
    order: Order,
    files: &sftp::Files,
    out: &Out,
    disk: &Disk,
    ears: Ears,
) -> FileEvent {
    let Ears { mut stop, more } = ears;
    let Order { command, file } = order;
    let transfer = |file, offset| Transfer {
        job,
        files,
        out,
        local: Local::new(disk.clone(), file, offset),
    };
    match (command, file) {
        (
            FileCommand::Get {
                path,
                offset,
                expected,
                ..
            },
            Some(file),
        ) => {
            let expected = expected.map(|Mark { size, modified }| sftp::Mark { size, modified });
            transfer(file, offset)
                .download(&path, offset, expected, &mut stop)
                .await
        }
        (
            FileCommand::Put {
                path,
                partial,
                mode,
                modified,
                ..
            },
            Some(file),
        ) => {
            transfer(file, partial.map_or(0, |partial| partial.offset))
                .upload(&path, partial, (mode, modified), &mut stop)
                .await
        }
        // The worker looked at what came beside a command.
        (FileCommand::Get { .. } | FileCommand::Put { .. }, None) => {
            trouble(job, FileFailure::NotAFile)
        }
        (command, _) => {
            let asking = async {
                match &command {
                    FileCommand::List { path, .. } => list(job, path, files, out, more).await,
                    command => ask(job, command, files).await,
                }
            };
            let end = tokio::select! {
                end = asking => end,
                _ = &mut stop => Err(FileFailure::Lost),
            };
            end.unwrap_or_else(|what| trouble(job, what))
        }
    }
}

/// What is one question and one answer.
async fn ask(
    job: JobId,
    command: &FileCommand,
    files: &sftp::Files,
) -> Result<FileEvent, FileFailure> {
    let mut left_behind = None;
    match command {
        FileCommand::Look {
            path: what, follow, ..
        } => {
            let found = files.look(what, *follow).await.map_err(failure)?;
            let entry = entry(found).ok_or(FileFailure::BadPath)?;
            return Ok(FileEvent::Found { job, entry });
        }
        FileCommand::Real { path: what, .. } => {
            let real = files.real_path(what).await.map_err(failure)?;
            let path = path(real).ok_or(FileFailure::Nonsense)?;
            return Ok(FileEvent::RealPath { job, path });
        }
        FileCommand::MakeFolder {
            path: what, mode, ..
        } => files.make_folder(what, mode & PLAIN_RIGHTS).await,
        FileCommand::Rename {
            from, to, replace, ..
        } => files.rename(from, to, *replace).await.map(|renamed| {
            left_behind = renamed.left_behind.and_then(path);
        }),
        FileCommand::Remove {
            path: what, folder, ..
        } => files.remove(what, *folder).await,
        FileCommand::Set {
            path: what,
            follow,
            mode,
            modified,
            ..
        } => {
            let mode = mode.map(|mode| mode & PLAIN_RIGHTS);
            files.set(what, *follow, mode, *modified).await
        }
        FileCommand::Open
        | FileCommand::List { .. }
        | FileCommand::More { .. }
        | FileCommand::Get { .. }
        | FileCommand::Put { .. }
        | FileCommand::Stop { .. } => return Err(FileFailure::NotSupported),
    }
    .map_err(failure)?;
    Ok(FileEvent::Done {
        job,
        bytes: 0,
        mode_refused: false,
        modified_refused: false,
        left_behind,
    })
}

/// Lists a folder page by page, each only when it is wanted. Gives the last one.
async fn list(
    job: JobId,
    folder: &RemotePath,
    files: &sftp::Files,
    out: &Out,
    mut more: mpsc::Receiver<()>,
) -> Result<FileEvent, FileFailure> {
    let mut listing = files.list(folder).await.map_err(failure)?;
    // What came from the server and did not fit the page before.
    let mut waiting = VecDeque::new();
    let mut complete = false;
    let (mut left_out, mut unread) = (false, false);
    loop {
        if waiting.is_empty() && !complete {
            let page = listing.next(MAX_PAGE_ENTRIES).await.map_err(failure)?;
            complete = page.last;
            for found in page.entries {
                match listed(found) {
                    Some(entry) => {
                        if is_unread_link(&entry) && !std::mem::replace(&mut unread, true) {
                            note(out, NoteCode::LinksNotRead).await;
                        }
                        waiting.push_back(entry);
                    }
                    None => {
                        if !std::mem::replace(&mut left_out, true) {
                            note(out, NoteCode::ListingCut).await;
                        }
                    }
                }
            }
        }
        let page =
            FileEvent::page(job, &mut waiting, complete).map_err(|_| FileFailure::Nonsense)?;
        if matches!(page, FileEvent::Page { last: true, .. }) {
            return Ok(page);
        }
        say(out, page).await;
        more.recv().await.ok_or(FileFailure::Lost)?;
    }
}

async fn note(out: &Out, code: NoteCode) {
    let _ = out.send(SshEvent::Note { code }).await;
}

fn is_unread_link(entry: &RemoteEntry) -> bool {
    matches!(entry.kind, RemoteKind::Link { .. }) && entry.link.is_none()
}

/// A path of the server's, if it is one that can be used again: not empty, without a NUL, not too long.
fn path(bytes: Vec<u8>) -> Option<RemotePath> {
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    RemotePath::new(bytes).ok()
}

/// An entry as the main process takes it. `None` if its name is longer than any file system has.
///
/// The name is the server's, and nothing says that it is fit for this computer. That is for whoever makes a
/// file of it.
fn entry(found: sftp::Entry) -> Option<RemoteEntry> {
    if found.name.iter().any(|byte| matches!(byte, b'/' | 0)) {
        return None;
    }
    Some(RemoteEntry {
        name: RemoteName::new(found.name).ok()?,
        kind: match found.kind {
            sftp::Kind::File => RemoteKind::File,
            sftp::Kind::Folder => RemoteKind::Folder,
            sftp::Kind::Link { to } => RemoteKind::Link {
                to: match to {
                    sftp::LinkTo::File => LinkTo::File,
                    sftp::LinkTo::Folder => LinkTo::Folder,
                    sftp::LinkTo::Nothing => LinkTo::Nothing,
                    sftp::LinkTo::Unknown => LinkTo::Unknown,
                },
            },
            sftp::Kind::Other => RemoteKind::Other,
        },
        size: found.size,
        mode: found.mode,
        uid: found.uid,
        gid: found.gid,
        modified: found.modified,
        link: found.link.and_then(path),
    })
}

/// An entry of a folder, where no name is empty or stands for a folder that is there anyway.
fn listed(found: sftp::Entry) -> Option<RemoteEntry> {
    entry(found).filter(|entry| !matches!(entry.name.as_slice(), b"" | b"." | b".."))
}

/// Why something failed, in the words of the main process.
fn failure(error: FileError) -> FileFailure {
    match error {
        FileError::NotFound => FileFailure::NotFound,
        FileError::Denied => FileFailure::Denied,
        FileError::Exists => FileFailure::Exists,
        FileError::NoSpace => FileFailure::NoSpace,
        FileError::NotSupported => FileFailure::NotSupported,
        FileError::Changed => FileFailure::Changed,
        FileError::Short { stated, arrived } if arrived < stated => {
            FileFailure::Short { stated, arrived }
        }
        FileError::NotAFile => FileFailure::NotAFile,
        FileError::TooLarge { most } => FileFailure::TooLarge { most },
        FileError::BadPath => FileFailure::BadPath,
        FileError::Busy => FileFailure::Busy,
        FileError::Timeout => FileFailure::Timeout,
        FileError::Ended => FileFailure::Lost,
        FileError::Nonsense | FileError::Short { .. } => FileFailure::Nonsense,
        // Where the old file is matters more than why. If that is no path, only why is left.
        FileError::Displaced { at, why } => match path(at) {
            Some(at) => FileFailure::Displaced { at },
            None => failure(*why),
        },
        FileError::Server { code, text } => FileFailure::Server {
            code,
            text: Plain::new(text.as_str()),
        },
    }
}

fn to_sftp(partial: Partial) -> sftp::Partial {
    let Partial {
        offset,
        sent,
        owner,
        modified,
    } = partial;
    sftp::Partial {
        offset,
        sent,
        owner,
        modified,
    }
}

fn from_sftp(partial: sftp::Partial) -> Partial {
    let sftp::Partial {
        offset,
        sent,
        owner,
        modified,
    } = partial;
    Partial {
        offset,
        sent,
        owner,
        modified,
    }
}

/// One file on its way.
struct Transfer<'a> {
    job: JobId,
    files: &'a sftp::Files,
    out: &'a Out,
    local: Local,
}

impl Transfer<'_> {
    /// From the server into the local file.
    async fn download(
        mut self,
        path: &RemotePath,
        offset: u64,
        expected: Option<sftp::Mark>,
        stop: &mut oneshot::Receiver<()>,
    ) -> FileEvent {
        let received = tokio::select! {
            received = self.receive(path, offset, expected) => received,
            never = self.tell_progress() => match never {},
            _ = stop => Err(FileFailure::Lost),
        };
        // Whatever came is written and the file is closed before anything is said, after an error too: it is
        // gone on with from there.
        let closed = self.local.close().await;
        match received.and(closed) {
            Ok(()) => FileEvent::Done {
                job: self.job,
                bytes: self.local.arrived(),
                mode_refused: false,
                modified_refused: false,
                left_behind: None,
            },
            Err(what) => FileEvent::Trouble {
                job: self.job,
                what,
                bytes: self.local.arrived(),
                partial: None,
            },
        }
    }

    async fn receive(
        &self,
        path: &RemotePath,
        offset: u64,
        expected: Option<sftp::Mark>,
    ) -> Result<(), FileFailure> {
        let got = self.files.get(path, offset, expected).await;
        let mut download = got.map_err(failure)?;
        self.local.go_to(offset, true).await?;
        while let Some(piece) = download.next().await.map_err(failure)? {
            // Waits for a slow disk, and then no more is asked of the server.
            self.local.write(piece).await?;
        }
        Ok(())
    }

    /// From the local file to the server.
    async fn upload(
        mut self,
        path: &RemotePath,
        partial: Option<Partial>,
        (mode, modified): (u32, Option<u32>),
        stop: &mut oneshot::Receiver<()>,
    ) -> FileEvent {
        let mut upload = None;
        let sent = tokio::select! {
            sent = self.send(path, partial, (mode, modified), &mut upload) => sent,
            never = self.tell_progress() => match never {},
            _ = stop => Err(FileFailure::Lost),
        };
        let left = match &upload {
            Some(upload) => {
                self.local.set_arrived(upload.arrived());
                upload.partial().map(from_sftp)
            }
            // It did not come to writing, so what an earlier one left is as it was, unless it is not that.
            None => partial.filter(|_| !matches!(sent, Err(FileFailure::Changed))),
        };
        // Closes the server's file, which may be removed or gone on with next.
        drop(upload);
        // It was only read, so nothing of it can fail now.
        let _ = self.local.close().await;
        match sent {
            Ok(finished) => FileEvent::Done {
                job: self.job,
                bytes: finished.length,
                mode_refused: finished.mode_refused,
                modified_refused: finished.modified_refused,
                left_behind: None,
            },
            Err(what) => FileEvent::Trouble {
                job: self.job,
                what,
                bytes: self.local.arrived(),
                partial: left,
            },
        }
    }

    async fn send(
        &self,
        path: &RemotePath,
        partial: Option<Partial>,
        (mode, modified): (u32, Option<u32>),
        place: &mut Option<Upload>,
    ) -> Result<sftp::Finished, FileFailure> {
        let opened = self.files.put(path, partial.map(to_sftp)).await;
        let upload = place.insert(opened.map_err(failure)?);
        self.local.go_to(upload.position(), false).await?;
        let mut next = self.local.read()?;
        loop {
            let piece = next.piece().await?;
            if piece.is_empty() {
                break;
            }
            // The next one is read while this one goes out.
            next = self.local.read()?;
            upload.write(&piece).await.map_err(failure)?;
            self.local.set_arrived(upload.arrived());
        }
        upload
            .finish(Some(mode & PLAIN_RIGHTS), modified)
            .await
            .map_err(failure)
    }

    /// Says how far it is, when that changed.
    async fn tell_progress(&self) -> Infallible {
        let mut told = self.local.arrived();
        loop {
            sleep(PROGRESS).await;
            let bytes = self.local.arrived();
            if bytes != told {
                told = bytes;
                let job = self.job;
                say(self.out, FileEvent::Progress { job, bytes }).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(name: &[u8]) -> sftp::Entry {
        sftp::Entry {
            name: name.to_vec(),
            kind: sftp::Kind::File,
            size: Some(1),
            mode: Some(0o104_755),
            uid: None,
            gid: None,
            modified: None,
            link: None,
        }
    }

    #[test]
    fn names_that_no_folder_has_are_left_out() {
        assert!(listed(found(b"report.pdf")).is_some());
        assert!(listed(found(&[b'x'; 1024])).is_some());
        for name in [
            &b""[..],
            b".",
            b"..",
            b"../../x",
            b"a/b",
            b"a\0b",
            &[b'x'; 1025],
        ] {
            assert!(listed(found(name)).is_none());
        }
        // `/` is looked at by itself, and has no name.
        assert!(entry(found(b"")).is_some());
    }

    #[test]
    fn a_link_leads_to_a_path_or_is_unread() {
        let link = |to: &[u8]| {
            let link = sftp::Entry {
                kind: sftp::Kind::Link {
                    to: sftp::LinkTo::Nothing,
                },
                link: Some(to.to_vec()),
                ..found(b"link")
            };
            listed(link).is_some_and(|entry| is_unread_link(&entry))
        };
        assert!(!link(b"/srv/there"));
        assert!(link(b"") && link(b"a\0") && link(&[b'x'; 4097]));
    }

    #[test]
    fn every_failure_can_be_sent() {
        for error in [
            FileError::NotFound,
            FileError::Short {
                stated: 5,
                arrived: 5,
            },
            FileError::Short {
                stated: 5,
                arrived: 4,
            },
            FileError::Displaced {
                at: Vec::new(),
                why: Box::new(FileError::Denied),
            },
            FileError::Displaced {
                at: b"/srv/.a.0.old".to_vec(),
                why: Box::new(FileError::Denied),
            },
            FileError::Server {
                code: 4,
                text: "\u{1b}[2J".into(),
            },
        ] {
            let event = SshEvent::Files(trouble(JobId(1), failure(error)));
            assert!(event.encode().is_ok(), "{event:?}");
        }
        let displaced = FileError::Displaced {
            at: Vec::new(),
            why: Box::new(FileError::Denied),
        };
        assert_eq!(failure(displaced), FileFailure::Denied);
    }

    #[test]
    fn what_an_upload_left_goes_there_and_back() {
        let partial = Partial {
            offset: 1,
            sent: 2,
            owner: Some((3, 4)),
            modified: Some(5),
        };
        assert_eq!(from_sftp(to_sftp(partial)), partial);
    }
}
