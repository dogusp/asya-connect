//! The user's sources, read and kept up to date away from the interface thread (ARCHITECTURE
//! section 3.1).
//!
//! Each source has one task on the core's runtime that owns its [`Source`]: it reads the folder,
//! watches it ([`Watcher`]: the system tells of changes on a local disk, a timer does on a network
//! one), and does
//! the writes the tree asks for (delete with Undo, rename, duplicate), one at a time, each on a
//! blocking thread, since a source on a network share can block for as long as its server takes.
//! After every read and write the task hands a [`SourceSnapshot`] to the interface, which never
//! touches the files.
//!
//! A deleted item stays recoverable in its folder (`Source::delete_connection`) while the
//! interface offers Undo; when the offer ends, or Asya Connect closes, it is removed for good. A
//! crash leaves it to `Source::sweep_leftovers`, which runs when the source is first read.
//!
//! An Undo that was asked for is never turned into a final delete (decided 2026-12-22): if it
//! cannot be done now (the source went offline or read-only), the item stays held, Undo stays
//! offered, and it is tried again whenever the source is read and may be written. If Asya Connect
//! closes first, the item is kept under a name no sweep removes (`Source::keep_for_restore`);
//! if the source cannot be written at all then, the Undo is kept on this computer instead
//! ([`Kept`]), and the source is not swept until it is done. Both are done at the next start,
//! as soon as the source may be written.
//!
//! Watching falls back to polling when the system cannot watch a folder (on Linux: no inotify
//! watches left); the fallback sticks, and the system is asked again only after [`WATCH_RETRY`],
//! twice as long after each failure up to [`WATCH_RETRY_MAX`], so a source never uses up what the
//! user has of it in a loop.
//!
//! **The list of sources can change while the program runs** ([`Library::set_sources`]). Each source has a
//! number that no other source of this run gets, so that nothing that is still on its way is taken for
//! another source's. One that is no longer listed ends as all do when Asya Connect closes: what it was
//! asked for before is done first, then its deleted items are brought back or made final.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asya_connect_model::{ConnectionId, Folder, SourceId, copy_name};
use asya_connect_sources::{
    Conflict, Deleted, Item, ItemPath, POLL_INTERVAL, Source, Synced, WatchMethod, Watcher,
    WriteError,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::view::message::{Ticket, isolate};

mod kept;
#[cfg(test)]
pub(crate) mod rights;
use crate::view::snapshot::SourceSnapshot;
use crate::view::tree::{DeleteRequest, DuplicateRequest, RenameRequest, RenameTarget};
pub use kept::{FILE_NAME as KEPT_FILE_NAME, Kept, KeptError};

/// How long a source is polled after the system could not watch it, before it is asked again.
pub const WATCH_RETRY: Duration = Duration::from_secs(5 * 60);

/// The longest wait between two tries, after it failed again and again.
pub const WATCH_RETRY_MAX: Duration = Duration::from_secs(60 * 60);

/// An activation of the window within this time of the last read of a source does not read it
/// again (the window coming to the front several times in a row reads a network share once).
pub const REFRESH_COALESCE: Duration = Duration::from_secs(2);

/// The name of the default source in the tree (DESIGN `main.png`).
pub const DEFAULT_SOURCE_NAME: &str = "My connections";

/// What the tree says when there is no folder for the default source: the system does not say where
/// the user's home folder is.
pub const NO_DATA_FOLDER: &str = "Asya Connect cannot find your home folder, so it has no place for \
                                  your connections. Sign out and in again, then start it again.";

/// A source to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceConfig {
    /// By what the settings know it, also when its name or folder changes.
    pub id: SourceId,
    /// The name the tree shows ("My connections").
    pub name: String,
    /// Its folder.
    pub root: PathBuf,
    /// Whether this is the default source, whose folder is made at first start
    /// (`asya_connect_sources::create_default_source`).
    pub default: bool,
}

/// What a source's task tells the interface.
#[derive(Clone, Debug)]
pub enum Event {
    /// The source as read now.
    Snapshot {
        /// Which source.
        source: usize,
        /// What it holds.
        snapshot: SourceSnapshot,
    },
    /// A request was done, or failed. Sent before the snapshot that shows its result.
    Outcome {
        /// Which source.
        source: usize,
        /// What happened.
        outcome: Outcome,
    },
}

/// What became of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Deleted, recoverably: [`Request::Undo`] brings it back, [`Request::Finish`] ends that.
    Deleted {
        /// What undoes it.
        ticket: Ticket,
        /// Its name, for the message.
        name: String,
        /// Where it was.
        path: ItemPath,
    },
    /// A delete asked for again was not needed: the item is already deleted, with its Undo
    /// offered.
    AlreadyDeleted {
        /// What was to be deleted.
        path: ItemPath,
    },
    /// A delete was not done; the message says why.
    NotDeleted {
        /// What was to be deleted.
        path: ItemPath,
        /// What happened and what to do.
        message: String,
    },
    /// The disk or its server stopped answering while the item was being deleted: nobody knows
    /// whether it was. It is held like a deleted one, and Undo brings it back if it was.
    DeleteNotKnown {
        /// What Undo undoes.
        ticket: Ticket,
        /// Its name, for the message.
        name: String,
        /// Where it was, or still is.
        path: ItemPath,
        /// What happened and what to do.
        message: String,
    },
    /// An Undo could not be done now. The item is still held: Undo with the same ticket tries
    /// again, and it is tried again by itself whenever the source can be written.
    UndoFailed {
        /// What Undo still undoes.
        ticket: Ticket,
        /// Its name, for the message.
        name: String,
        /// Why, in words.
        reason: String,
    },
    /// A delete was undone, at once or by a later try of Asya Connect's own.
    Restored {
        /// What it was the Undo of: it is done.
        ticket: Ticket,
        /// Where the item is again.
        path: ItemPath,
    },
    /// An Undo can never be done: there is nothing to bring back. Like [`Outcome::Restored`] it may
    /// come long after the Undo was asked for.
    UndoOver {
        /// What it was the Undo of: it is no longer offered.
        ticket: Ticket,
        /// What happened, in words.
        message: String,
    },
    /// A copy of a connection was saved.
    Duplicated {
        /// Where.
        path: ItemPath,
    },
    /// A connection or folder was renamed.
    Renamed {
        /// Where it is now (its file or directory follows its name).
        path: ItemPath,
    },
    /// Nothing was changed, and this says why, in words for the in-window message.
    Failed {
        /// What happened and what to do.
        message: String,
    },
}

/// What the interface asks a source's task to do.
#[derive(Clone, Debug)]
pub enum Request {
    /// Delete a connection or a folder, recoverably.
    Delete(DeleteRequest),
    /// Save a copy of a connection next to it.
    Duplicate(DuplicateRequest),
    /// Rename a connection or a folder.
    Rename(RenameRequest),
    /// Bring a deleted item back.
    Undo(u64),
    /// Remove a deleted item for good: its Undo is no longer offered. Ignored for an item
    /// whose Undo was asked for.
    Finish(u64),
    /// Read the folder again now.
    Refresh,
    /// The window came to the front: read the folder again, unless it was read in the last
    /// seconds ([`REFRESH_COALESCE`]; several activations in a row read a network share once).
    Activated,
}

/// Where a task's events go. Returns `false` once nobody listens any more.
pub type Sink = Arc<dyn Fn(Event) -> bool + Send + Sync>;

/// How the interface reaches the sources' tasks; cheap to clone.
#[derive(Clone, Debug)]
pub struct Client {
    /// Of every source that is listed, by its number.
    senders: Arc<Mutex<Senders>>,
    runtime: tokio::runtime::Handle,
}

type Senders = BTreeMap<usize, mpsc::UnboundedSender<Message>>;

impl Client {
    /// Sends `request` to the task of `source`. Returns `false` if there is no such source, or
    /// its task has ended.
    pub fn send(&self, source: usize, request: Request) -> bool {
        self.tell(source, Message::Request(request))
    }

    fn tell(&self, source: usize, message: Message) -> bool {
        self.senders()
            .get(&source)
            .is_some_and(|sender| sender.send(message).is_ok())
    }

    fn senders(&self) -> std::sync::MutexGuard<'_, Senders> {
        self.senders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends `request` to every source's task.
    pub fn send_all(&self, request: &Request) {
        for sender in self.senders().values() {
            // A task that ended has nothing to do.
            let _ = sender.send(Message::Request(request.clone()));
        }
    }

    /// The runtime the tasks run on, for the interface's own timers.
    #[must_use]
    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.runtime
    }
}

/// The running tasks.
pub struct Library {
    client: Client,
    kept: Option<Kept>,
    sink: Sink,
    /// The sources that are listed, by their numbers.
    running: BTreeMap<usize, Running>,
    /// Those that are not any more and have not ended yet.
    ending: Vec<Running>,
    /// The number of the next one.
    next: usize,
}

struct Running {
    config: SourceConfig,
    task: JoinHandle<()>,
}

/// A source as the tree shows it before it is read, in the order of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    /// Its number: of the source in every [`Event`], [`Client::send`] and [`Ticket`].
    pub source: usize,
    /// Its name.
    pub name: String,
}

/// What goes to a task.
#[derive(Debug)]
enum Message {
    Request(Request),
    /// The source is called this from now on.
    Name(String),
    /// Make every deleted item final and end.
    Shutdown,
}

impl Library {
    /// Starts one task per source on `runtime`; each reads its source and sends its first
    /// snapshot to `sink` as soon as it can. The sources have the numbers from 0 on.
    #[must_use]
    pub fn start(
        runtime: &tokio::runtime::Handle,
        sources: Vec<SourceConfig>,
        kept: Option<Kept>,
        sink: Sink,
    ) -> Self {
        let mut library = Self {
            client: Client {
                senders: Arc::default(),
                runtime: runtime.clone(),
            },
            kept,
            sink,
            running: BTreeMap::new(),
            ending: Vec::new(),
            next: 0,
        };
        library.set_sources(sources, true, |_| {});
        library
    }

    /// From now on these are the sources, in this order. One that is there already, in the same folder, goes
    /// on, perhaps under another name; one whose folder is another is read anew, under another number; the
    /// others begin. Those that are not in the list end: what they were asked for before is done first. When
    /// the list is not the `whole` one, as a part of it cannot be read, nothing is missing from it, and those
    /// stay, after the others.
    ///
    /// `show` is given what the tree shows from now on, before anything of a new source is sent to the sink.
    pub fn set_sources(
        &mut self,
        sources: Vec<SourceConfig>,
        whole: bool,
        show: impl FnOnce(Vec<Section>),
    ) {
        self.ending.retain(|source| !source.task.is_finished());
        let mut before = std::mem::take(&mut self.running);
        let mut listed: Vec<(usize, SourceConfig, bool)> = Vec::with_capacity(sources.len());
        for config in sources {
            // The folder, too: a source that could not be entered in the settings has another id later.
            let known = before
                .iter()
                .filter(|(_, source)| source.config.root == config.root)
                .max_by_key(|(_, source)| source.config.id == config.id)
                .map(|(number, _)| *number);
            let number = known.unwrap_or(self.next);
            if let Some(source) = known.and_then(|number| before.remove(&number)) {
                listed.push((number, config.clone(), false));
                let renamed = source.config.name != config.name;
                if renamed {
                    self.client.tell(number, Message::Name(config.name.clone()));
                }
                let task = source.task;
                self.running.insert(number, Running { config, task });
            } else {
                self.next += 1;
                listed.push((number, config, true));
            }
        }
        if !whole {
            for (number, source) in std::mem::take(&mut before) {
                // Moved, as far as can be read: that one is listed.
                let moved = listed
                    .iter()
                    .any(|(_, config, _)| config.id == source.config.id);
                if moved {
                    before.insert(number, source);
                } else {
                    listed.push((number, source.config.clone(), false));
                    self.running.insert(number, source);
                }
            }
        }
        let sections = listed.iter().map(|(number, config, _)| Section {
            source: *number,
            name: config.name.clone(),
        });
        show(sections.collect());
        for (number, source) in before {
            if let Some(sender) = self.client.senders().remove(&number) {
                let _ = sender.send(Message::Shutdown);
            }
            self.ending.push(source);
        }
        for (number, config, new) in listed {
            if new {
                self.begin(number, config);
            }
        }
    }

    fn begin(&mut self, number: usize, config: SourceConfig) {
        let (sender, receiver) = mpsc::unbounded_channel();
        self.client.senders().insert(number, sender);
        // Two tasks never have one folder at the same time: the one before ends first.
        let (before, ending) = std::mem::take(&mut self.ending)
            .into_iter()
            .partition::<Vec<_>, _>(|source| source.config.root == config.root);
        self.ending = ending;
        let reads = run(
            number,
            config.clone(),
            self.sink.clone(),
            self.kept.clone(),
            receiver,
        );
        let task = self.client.runtime.spawn(async move {
            for source in before {
                let _ = source.task.await;
            }
            reads.await;
        });
        self.running.insert(number, Running { config, task });
    }

    /// Whether no source is listed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.running.is_empty()
    }

    /// The handle the interface sends requests through.
    #[must_use]
    pub fn client(&self) -> Client {
        self.client.clone()
    }

    /// Brings back the deleted items whose Undo was asked for (or keeps them to be brought back
    /// at the next start), makes every other deleted item final, and ends the tasks, waiting at
    /// most `grace` for them. Returns whether they all ended in time.
    pub async fn shutdown(self, grace: Duration) -> bool {
        for sender in std::mem::take(&mut *self.client.senders()).into_values() {
            let _ = sender.send(Message::Shutdown);
        }
        let all = async {
            for source in self.running.into_values().chain(self.ending) {
                if let Err(error) = source.task.await {
                    tracing::warn!("a source's task ended badly: {error}");
                }
            }
        };
        tokio::time::timeout(grace, all).await.is_ok()
    }
}

/// One source's task.
struct Task {
    index: usize,
    config: SourceConfig,
    sink: Sink,
    /// `None` only while a blocking call holds it.
    source: Option<Source>,
    /// Undos asked for and not done yet, kept on this computer so a crash, a kill or a power
    /// loss cannot lose them.
    kept: Option<Kept>,
    /// Whether the Undos left from the last run were done and old leftovers swept.
    recovered: bool,
    /// The file of kept Undos could not be read (said once; nothing is swept meanwhile).
    kept_unreadable: bool,
    watcher: Option<Watcher>,
    /// Since when the system cannot watch the source and it is polled instead.
    fallback: Option<Fallback>,
    /// Deleted items while their Undo is offered, by ticket number.
    pending: HashMap<u64, Pending>,
    next_ticket: u64,
    /// Where the items are whose Undo was done, by ticket number: an Undo of one may be asked for again
    /// while the window does not know yet.
    restored: HashMap<u64, ItemPath>,
    /// The last snapshot sent, so an unchanged refresh sends nothing.
    last: Option<SourceSnapshot>,
    /// When the source was last read.
    last_refresh: Option<Instant>,
    /// Nobody listens any more.
    closed: bool,
}

/// What a delete was asked over: a connection's version, or a folder's contents.
type Shown = (
    Option<asya_connect_sources::Revision>,
    crate::view::snapshot::Contents,
);

/// A deleted item held while its Undo is offered.
struct Pending {
    deleted: Deleted,
    /// Its name, for the messages.
    name: String,
    /// The version (a connection's) or the contents (a folder's) the delete was asked over.
    shown: Shown,
    /// Undo was asked for: it is brought back, never made final.
    undo_wanted: bool,
    /// Nobody knows whether it was deleted at all.
    not_known: bool,
    /// The Undo as kept on this computer, once it was asked for and written there.
    kept: Option<kept::Entry>,
}

/// Why an Undo was not done.
enum UndoError {
    /// The item is not there any more, or never was deleted. The interface was told.
    Over,
    /// Not now (the source is offline or read-only…); why, in words. It is tried again.
    NotNow(String),
}

/// Polling in place of the system's own way, after that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fallback {
    /// When it failed last.
    since: Instant,
    /// How long after that it is tried again.
    retry_after: Duration,
}

impl Fallback {
    /// The system could not watch at `now`. Returns the fallback after it, and whether this is the first
    /// failure (which is worth a warning; the others are not).
    fn failed(previous: Option<Self>, now: Instant) -> (Self, bool) {
        match previous {
            None => (
                Self {
                    since: now,
                    retry_after: WATCH_RETRY,
                },
                true,
            ),
            Some(previous) => (
                Self {
                    since: now,
                    retry_after: previous.retry_after.saturating_mul(2).min(WATCH_RETRY_MAX),
                },
                false,
            ),
        }
    }

    /// How the source is watched at `now`, given how its disk is best watched.
    fn method(fallback: Option<Self>, wanted: WatchMethod, now: Instant) -> WatchMethod {
        match (wanted, fallback) {
            (WatchMethod::System, Some(fallback))
                if now.saturating_duration_since(fallback.since) < fallback.retry_after =>
            {
                WatchMethod::Poll(POLL_INTERVAL)
            }
            _ => wanted,
        }
    }
}

async fn run(
    index: usize,
    config: SourceConfig,
    sink: Sink,
    kept: Option<Kept>,
    mut receiver: mpsc::UnboundedReceiver<Message>,
) {
    let root = config.root.clone();
    let default = config.default;
    let source = tokio::task::spawn_blocking(move || {
        if default && let Err(error) = asya_connect_sources::create_default_source(&root) {
            // The source then reads as offline, and the tree says why.
            tracing::warn!("Asya Connect could not make its connections folder: {error}");
        }
        Source::open(root)
    })
    .await;
    let source = match source {
        Ok(source) => source,
        Err(error) => {
            tracing::error!("a source could not be read: {error}");
            return;
        }
    };
    let mut task = Task {
        index,
        config,
        sink,
        source: Some(source),
        kept,
        recovered: false,
        kept_unreadable: false,
        watcher: None,
        fallback: None,
        pending: HashMap::new(),
        next_ticket: 1,
        restored: HashMap::new(),
        last: None,
        last_refresh: None,
        closed: false,
    };
    task.recover().await;
    task.publish();
    task.rewatch().await;

    while !task.closed {
        // `Watcher::changed` is cancel-safe: a request that comes in while a burst of changes
        // is gathered loses none of them.
        let again = task.looks_again();
        let message = if let Some(watcher) = task.watcher.as_mut() {
            tokio::select! {
                message = receiver.recv() => message,
                // Another program held a file when it was to be read, and no system says when it
                // lets go of it.
                () = tokio::time::sleep(POLL_INTERVAL), if again => {
                    task.refresh().await;
                    continue;
                }
                notice = watcher.changed() => {
                    match notice {
                        Ok(notice) => tracing::trace!(?notice, "a source changed"),
                        Err(error) => task.watch_failed(&error),
                    }
                    task.refresh().await;
                    continue;
                }
            }
        } else {
            receiver.recv().await
        };
        match message {
            Some(Message::Request(request)) => task.handle(request).await,
            Some(Message::Name(name)) => {
                task.config.name = name;
                task.publish();
            }
            Some(Message::Shutdown) | None => break,
        }
    }
    task.finish_all().await;
}

impl Task {
    /// Runs `call` on the source on a blocking thread.
    async fn blocking<T: Send + 'static>(
        &mut self,
        call: impl FnOnce(&mut Source) -> T + Send + 'static,
    ) -> Option<T> {
        let mut source = self.source.take()?;
        let root = self.config.root.clone();
        match tokio::task::spawn_blocking(move || {
            let result = call(&mut source);
            (source, result)
        })
        .await
        {
            Ok((source, result)) => {
                self.source = Some(source);
                Some(result)
            }
            Err(error) => {
                // Library code does not panic; if it ever did, the source is read afresh.
                tracing::error!("a source call failed: {error}");
                self.source = tokio::task::spawn_blocking(move || Source::open(root))
                    .await
                    .ok();
                None
            }
        }
    }

    /// Sends the source as it is now, unless it is what was sent last.
    fn publish(&mut self) {
        let Some(source) = &self.source else {
            return;
        };
        let snapshot = SourceSnapshot::of(self.config.name.clone(), source);
        if self.last.as_ref() == Some(&snapshot) {
            return;
        }
        self.last = Some(snapshot.clone());
        self.send(Event::Snapshot {
            source: self.index,
            snapshot,
        });
    }

    fn send(&mut self, event: Event) {
        if !(self.sink)(event) {
            self.closed = true;
        }
    }

    fn outcome(&mut self, outcome: Outcome) {
        self.send(Event::Outcome {
            source: self.index,
            outcome,
        });
    }

    /// Whether the source is to be read again after a while although nothing changed
    /// ([`Source::looks_again`]). One that is polled is read again anyway.
    fn looks_again(&self) -> bool {
        self.source.as_ref().is_some_and(Source::looks_again)
            && self
                .watcher
                .as_ref()
                .is_some_and(|watcher| watcher.method() == WatchMethod::System)
    }

    async fn refresh(&mut self) {
        self.last_refresh = Some(Instant::now());
        let _ = self.blocking(Source::refresh).await;
        self.publish();
        self.retry_undos().await;
        self.rewatch().await;
    }

    /// The system cannot watch: the source is polled, and the system is asked again later.
    fn watch_failed(&mut self, error: &dyn std::fmt::Display) {
        let (fallback, first) = Fallback::failed(self.fallback, Instant::now());
        self.fallback = Some(fallback);
        if first {
            tracing::warn!(
                "a source cannot be watched, it is polled instead (the next try is in {} \
                 minutes): {error}",
                fallback.retry_after.as_secs() / 60
            );
        } else {
            tracing::debug!("a source still cannot be watched, it stays polled: {error}");
        }
        self.watcher = poll_watcher(&self.config.root);
    }

    /// Watches the source's folders as they are now; a new folder is read once more after its
    /// watch is set, as something may have been written into it before.
    async fn rewatch(&mut self) {
        let Some(source) = &self.source else {
            return;
        };
        let method = Fallback::method(
            self.fallback,
            WatchMethod::of(source.volume()),
            Instant::now(),
        );
        let dirs = source.directories().to_vec();
        if self.watcher.as_ref().is_none_or(|w| w.method() != method) {
            match Watcher::new(&self.config.root, method) {
                Ok(watcher) => self.watcher = Some(watcher),
                Err(error) => {
                    self.watch_failed(&error);
                    return;
                }
            }
        }
        let Some(watcher) = self.watcher.as_mut() else {
            return;
        };
        match watcher.watch(&dirs) {
            Ok(added) => {
                if method == WatchMethod::System && self.fallback.take().is_some() {
                    tracing::info!("a source is watched by the system again");
                }
                if added {
                    let _ = self.blocking(Source::refresh).await;
                    self.publish();
                }
            }
            Err(error) => self.watch_failed(&error),
        }
    }

    async fn handle(&mut self, request: Request) {
        match request {
            Request::Refresh => self.refresh().await,
            Request::Activated => {
                if read_on_activation(self.last_refresh, Instant::now()) {
                    self.refresh().await;
                }
            }
            Request::Delete(request) => self.delete(request).await,
            Request::Duplicate(request) => self.duplicate(request).await,
            Request::Rename(request) => self.rename(request).await,
            Request::Undo(number) => self.undo(number).await,
            Request::Finish(number) => self.finish(number).await,
        }
    }

    async fn delete(&mut self, request: DeleteRequest) {
        // A second Delete of the very item, as shown, whose delete is done but not yet shown
        // (a key pressed twice): it is already deleted, with its Undo offered. A new item made
        // under the same name meanwhile is shown with another version, and is deleted.
        // It is skipped only while nothing is at that path any more: an item made again there
        // meanwhile, even with the same bytes, is deleted. Either way the tree hears back.
        let shown = (request.revision, request.contents.clone());
        let repeat = self
            .pending
            .values()
            .any(|pending| pending.deleted.path() == request.path && pending.shown == shown);
        let gone = self
            .source
            .as_ref()
            .is_some_and(|source| source.item(&request.path).is_none());
        if repeat && gone {
            self.outcome(Outcome::AlreadyDeleted { path: request.path });
            return;
        }
        let path = request.path.clone();
        let revision = request.revision;
        let seen = request.contents.clone();
        let name = self.config.name.clone();
        // Items deleted in the folder just before, still held for Undo, go with it: they are
        // not files the user did not see. Not those whose Undo was asked for and is waiting:
        // they must stay where their Undo finds them.
        let own: Vec<Deleted> = self
            .pending
            .values()
            .filter(|pending| !pending.undo_wanted)
            .map(|pending| pending.deleted.clone())
            .collect();
        let result = self
            .blocking(move |source| match revision {
                Some(revision) => source.delete_connection(&path, &revision),
                None => {
                    // The folder as the tree showed it, not only as this task read it last.
                    if SourceSnapshot::of(name, source).contents_of(&path) != seen {
                        return Err(WriteError::Conflict(Conflict::FolderContentsChanged));
                    }
                    source.delete_folder_holding(&path, None, &own)
                }
            })
            .await;
        match result {
            Some(Ok(deleted)) => {
                self.note_synced(deleted.synced());
                let ticket = self.hold(deleted, request.name.clone(), shown, false);
                self.outcome(Outcome::Deleted {
                    ticket,
                    name: request.name,
                    path: request.path,
                });
                self.publish();
            }
            Some(Err(error @ WriteError::DeletedNotKnown { .. })) => {
                let message = not_done(&request.name, "deleted", &error);
                if let WriteError::DeletedNotKnown { deleted, .. } = error {
                    let ticket = self.hold(*deleted, request.name.clone(), shown, true);
                    self.outcome(Outcome::DeleteNotKnown {
                        ticket,
                        name: request.name,
                        path: request.path,
                        message,
                    });
                }
                self.refresh().await;
            }
            Some(Err(error)) => {
                let message = not_done(&request.name, "deleted", &error);
                self.outcome(Outcome::NotDeleted {
                    path: request.path,
                    message,
                });
                self.refresh().await;
            }
            None => self.outcome(Outcome::NotDeleted {
                path: request.path,
                message: went_wrong(&request.name, "deleted"),
            }),
        }
    }

    /// Holds a deleted item while its Undo is offered.
    fn hold(&mut self, deleted: Deleted, name: String, shown: Shown, not_known: bool) -> Ticket {
        let number = self.next_ticket;
        self.next_ticket += 1;
        self.pending.insert(
            number,
            Pending {
                deleted,
                name,
                shown,
                undo_wanted: false,
                not_known,
                kept: None,
            },
        );
        self.ticket(number)
    }

    fn ticket(&self, number: u64) -> Ticket {
        Ticket {
            source: self.index,
            number,
        }
    }

    /// Undo: brings the item back. If that cannot be done now, the item stays held and Undo
    /// stays offered. Every way it can go is told.
    async fn undo(&mut self, number: u64) {
        let Some(name) = self.pending.get(&number).map(|held| held.name.clone()) else {
            let ticket = self.ticket(number);
            self.outcome(match self.restored.get(&number) {
                Some(path) => Outcome::Restored {
                    ticket,
                    path: path.clone(),
                },
                None => Outcome::UndoOver {
                    ticket,
                    message: "This can no longer be undone: what was deleted is not kept any more."
                        .to_owned(),
                },
            });
            return;
        };
        let asked = number;
        // A folder deleted after this item, with the item in it, comes back first: the item
        // is in it.
        let mut chain = self.enclosing(asked);
        chain.push(asked);
        for &number in &chain {
            self.want_undo(number).await;
        }
        // Undo again after a failure: the source is read first, as it may be back.
        if !self.writable() {
            let _ = self.blocking(Source::refresh).await;
        }
        for number in chain {
            if let Err(UndoError::NotNow(reason)) = self.try_undo(number).await {
                tracing::warn!("undo failed: {reason}");
                // About the item the user asked for, also when the folder it is in is what did not come
                // back: then it cannot come back either.
                self.outcome(Outcome::UndoFailed {
                    ticket: self.ticket(asked),
                    name,
                    reason,
                });
                break;
            }
        }
        self.publish();
    }

    /// The deleted folders still held that hold the item of `number` (deleted after it, with
    /// it inside), outermost first.
    fn enclosing(&self, number: u64) -> Vec<u64> {
        let Some(item) = self.pending.get(&number) else {
            return Vec::new();
        };
        let (parent, _) = item.deleted.hidden();
        let mut folders: Vec<(usize, u64)> = self
            .pending
            .iter()
            .filter(|(other, _)| **other != number)
            .map(|(other, pending)| (*other, pending.deleted.path()))
            .filter(|(_, folder)| parent.starts_with(folder))
            .map(|(other, folder)| (folder.as_str().len(), other))
            .collect();
        folders.sort_unstable();
        folders.into_iter().map(|(_, other)| other).collect()
    }

    /// Marks the Undo of `number` as asked for, and keeps it on this computer before it is
    /// tried, so that no crash, kill or power loss between now and its success can turn it
    /// into a final delete (and no sweep removes its item while it is kept).
    async fn want_undo(&mut self, number: u64) {
        let Some(pending) = self.pending.get_mut(&number) else {
            return;
        };
        pending.undo_wanted = true;
        if pending.kept.is_some() {
            return;
        }
        let (parent, hidden) = pending.deleted.hidden();
        let entry = kept::Entry {
            root: self.config.root.clone(),
            parent: parent.clone(),
            hidden: hidden.to_owned(),
        };
        let written = self.kept_call({
            let entry = entry.clone();
            move |kept| kept.add(entry)
        });
        match written.await {
            Some(Ok(())) => {
                if let Some(pending) = self.pending.get_mut(&number) {
                    pending.kept = Some(entry);
                }
            }
            Some(Err(error)) => tracing::warn!(
                "an Undo asked for could not be kept on this computer; it is tried now: {error}"
            ),
            None => {}
        }
    }

    /// One try at bringing back the item of `number`; on success it is no longer held, and
    /// the interface is told where it is. An item no longer there (someone else removed it)
    /// is no longer held either, and the interface is told that as well: it may still offer the Undo.
    async fn try_undo(&mut self, number: u64) -> Result<(), UndoError> {
        let Some(deleted) = self.pending.get(&number).map(|p| p.deleted.clone()) else {
            return Ok(());
        };
        // Inside a folder deleted after it: not to be looked for (it would not be found, and be
        // taken as removed), until that folder is back.
        if !self.enclosing(number).is_empty() {
            return Err(UndoError::NotNow(
                "The folder it was in was deleted after it, and is not back yet.".to_owned(),
            ));
        }
        match self
            .blocking(move |source| source.undo_delete(&deleted))
            .await
        {
            Some(Ok(placed)) => {
                self.note_synced(placed.synced);
                let path = placed.path;
                if let Some(pending) = self.pending.remove(&number) {
                    self.forget_kept(pending.kept).await;
                }
                self.restored.insert(number, path.clone());
                self.outcome(Outcome::Restored {
                    ticket: self.ticket(number),
                    path,
                });
                Ok(())
            }
            // Not where it was deleted, nor in any folder of the source (`undo_delete` looks
            // for it by its unique name): someone else removed it.
            Some(Err(WriteError::NotFound)) => {
                let Some(pending) = self.pending.remove(&number) else {
                    return Ok(());
                };
                self.forget_kept(pending.kept).await;
                let name = isolate(&pending.name);
                self.outcome(Outcome::UndoOver {
                    ticket: self.ticket(number),
                    message: if pending.not_known {
                        format!(
                            "There is nothing to bring back: {name} was not deleted, or someone else \
                             removed it meanwhile. The list shows what is there now."
                        )
                    } else {
                        format!(
                            "{name} could not be brought back: someone else removed it meanwhile."
                        )
                    },
                });
                Err(UndoError::Over)
            }
            Some(Err(error)) => Err(UndoError::NotNow(error.to_string())),
            None => Err(UndoError::NotNow(
                "Something went wrong inside Asya Connect.".to_owned(),
            )),
        }
    }

    /// Once the source may be written: the Undos left from the last run are done (items kept
    /// in the source by `Source::keep_for_restore`, then those kept on this computer), and
    /// old leftovers are swept, unless an Undo kept on this computer is still not done, or the
    /// file of kept Undos cannot be read (an item the sweep would remove may be named there).
    async fn recover(&mut self) {
        if self.recovered || !self.writable() {
            return;
        }
        let root = self.config.root.clone();
        let (later, readable) = match self.kept_call(move |kept| kept.for_source(&root)).await {
            None => (Vec::new(), true),
            Some(Ok(entries)) => (entries, true),
            Some(Err(error)) => {
                if !self.kept_unreadable {
                    tracing::warn!(
                        "the Undos kept on this computer cannot be read; nothing is swept until \
                         they can: {error}"
                    );
                }
                self.kept_unreadable = true;
                (Vec::new(), false)
            }
        };
        if readable {
            self.kept_unreadable = false;
        }
        // This run's own Undos are this task's to do; while one waits, nothing is swept.
        let waiting = self.pending.values().any(|pending| pending.undo_wanted);
        let mut later: Vec<kept::Entry> = later
            .into_iter()
            .filter(|entry| {
                !self
                    .pending
                    .values()
                    .any(|pending| pending.kept.as_ref() == Some(entry))
            })
            .collect();
        // Outer first: a folder deleted with an item of it deleted before comes back first, so
        // that the item is found in it.
        later.sort_by_key(|entry| entry.parent.as_str().len());
        let Some((restored, failed, left, gone)) = self
            .blocking(move |source| {
                let mut restored = 0usize;
                let mut failed = 0usize;
                match source.restore_kept() {
                    Ok(done) => {
                        restored += done.restored.len();
                        failed += done.failed;
                    }
                    Err(error) => {
                        tracing::debug!("kept items not brought back yet: {error}");
                        failed += 1;
                    }
                }
                let mut left = Vec::new();
                let mut gone = Vec::new();
                for entry in later {
                    match source.undo_hidden(&entry.parent, &entry.hidden) {
                        Ok(_) => {
                            restored += 1;
                            gone.push(entry);
                        }
                        // Nowhere in the source any more: nothing to bring back.
                        Err(WriteError::NotFound) => gone.push(entry),
                        Err(error) => {
                            tracing::warn!("an Undo kept for later is not done yet: {error}");
                            left.push(entry);
                        }
                    }
                }
                if left.is_empty() && readable && !waiting {
                    match source.sweep_leftovers() {
                        Ok(swept) if swept.removed > 0 || swept.failed > 0 => tracing::info!(
                            removed = swept.removed,
                            failed = swept.failed,
                            "old leftovers of Asya Connect swept from a source"
                        ),
                        Ok(_) => {}
                        Err(error) => tracing::debug!("leftovers not swept: {error}"),
                    }
                }
                (restored, failed, left, gone)
            })
            .await
        else {
            return;
        };
        for entry in gone {
            self.forget_kept(Some(entry)).await;
        }
        if restored > 0 || failed > 0 {
            tracing::info!(
                restored,
                failed,
                "deleted items whose Undo was asked for at the last closing were brought back"
            );
        }
        self.recovered = left.is_empty() && readable && !waiting;
    }

    /// Runs `call` on the file of kept Undos on a blocking thread; `None` when there is no
    /// such file (tests without one) or the call did not come back.
    async fn kept_call<T: Send + 'static>(
        &self,
        call: impl FnOnce(&Kept) -> Result<T, KeptError> + Send + 'static,
    ) -> Option<Result<T, KeptError>> {
        let kept = self.kept.clone()?;
        match tokio::task::spawn_blocking(move || call(&kept)).await {
            Ok(result) => Some(result),
            Err(error) => {
                tracing::error!("the file of kept Undos was not reached: {error}");
                None
            }
        }
    }

    /// Forgets a kept Undo that is done, or whose item is gone.
    async fn forget_kept(&self, entry: Option<kept::Entry>) {
        let Some(entry) = entry else {
            return;
        };
        if let Some(Err(error)) = self.kept_call(move |kept| kept.remove(&entry)).await {
            tracing::warn!("an Undo done is still listed for later: {error}");
        }
    }

    /// A change that is made but, as far as the disk said, not kept through a power cut yet: in the
    /// log, as there is nothing the user could do. That a system has no way to ask is no news.
    fn note_synced(&self, synced: Synced) {
        if synced == Synced::Failed {
            tracing::warn!(
                "a change to a source is made, but its disk did not confirm that it is stored"
            );
        }
    }

    fn writable(&self) -> bool {
        self.source
            .as_ref()
            .is_some_and(|source| source.state().is_writable())
    }

    /// The items whose Undo was asked for and failed are tried again, now that the source was
    /// read and may be written.
    async fn retry_undos(&mut self) {
        if !self.writable() {
            return;
        }
        self.recover().await;
        let mut numbers: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| p.undo_wanted)
            .map(|(n, _)| *n)
            .collect();
        // Newest first: a folder deleted after an item in it comes back before the item.
        numbers.sort_unstable_by(|a, b| b.cmp(a));
        for number in numbers {
            // Both ends are told in there. Not yet is no news: the message still says so.
            let _ = self.try_undo(number).await;
        }
        // What came back is shown (nothing is sent when nothing changed).
        self.publish();
    }

    async fn finish(&mut self, number: u64) {
        if self.pending.get(&number).is_none_or(|p| p.undo_wanted) {
            // Nothing held, or its Undo was asked for: an Undo asked for is never made final.
            return;
        }
        let Some(pending) = self.pending.remove(&number) else {
            return;
        };
        let deleted = pending.deleted;
        if let Some(Err(error)) = self
            .blocking(move |source| source.finish_delete(deleted))
            .await
        {
            // It stays under its hidden name; the next sweep removes it.
            tracing::warn!("a deleted item could not be removed yet: {error}");
        }
    }

    /// Asya Connect is closing: the items whose Undo was asked for are brought back, or kept to be
    /// brought back at the next start; every other deleted item is made final. The Undos go
    /// first: they matter more than a removal, which the sweep does later anyway.
    async fn finish_all(&mut self) {
        let mut wanted: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| p.undo_wanted)
            .map(|(n, _)| *n)
            .collect();
        // Newest first: a folder deleted after an item in it comes back before the item.
        wanted.sort_unstable_by(|a, b| b.cmp(a));
        // Folders that did not come back: what was deleted in them before is not looked for
        // (it would not be found and be taken as removed); its Undo stays kept on this
        // computer, done at the next start once the folder is back.
        let mut not_back: Vec<ItemPath> = Vec::new();
        for number in wanted {
            let Some(path) = self.pending.get(&number).map(|p| p.deleted.path()) else {
                continue;
            };
            let inside = not_back
                .iter()
                .any(|folder| path.parent().starts_with(folder));
            if !inside && self.try_undo(number).await.is_ok() {
                continue;
            }
            not_back.push(path);
            let Some(pending) = self.pending.remove(&number) else {
                continue;
            };
            if inside {
                if pending.kept.is_none() {
                    let (parent, hidden) = pending.deleted.hidden();
                    let entry = kept::Entry {
                        root: self.config.root.clone(),
                        parent: parent.clone(),
                        hidden: hidden.to_owned(),
                    };
                    if !matches!(
                        self.kept_call(move |kept| kept.add(entry)).await,
                        Some(Ok(()))
                    ) {
                        tracing::error!(
                            "an Undo inside a folder that did not come back could not be kept; \
                             its item stays hidden in that folder"
                        );
                    }
                }
                continue;
            }
            let deleted = pending.deleted;
            let (parent, hidden) = deleted.hidden();
            let entry = pending.kept.clone().unwrap_or_else(|| kept::Entry {
                root: self.config.root.clone(),
                parent: parent.clone(),
                hidden: hidden.to_owned(),
            });
            match self
                .blocking(move |source| source.keep_for_restore(&deleted))
                .await
            {
                // Under a name no sweep removes, brought back at the next start: the entry on
                // this computer is not needed any more.
                Some(Ok(_)) => {
                    tracing::info!(
                        "a deleted item whose Undo was asked for is kept in its folder, to be \
                         brought back at the next start"
                    );
                    self.forget_kept(pending.kept).await;
                }
                // The source cannot be written: the Undo stays kept on this computer, and its
                // item is not swept until it is done.
                _ if pending.kept.is_some() => tracing::info!(
                    "an Undo that could not be done is kept on this computer for the next start"
                ),
                _ => match self.kept_call(move |kept| kept.add(entry)).await {
                    Some(Ok(())) => tracing::info!(
                        "an Undo that could not be done is kept on this computer for the next \
                         start"
                    ),
                    Some(Err(error)) => tracing::error!(
                        "an Undo that could not be done could not be kept either; its item stays \
                         hidden in its folder: {error}"
                    ),
                    None => tracing::error!(
                        "a deleted item whose Undo was asked for could not be kept; it stays \
                         hidden in its folder"
                    ),
                },
            }
        }
        let numbers: Vec<u64> = self.pending.keys().copied().collect();
        for number in numbers {
            self.finish(number).await;
        }
    }

    async fn duplicate(&mut self, request: DuplicateRequest) {
        let DuplicateRequest {
            path,
            revision,
            name: shown,
            ..
        } = request;
        let label = shown.clone();
        let result = self
            .blocking(move |source| {
                let Some(Item::Connection(item)) = source.item(&path) else {
                    return Err(Refused::Gone(shown));
                };
                if item.revision != revision {
                    return Err(Refused::Changed(shown));
                }
                let mut copy = item.connection.clone();
                let parent = path.parent();
                let Some(name) = copy_name(&copy.name, &mut source.names_in(&parent)) else {
                    return Err(Refused::NoName(shown));
                };
                copy.id = ConnectionId::generate();
                copy.name = name;
                source
                    .create_connection(&parent, &copy)
                    .map(|saved| (saved.path, saved.synced))
                    .map_err(|error| Refused::Write(shown, error))
            })
            .await;
        match result {
            Some(Ok((path, synced))) => {
                self.note_synced(synced);
                self.outcome(Outcome::Duplicated { path });
                self.publish();
            }
            Some(Err(refused)) => {
                self.outcome(Outcome::Failed {
                    message: refused.words("duplicated"),
                });
                self.refresh().await;
            }
            None => self.outcome(Outcome::Failed {
                message: went_wrong(&label, "duplicated"),
            }),
        }
    }

    async fn rename(&mut self, request: RenameRequest) {
        let RenameRequest {
            path,
            name,
            old_name: old,
            target,
            ..
        } = request;
        let label = old.clone();
        let result = self
            .blocking(move |source| match target {
                RenameTarget::Connection(revision) => {
                    let Some(Item::Connection(item)) = source.item(&path) else {
                        return Err(Refused::Gone(old));
                    };
                    if item.revision != revision {
                        return Err(Refused::Changed(old));
                    }
                    let mut connection = item.connection.clone();
                    connection.name = name;
                    source
                        .save_connection(&path, &revision, &connection)
                        .map(|saved| (saved.path, saved.synced))
                        .map_err(|error| Refused::Write(old, error))
                }
                RenameTarget::Folder { folder, revision } => {
                    let Some(Item::Folder(item)) = source.item(&path) else {
                        return Err(Refused::Gone(old));
                    };
                    // What it says for its connections is not known, and a new `folder.toml`
                    // would take its place.
                    if item.unreadable {
                        return Err(if source.is_readable_now(&path) {
                            Refused::Unreadable(old)
                        } else {
                            Refused::NotNow(old)
                        });
                    }
                    let folder = match folder {
                        Some(mut folder) => {
                            folder.name = name;
                            folder
                        }
                        None => Folder::new(name),
                    };
                    source
                        .save_folder(&path, revision.as_ref(), &folder)
                        .map(|placed| (placed.path, placed.synced))
                        .map_err(|error| Refused::Write(old, error))
                }
            })
            .await;
        match result {
            Some(Ok((path, synced))) => {
                self.note_synced(synced);
                self.outcome(Outcome::Renamed { path });
                self.publish();
            }
            Some(Err(refused)) => {
                self.outcome(Outcome::Failed {
                    message: refused.words("renamed"),
                });
                self.refresh().await;
            }
            None => self.outcome(Outcome::Failed {
                message: went_wrong(&label, "renamed"),
            }),
        }
    }
}

/// Whether the window coming to the front at `now` reads a source last read at `last`.
fn read_on_activation(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| now.saturating_duration_since(last) >= REFRESH_COALESCE)
}

/// A timer in place of the system's own way.
fn poll_watcher(root: &std::path::Path) -> Option<Watcher> {
    match Watcher::new(root, WatchMethod::Poll(POLL_INTERVAL)) {
        Ok(watcher) => Some(watcher),
        Err(error) => {
            tracing::error!("a source cannot be polled either: {error}");
            None
        }
    }
}

/// Why a write the tree asked for was not done.
enum Refused {
    /// The item is not in the source any more; its name as shown.
    Gone(String),
    /// The item changed since the tree showed it; its name as shown.
    Changed(String),
    /// Every name a copy could take is taken; the item's name as shown.
    NoName(String),
    /// The folder's `folder.toml` is there and could not be used; the folder's name.
    Unreadable(String),
    /// The folder's `folder.toml` is there and cannot be read for the moment; the folder's name.
    NotNow(String),
    /// The source refused; the item's name.
    Write(String, WriteError),
}

impl Refused {
    fn words(&self, done: &str) -> String {
        match self {
            Self::Gone(name) => gone_meanwhile(name, done),
            Self::Changed(name) => changed_meanwhile(name, done),
            Self::NoName(name) => format!(
                "{} was not {done}: its folder holds too many copies of it. Rename or delete some \
                 of them first.",
                isolate(name)
            ),
            Self::Unreadable(name) => format!(
                "{} was not {done}: its folder.toml has a mistake in it, or the id of another \
                 folder. Mend that file first.",
                isolate(name)
            ),
            Self::NotNow(name) => format!(
                "{} was not {done}: its folder.toml cannot be read now. Another program may be using \
                 it, or you may have no right to read it. Try again in a moment.",
                isolate(name)
            ),
            Self::Write(name, error) => not_done(name, done, error),
        }
    }
}

/// A blocking call into the source did not come back (it panicked, or the runtime is
/// stopping).
fn went_wrong(name: &str, done: &str) -> String {
    format!(
        "{} was not {done}. Something went wrong inside Asya Connect; try again.",
        isolate(name)
    )
}

fn gone_meanwhile(name: &str, done: &str) -> String {
    format!(
        "{} was not {done}: someone else deleted or moved it meanwhile.",
        isolate(name)
    )
}

fn changed_meanwhile(name: &str, done: &str) -> String {
    format!(
        "{} was not {done}: someone else changed it meanwhile. The list now shows their \
         version; try again.",
        isolate(name)
    )
}

/// What happened, and what to do, when `name` was not `done` (DESIGN principle 5).
///
/// When the disk or its server stopped answering half-way, nobody knows whether it was done, and the
/// message says so: "was not done" would be a guess.
fn not_done(name: &str, done: &str, error: &WriteError) -> String {
    match error {
        WriteError::TwoNames(_) => format!(
            "It is not known whether {} was {done}: its folder stopped answering in the middle, and \
             it may be there twice. The list shows what is there now. Look at both before you delete \
             one.",
            isolate(name)
        ),
        error if error.may_have_happened() => format!(
            "It is not known whether {} was {done}: its folder stopped answering in the middle. The \
             list shows what is there now, or as soon as the folder answers again.",
            isolate(name)
        ),
        WriteError::Conflict(Conflict::Deleted) => gone_meanwhile(name, done),
        WriteError::Conflict(Conflict::Changed { .. } | Conflict::FolderChanged { .. }) => {
            changed_meanwhile(name, done)
        }
        WriteError::Conflict(Conflict::FolderContentsChanged) => format!(
            "{} was not {done}: what is in it changed meanwhile. Look at it again, then try \
             again.",
            isolate(name)
        ),
        WriteError::Conflict(Conflict::UnshownEntries(unshown)) => {
            let count = unshown.entries().len() + unshown.more();
            let (files, them) = if count == 1 {
                ("file", "it")
            } else {
                ("files", "them")
            };
            format!(
                "{} was not {done}: it holds {count} {files} Asya Connect does not show or cannot \
                 read. Look at {them} in a file manager first.",
                isolate(name)
            )
        }
        other => format!("{} was not {done}. {other}", isolate(name)),
    }
}

#[cfg(test)]
mod tests;
