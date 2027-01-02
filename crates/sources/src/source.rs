//! A source: one folder of connection files, loaded with bounds, kept up to date, and written
//! without ever overwriting what someone else saved.
//!
//! [`Source`] holds the last good read of the folder. [`Source::refresh`] reads it again and says
//! what changed; files whose size, inode and times did not change are not read again, so a
//! refresh of a large source on a network share costs one `stat` per entry. A source that cannot
//! be reached keeps its last read connections and is marked offline (and so read-only) until it
//! comes back.
//!
//! **Ids and local state.** A connection's id is unique in its source, never across sources (a
//! copy of a source has the same ids). Everything Asya Connect keeps about a connection on this
//! computer (approved powers, pinned identities, recent connections) is keyed by (source, id),
//! never by the id alone. Inside a source, a file that turns up with an id another file holds is
//! ignored, and the file at the path that held the id at the previous refresh keeps it (a move or
//! rename made by Asya Connect carries that path along); files that appear together with one id,
//! none of which held it, are all ignored until one gets a new id: a copy never takes the
//! original's place, nor its local state. A new item is never given an id an ignored file holds.
//!
//! **What was not loaded is said** ([`Source::not_loaded`]): the ids of connection files that are
//! there and could not be used, and whether there is anything whose id is not known. A connection
//! that names one of them as its jump host then stops, instead of taking a copy in another source
//! (`asya_connect_model::ConnectionIndex`). In the same way a folder whose `folder.toml` is there
//! and could not be used ([`FolderItem::unreadable`]) is not one that says nothing: the connections
//! that leave something to it do not connect until it can be read.
//!
//! **What cannot be read now is kept** ([`Source::not_readable_now`]): a file another program holds, or
//! that the user may not read for the moment, keeps the version read before and its id, so that no copy
//! takes its place meanwhile. It is marked, is read again at every refresh, and nothing is written over
//! it unread. Where it is known to have changed since it was read (its signature is another one, a
//! `folder.toml` appeared, the names in a folder that cannot be listed changed), it is marked as that
//! too: no connection is made with it until it can be read ([`asya_connect_model::Unread`],
//! [`Source::unread`], `asya_connect_model::ConnectionIndex::current`).
//!
//! **Names.** A name is used once per folder, by a connection or a folder alike, compared by the
//! model's one rule (`asya_connect_model::names`): creating, renaming or moving an item onto a name
//! its folder has is refused ([`WriteError::NameTaken`]), and names are written in NFC. The check is
//! against what was last read: two people who take one name at the same moment both keep theirs.
//! Such a duplicate, and any other that somebody else wrote, is loaded as it is and told by
//! [`Source::same_names`]; it is never refused, renamed or left out. Bringing a deleted item back
//! is never refused for its name either: an Undo loses nothing, and the two are then marked.
//!
//! **File names.** A source may be opened on Linux, Windows and macOS. A file or folder Asya Connect
//! makes gets a name all three take and keep apart from the others of its folder; names others made are
//! read wherever the system can, and a name that another system cannot open, or takes for another
//! file's, is told ([`ProblemKind::NotOnWindows`], [`ProblemKind::SameFileName`],
//! [`ProblemKind::NotOnThisSystem`]).
//!
//! **What became of a write.** An error says that nothing was changed, unless
//! [`WriteError::may_have_happened`]: a server that stopped answering may have done what it was asked.
//! Then the source is read again at once, or is offline until it can be, and what it shows is what
//! there is. A write that was made says with [`Synced`] whether it would survive a power cut, as far
//! as the system tells.
//!
//! **Two computers at once.** There is no lock: none holds between Linux, Windows and macOS on every
//! server, and a computer that goes to sleep would keep it. A save is made over the version it started
//! from, which is read and compared right before the new file takes its place in one step; whoever is
//! second gets the conflict. What is left is the moment between that look and the rename: two saves of
//! one item within it, the later one stays. New files, renames and moves never take the place of
//! another file, except where neither the disk nor its server has such a step
//! ([`asya_connect_fs::Folder::rename_new`]).
//!
//! **Blocking.** Every method does file-system calls and may block, on a network file system for
//! as long as the server takes (a hard NFS mount that is down blocks until it is back). Call them
//! from a blocking thread (`tokio::task::spawn_blocking`), never on an async runtime's own
//! threads, and do not start a second call on a source whose last one has not returned.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use asya_connect_fs::{
    EntryKind, FileId, Folder as Dir, FsError, NameProblem, Patience, Replace, Signature, Synced,
    VolumeKind,
};
use asya_connect_model::{
    ByFolder, Connection, ConnectionId, ConnectionIndex, Effective, Folder, FolderAbove, FolderId,
    Name, NameSet, NotLoaded, Powers, PowersDigest, SourceConnections, SourceId, Standing,
    TypedChange, TypedFolder, Unread, UnreadPart, name_key, same_name, to_nfc,
};
use blake2::{Blake2b256, Digest};

use crate::Revision;
use crate::error::{
    Conflict, FileError, FileWarning, OfflineReason, Problem, ProblemKind, WriteError,
};
use crate::format::{
    check_rewritable, connection_id_in, parse_connection, parse_folder, render_connection,
    render_folder,
};
use crate::fsops::{self, Place, is_gone, look, open_dir, open_path, open_root, weaker};
use crate::index::{Entries, parent_str};
use crate::names::{
    CONNECTION_SUFFIX, FOLDER_FILE, ItemPath, MAX_PATH_BYTES, connection_file_names,
    deleted_original, folder_dir_names, is_connection_file, is_hidden, is_portable,
    is_stale_leftover, is_valid_component, other_hidden_name, portable, restore_name,
    restore_original, same_file_name, temp_name, trash_name,
};

/// A file whose modification time is closer to the read than this is read again at the next
/// refresh even if nothing else changed: a file system with coarse times (NFS, FAT, some FUSE)
/// can change a file twice within one tick of its clock.
const RACY_WINDOW: Duration = Duration::from_secs(2);
/// How long one reading of a source waits, in all, for files that other programs hold: what is still held
/// then is read at the next one.
const PATIENCE: Duration = Duration::from_secs(1);
/// How many leftovers of one folder a sweep removes; more wait for the next one.
const SWEEP_BATCH: usize = 1000;
/// How many names are tried for a new file before giving up.
const MAX_NAME_TRIES: usize = 1000;
/// The most problems kept from one refresh; the rest are only counted.
pub const MAX_PROBLEMS: usize = 1000;
/// The deepest folder read whatever [`Limits::max_depth`] says: the scan keeps one open folder
/// per level, and this keeps that far from any limit on open files.
const HARD_MAX_DEPTH: usize = 64;
/// How old a leftover of ours must be before [`Source::sweep_leftovers`] removes it: a week. Its
/// age comes from the clock of the computer that made it, and computers sharing a source do not
/// agree on the time to the minute; a week is far more than any Undo and any clock difference.
/// It is a week, not a day (decided 2026-12-22, `docs/source-format.md` "Deleting"): another
/// user's Asya Connect sweeps a shared source too, and an Undo asked for on a computer that then
/// lost the source (a laptop away from the share over a weekend or a holiday) is held only by that
/// age; the cost of a longer one is only that a crash's leftovers stay hidden a little longer.
pub const LEFTOVER_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The bounds of a source (ARCHITECTURE section 3.1). A shared source may be written by anyone
/// with access to it; these keep a hostile or broken one from using unbounded memory or time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The largest file read, in bytes: 64 KiB.
    pub max_file_bytes: u64,
    /// The deepest folder read, counting from the source's own folder: 32. More than 64 is
    /// taken as 64.
    pub max_depth: usize,
    /// The most connections and folders read: 100,000.
    pub max_items: usize,
    /// The most entries of any kind (including ignored ones) looked at: 1,000,000.
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024,
            max_depth: 32,
            max_items: 100_000,
            max_entries: 1_000_000,
        }
    }
}

/// Whether a source can be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceState {
    /// Read at the last refresh.
    Online {
        /// Whether Asya Connect may write to it.
        writable: bool,
    },
    /// Not reachable: its last read connections are kept and shown read-only.
    Offline {
        /// Since when.
        since: SystemTime,
        /// Why.
        reason: OfflineReason,
    },
}

impl SourceState {
    /// Whether changes can be saved now.
    pub fn is_writable(&self) -> bool {
        matches!(self, Self::Online { writable: true })
    }
}

/// A connection read from a source.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionItem {
    /// Its file.
    pub path: ItemPath,
    /// The connection.
    pub connection: Connection,
    /// The version read; give it back when saving, so a change by someone else is noticed.
    pub revision: Revision,
    /// Keys this version of Asya Connect does not know (kept on rewrite; shown in Advanced).
    pub unknown_keys: Vec<String>,
    /// Findings that did not stop it from loading.
    pub warnings: Vec<FileWarning>,
}

/// A folder read from a source.
#[derive(Debug, Clone, PartialEq)]
pub struct FolderItem {
    /// Its directory.
    pub path: ItemPath,
    /// What its `folder.toml` says; `None` for a folder without one (made by hand), which has
    /// no id until Asya Connect saves its properties.
    pub folder: Option<Folder>,
    /// Whether it has a `folder.toml` that could not be used (a mistake in it, a link, another
    /// folder with the same id): `folder` is `None` then, and what it says for its connections is
    /// not known. The problem says why.
    pub unreadable: bool,
    /// The version of its `folder.toml` read, `None` when there is none.
    pub revision: Option<Revision>,
    /// Keys of its `folder.toml` this version does not know.
    pub unknown_keys: Vec<String>,
    /// Findings that did not stop it from loading.
    pub warnings: Vec<FileWarning>,
}

impl FolderItem {
    /// The name the tree shows: the one in `folder.toml`, or the directory's.
    pub fn name(&self) -> &str {
        self.folder
            .as_ref()
            .map_or_else(|| self.path.file_name(), |f| f.name.as_str())
    }
}

/// A connection or a folder.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// A folder.
    Folder(FolderItem),
    /// A connection (boxed: it is much larger than a folder).
    Connection(Box<ConnectionItem>),
}

impl Item {
    /// Its path.
    pub fn path(&self) -> &ItemPath {
        match self {
            Self::Folder(f) => &f.path,
            Self::Connection(c) => &c.path,
        }
    }

    /// The name the tree shows.
    pub fn name(&self) -> &str {
        match self {
            Self::Folder(f) => f.name(),
            Self::Connection(c) => c.connection.name.as_str(),
        }
    }
}

/// What a refresh found changed, by path. A rename or a move shows as one path removed and one
/// added, with the same id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A new item.
    Added(ItemPath),
    /// An item whose file changed, or that cannot be read now and could before, or the other way round
    /// ([`Source::is_readable_now`]), or that is now known to have changed without being read
    /// ([`Source::unread`]).
    Changed(ItemPath),
    /// An item that is gone.
    Removed(ItemPath),
    /// The source's folder is not the one read before (another disk or number at its path: a
    /// share was unmounted and its empty mount point is read, or the folder was replaced). The
    /// other changes of the same refresh say what that did to the items; the caller should say
    /// so before the user acts on them.
    SourceReplaced,
}

/// A save that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// Where the item is now (a rename moves its file).
    pub path: ItemPath,
    /// Its new version.
    pub revision: Revision,
    /// Whether the change is on the disk. If not ([`Synced::NotOffered`], always so on Windows, or
    /// [`Synced::Failed`]) it is made and everyone sees it, but a power cut in the next seconds
    /// could undo it; the file is then the old one, whole.
    pub synced: Synced,
}

/// An item that was made, moved or brought back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// Where it is now.
    pub path: ItemPath,
    /// As [`Saved::synced`].
    pub synced: Synced,
}

/// What typing a folder's defaults does to the connections below it ([`Source::by_typed_folder`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use]
pub struct AllowedByFolder {
    /// The connections that stay approved.
    pub approved: Vec<StaysApproved>,
    /// The connections that will ask when they are opened: "4 connections will ask before they use
    /// your computer".
    pub asks: Vec<ConnectionId>,
}

/// A connection that a typed folder leaves approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaysApproved {
    /// Which.
    pub connection: ConnectionId,
    /// The approval it has. Only in place of this one may local state keep the new one: the user can
    /// have taken it back meanwhile.
    pub was: PowersDigest,
    /// The powers to keep for it.
    pub powers: Powers,
}

/// What [`Source::restore_kept`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restored {
    /// Where the items brought back are now.
    pub restored: Vec<ItemPath>,
    /// Items that could not be brought back yet; they stay kept, and are tried again next time.
    pub failed: usize,
}

/// What [`Source::sweep_leftovers`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    /// Leftovers removed.
    pub removed: usize,
    /// Leftovers (or folders) that could not be removed or listed; tried again at the next sweep.
    pub failed: usize,
}

/// The entries of a folder the tree does not show, found when it was about to be deleted
/// ([`Conflict::UnshownEntries`]). Give it back to [`Source::delete_folder`] once the user agreed
/// to delete them too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unshown {
    entries: Vec<String>,
    more: usize,
    /// BLAKE2b-256 of every entry's path, in the order found, so an agreement covers exactly
    /// the entries shown and counted.
    digest: [u8; 32],
}

impl Unshown {
    /// The first [`MAX_UNSHOWN_LISTED`] entries, as paths inside the source (names that are not
    /// allowed shown with U+FFFD).
    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    /// How many more there are.
    pub fn more(&self) -> usize {
        self.more
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.more == 0
    }
}

/// The most unshown entries listed by name; the rest are counted.
pub const MAX_UNSHOWN_LISTED: usize = 100;

/// Unshown entries being collected.
#[derive(Default)]
struct UnshownList {
    entries: Vec<String>,
    more: usize,
    hasher: Blake2b256,
}

impl UnshownList {
    fn push(&mut self, path: &str) {
        let len = u64::try_from(path.len()).unwrap_or(u64::MAX);
        self.hasher.update(len.to_be_bytes());
        self.hasher.update(path.as_bytes());
        if self.entries.len() < MAX_UNSHOWN_LISTED {
            self.entries.push(path.to_owned());
        } else {
            self.more += 1;
        }
    }

    /// Whether `path` is among those listed by name: what cannot be read now and had a mistake in it
    /// before is found twice.
    fn has(&self, path: &str) -> bool {
        self.entries.iter().any(|listed| listed == path)
    }

    fn finish(self) -> Unshown {
        Unshown {
            entries: self.entries,
            more: self.more,
            digest: self.hasher.finalize().into(),
        }
    }
}

/// An item left out because another holds its id.
#[derive(Debug, Clone, Copy)]
struct Dropped {
    /// The signature it was read with.
    signature: Option<Signature>,
    /// The id it has.
    id: DroppedId,
}

/// The id of an item left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DroppedId {
    Connection(ConnectionId),
    Folder(FolderId),
}

/// A deleted item kept under a hidden name in its folder until [`Source::finish_delete`] (when
/// the 8 seconds of Undo are over) or [`Source::undo_delete`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a deleted item stays in its folder under a hidden name until it is finished or undone"]
pub struct Deleted {
    parent: ItemPath,
    original: String,
    hidden: String,
    is_folder: bool,
    synced: Synced,
}

impl Deleted {
    /// As [`Saved::synced`]: what a power cut could bring back is the item in its place.
    pub fn synced(&self) -> Synced {
        self.synced
    }

    /// Where the item was.
    pub fn path(&self) -> ItemPath {
        self.parent.join(&self.original)
    }

    /// The folder it is in, and its hidden name there: what to keep, outside the source, to
    /// bring it back later with [`Source::undo_hidden`] (after Asya Connect was closed while the
    /// source could not be written).
    pub fn hidden(&self) -> (&ItemPath, &str) {
        (&self.parent, &self.hidden)
    }
}

/// The cached state of one item.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub(crate) item: Item,
    /// The signature of its file (`folder.toml` for a folder) at the last read.
    signature: Option<Signature>,
    /// Whether that signature may be trusted to mean "unchanged" (outside the racy window).
    trusted: bool,
    /// The last refresh could not read it: this is what it was before.
    held: Option<Held>,
}

/// Something that cannot be read now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
    /// The refresh that first found it so.
    since: SystemTime,
    /// Whether it is known to be another version than the one read.
    changed: bool,
}

impl Held {
    /// `before`: what the last refresh said of it. `changed`: whether it is another version than the
    /// one read, or `None` when that cannot be told now; it then is what it was.
    fn again(before: Option<Self>, changed: Option<bool>, now: SystemTime) -> Self {
        Self {
            since: before.map_or(now, |before| before.since),
            changed: changed.unwrap_or_else(|| before.is_some_and(|before| before.changed)),
        }
    }
}

/// A file that could not be used, remembered so it is not parsed again until it changes.
#[derive(Debug, Clone)]
struct Failed {
    signature: Signature,
    error: FileError,
    /// The id a connection file says it has, when that much can be read.
    id: Option<ConnectionId>,
}

/// The names that are not their own key ([`name_key`]), by the path they would have with it: `Web.toml`
/// is at `web.toml`. A new file called `web.toml` would be the same one on Windows and macOS. There can
/// be more than one (`Web.toml`, `WEB.toml`) where the disk keeps them apart.
#[derive(Debug, Default)]
struct Spellings(HashMap<ItemPath, BTreeSet<String>>);

impl Spellings {
    /// Whether anything in `parent` is another spelling of `key`.
    fn holds(&self, parent: &ItemPath, key: &str) -> bool {
        self.0.contains_key(&parent.join(key))
    }

    /// The file or folder at `path` is there.
    fn note(&mut self, path: &ItemPath) {
        let name = path.file_name();
        let key = name_key(name);
        if key != name {
            let at = path.parent().join(&key);
            self.0.entry(at).or_default().insert(name.to_owned());
        }
    }

    /// The file or folder at `path` is not there any more, nor what was in it. The others that are
    /// spelled alike are.
    fn forget(&mut self, path: &ItemPath) {
        self.0.retain(|at, _| at == path || !at.starts_with(path));
        let name = path.file_name();
        let at = path.parent().join(&name_key(name));
        if let Some(names) = self.0.get_mut(&at) {
            names.remove(name);
            if names.is_empty() {
                self.0.remove(&at);
            }
        }
    }
}

/// One source folder.
#[derive(Debug)]
pub struct Source {
    root: PathBuf,
    limits: Limits,
    state: SourceState,
    volume: VolumeKind,
    entries: Entries,
    failed: HashMap<ItemPath, Failed>,
    dirs: Vec<ItemPath>,
    /// The version of each folder whose names were listed, as it was right before.
    listings: HashMap<ItemPath, Signature>,
    /// The folders whose names could not be listed.
    unlisted: HashMap<ItemPath, Held>,
    problems: Vec<Problem>,
    problems_not_listed: usize,
    /// Items not loaded because another holds their id.
    dropped: HashMap<ItemPath, Dropped>,
    /// The last refresh came upon something that may hold connections and could not read it.
    unread: bool,
    /// What [`Source::not_loaded`] says: made from `failed`, `dropped` and `unread`.
    not_loaded: NotLoaded,
    /// Something could not be read for the moment.
    look_again: bool,
    other_spellings: Spellings,
    /// Which folder the source's own was at the last refresh that reached it.
    identity: Option<FileId>,
}

/// The result of reading the whole folder, or a part of it.
struct Scan {
    now: SystemTime,
    entries: BTreeMap<ItemPath, Entry>,
    failed: HashMap<ItemPath, Failed>,
    dirs: Vec<ItemPath>,
    /// The version of each folder whose names were listed, as it was right before.
    listings: HashMap<ItemPath, Signature>,
    /// The folders whose names could not be listed.
    unlisted: HashMap<ItemPath, Held>,
    problems: Vec<Problem>,
    problems_not_listed: usize,
    /// Items not loaded because another holds their id.
    dropped: HashMap<ItemPath, Dropped>,
    /// Something that may hold connections could not be read, and their ids are not known.
    unread: bool,
    /// Something could not be read for the moment ([`Source::looks_again`]).
    look_again: bool,
    /// Whether what cannot be read now stays as it was read before: not when the source's folder is
    /// another one.
    keeps: bool,
    /// What is there and cannot be read now, with the version that is there, if that could be told.
    kept: HashMap<ItemPath, Option<Signature>>,
    other_spellings: Spellings,
    /// Entries the tree does not show, collected when a folder is read before it is deleted.
    unshown: Option<UnshownList>,
    /// Hidden entries that are the caller's own deleted items, still held for Undo: they go
    /// with the folder, and are not counted as unshown.
    own: Vec<ItemPath>,
    /// Entries looked at so far.
    seen: usize,
    /// Items found so far.
    items: usize,
    /// A limit was reached: nothing more is read.
    stopped: bool,
}

impl Source {
    /// Opens the source at `root` and reads it. A folder that cannot be reached gives a source
    /// that is offline and empty, never an error: it is read when it comes back.
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self::with_limits(root, Limits::default())
    }

    /// [`Source::open`] with other limits (tests use small ones).
    pub fn with_limits(root: impl Into<PathBuf>, limits: Limits) -> Self {
        let mut source = Self {
            root: root.into(),
            limits,
            state: SourceState::Offline {
                since: SystemTime::now(),
                reason: OfflineReason::Missing,
            },
            volume: VolumeKind::Unknown,
            entries: Entries::default(),
            failed: HashMap::new(),
            dirs: Vec::new(),
            listings: HashMap::new(),
            unlisted: HashMap::new(),
            problems: Vec::new(),
            problems_not_listed: 0,
            dropped: HashMap::new(),
            unread: false,
            not_loaded: NotLoaded::default(),
            look_again: false,
            other_spellings: Spellings::default(),
            identity: None,
        };
        source.refresh();
        source
    }

    /// The source's folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The limits it is read with.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Whether it can be used, and written.
    pub fn state(&self) -> &SourceState {
        &self.state
    }

    /// Where its disk is, as found at the last refresh that reached it: what decides how it is
    /// watched ([`crate::WatchMethod::of`]).
    pub fn volume(&self) -> VolumeKind {
        self.volume
    }

    /// Every item, folders and connections, in path order.
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.entries.iter().map(|(_, e)| &e.item)
    }

    /// The item at `path`.
    pub fn item(&self, path: &ItemPath) -> Option<&Item> {
        self.entries.get(path).map(|e| &e.item)
    }

    /// The items the last refresh could not read and that are as they were read before: another program
    /// holds the file, or the user may not read it (any more). In path order.
    ///
    /// Changes to them fail, or find out what is there now; a folder that holds one asks before it
    /// is deleted ([`Conflict::UnshownEntries`]).
    pub fn not_readable_now(&self) -> impl Iterator<Item = &ItemPath> {
        self.entries
            .iter()
            .filter(|(_, entry)| entry.held.is_some())
            .map(|(path, _)| path)
    }

    /// Whether the item at `path` is as the last refresh read it, and not one of
    /// [`Source::not_readable_now`].
    pub fn is_readable_now(&self, path: &ItemPath) -> bool {
        self.entries
            .get(path)
            .is_some_and(|entry| entry.held.is_none())
    }

    /// What cannot be read now of all that the item at `path` is or takes something from in this
    /// source: its own file, and the settings and the names of every folder above it. `None` when all
    /// of it is as the last refresh read it. What is known to have changed comes first
    /// ([`Unread::changed`]), then what is nearest to the item.
    ///
    /// Whether a connection can be made with it also depends on its jump hosts:
    /// [`asya_connect_model::ConnectionIndex::current`], which gets this from
    /// [`Source::connections`].
    pub fn unread(&self, path: &ItemPath) -> Option<Unread> {
        let own = self.entries.get(path).and_then(unread_item);
        first_changed(own, || self.unread_folder(path.parent()))
    }

    /// [`Source::unread`] of what lies directly in `folder`, its own file aside.
    fn unread_folder(&self, folder: ItemPath) -> Option<Unread> {
        let mut found = None;
        let mut at = folder;
        loop {
            let entry = self.entries.get(&at);
            let listing = self.unlisted.get(&at).map(|held| Unread {
                part: match entry {
                    Some(entry) => UnreadPart::FolderContents(entry.item.name().to_owned()),
                    None if at.is_root() => UnreadPart::SourceContents,
                    None => UnreadPart::FolderContents(at.file_name().to_owned()),
                },
                since: held.since,
                changed: held.changed,
            });
            found = first_changed(found, || entry.and_then(unread_item));
            found = first_changed(found, || listing);
            if at.is_root() {
                return found;
            }
            at = at.parent();
        }
    }

    /// Whether something could not be read for the moment, known before or not. No system says when
    /// another program lets go of a file, so a watched source is then refreshed again after
    /// [`crate::POLL_INTERVAL`].
    pub fn looks_again(&self) -> bool {
        self.look_again
    }

    /// The connection with this id.
    pub fn connection(&self, id: ConnectionId) -> Option<&ConnectionItem> {
        match self.item(self.entries.connection(id)?)? {
            Item::Connection(c) => Some(&**c),
            Item::Folder(_) => None,
        }
    }

    /// Every connection with what its folders give it, in path order, and what was not loaded:
    /// what the source gives to [`asya_connect_model::ConnectionIndex`], which finds jump hosts
    /// among all sources. A source that is offline gives its last read.
    pub fn connections(&self) -> SourceConnections<'_> {
        self.connections_as_if(None)
    }

    /// [`Source::connections`] as they would be with `edited` saved as the folder at `path`: what
    /// the folder's page counts with, before it is saved (how many take something from it, how
    /// many would ask for a new approval).
    pub fn connections_with<'a>(
        &'a self,
        path: &ItemPath,
        edited: &'a Folder,
    ) -> SourceConnections<'a> {
        self.connections_as_if(Some((path, Some(edited))))
    }

    fn connections_as_if<'a>(
        &'a self,
        edited: Option<(&ItemPath, Option<&'a Folder>)>,
    ) -> SourceConnections<'a> {
        // The folders above are the same for every connection of a folder.
        let mut above: HashMap<&str, (Vec<FolderAbove<'a>>, Option<Unread>)> = HashMap::new();
        let mut unread = HashMap::new();
        let connections = self
            .items()
            .filter_map(|item| match item {
                Item::Connection(c) => Some(c),
                Item::Folder(_) => None,
            })
            .map(|c| {
                let (above, unread_above) = above.entry(parent_str(&c.path)).or_insert_with(|| {
                    let folder = c.path.parent();
                    (
                        self.above(folder.clone(), edited),
                        self.unread_folder(folder),
                    )
                });
                let own = self.entries.get(&c.path).and_then(unread_item);
                if let Some(held) = first_changed(own, || unread_above.clone()) {
                    unread.insert(c.connection.id, held);
                }
                c.connection.effective(above)
            })
            .collect();
        SourceConnections {
            connections,
            not_loaded: self.not_loaded.clone(),
            unread,
        }
    }

    /// What the folders above an item that is (or would be) directly in `folder` say, the nearest
    /// first: for [`Connection::effective`] of a connection that is being edited, or is not saved
    /// yet.
    pub fn folders_above(&self, folder: &ItemPath) -> Vec<FolderAbove<'_>> {
        self.above(folder.clone(), None)
    }

    /// The connection with this id, with what its folders give it.
    pub fn effective(&self, id: ConnectionId) -> Option<Effective<'_>> {
        let item = self.connection(id)?;
        let above = self.folders_above(&item.path.parent());
        Some(item.connection.effective(&above))
    }

    /// The folders above, with what `edited` says in place of the file of the folder at its path;
    /// `None` there is a folder without a file.
    fn above<'a>(
        &'a self,
        folder: ItemPath,
        edited: Option<(&ItemPath, Option<&'a Folder>)>,
    ) -> Vec<FolderAbove<'a>> {
        let mut above = Vec::new();
        let mut at = folder;
        while !at.is_root() {
            match (edited, self.item(&at)) {
                (Some((path, folder)), _) if *path == at => {
                    above.extend(folder.map(FolderAbove::Read));
                }
                (_, Some(Item::Folder(item))) => match &item.folder {
                    Some(folder) => above.push(FolderAbove::Read(folder)),
                    None if item.unreadable => above.push(FolderAbove::NotRead),
                    // Made by hand, without a file: it says nothing.
                    None => {}
                },
                // Not a folder that was read: nobody knows what it says.
                _ => above.push(FolderAbove::NotRead),
            }
            at = at.parent();
        }
        above
    }

    /// The connections the source has and did not load, as far as they are known (the module's
    /// documentation).
    pub fn not_loaded(&self) -> &NotLoaded {
        &self.not_loaded
    }

    /// Puts together what was not loaded.
    fn note_not_loaded(&mut self) {
        let mut ids: HashSet<ConnectionId> = self
            .dropped
            .values()
            .filter_map(|dropped| match dropped.id {
                DroppedId::Connection(id) => Some(id),
                DroppedId::Folder(_) => None,
            })
            .collect();
        let mut unknown = self.unread;
        for (path, failed) in &self.failed {
            match failed.id {
                Some(id) => {
                    ids.insert(id);
                }
                None => unknown |= path.file_name() != FOLDER_FILE,
            }
        }
        self.not_loaded = NotLoaded { ids, unknown };
    }

    /// The names of the items directly in `folder`, connections and folders: what the editor
    /// checks a name against before it is saved, and what a copy or an import finds a free name
    /// among ([`asya_connect_model::copy_name`], [`asya_connect_model::unique_name`]).
    pub fn names_in(&self, folder: &ItemPath) -> NameSet {
        NameSet::from_names(self.entries.in_folder(folder).map(Item::name))
    }

    /// The items that have the same name as another one of their folder: what the tree marks
    /// "same name". Asya Connect writes none, so each was written by someone else, or came back by
    /// an Undo after its name was given to another item.
    pub fn same_names(&self) -> BTreeSet<ItemPath> {
        self.entries.same_names()
    }

    /// Refuses `name` when an item of `folder` other than `except` has it.
    fn check_name(
        &self,
        folder: &ItemPath,
        name: &str,
        except: Option<&ItemPath>,
    ) -> Result<(), WriteError> {
        match self
            .entries
            .named(folder, name)
            .find(|path| Some(*path) != except)
        {
            Some(other) => Err(WriteError::NameTaken { by: other.clone() }),
            None => Ok(()),
        }
    }

    /// Every folder read, the source's own folder first (to watch them).
    pub fn directories(&self) -> &[ItemPath] {
        &self.dirs
    }

    /// What the last refresh found wrong (files not loaded, links ignored, limits reached): the
    /// first [`MAX_PROBLEMS`], in the order found.
    pub fn problems(&self) -> &[Problem] {
        &self.problems
    }

    /// How many more problems the last refresh found than [`Source::problems`] lists.
    pub fn problems_not_listed(&self) -> usize {
        self.problems_not_listed
    }

    /// Reads the folder again and says what changed. When it cannot be reached, the source goes
    /// offline and keeps its items (no change is reported).
    pub fn refresh(&mut self) -> Vec<Change> {
        let (root, identity) = match open_root(&self.root).and_then(|root| {
            let identity = root.id()?;
            Ok((root, identity))
        }) {
            Ok(found) => found,
            Err(error) => {
                self.go_offline((&error).into());
                return Vec::new();
            }
        };
        let volume = root.volume().ok();
        if let Some(volume) = volume {
            self.volume = volume.kind;
        }
        let root = root.with_patience(Patience::new(PATIENCE));
        let same = self.identity == Some(identity);
        let scan = match self.scan(&root, same) {
            Ok(scan) => scan,
            Err(error) => {
                self.go_offline((&error).into());
                return Vec::new();
            }
        };
        let read_only = volume.is_some_and(|volume| volume.read_only);
        self.state = SourceState::Online {
            writable: !read_only && root.is_writable().unwrap_or(false),
        };
        let mut changes = Vec::new();
        if self.identity.is_some_and(|old| old != identity) {
            tracing::info!("a source's folder was replaced");
            changes.push(Change::SourceReplaced);
        }
        self.identity = Some(identity);
        changes.extend(diff(self.entries.by_path(), &scan.entries));
        self.note_unlisted(&scan, &mut changes);
        tracing::debug!(
            items = scan.entries.len(),
            problems = scan.problems.len(),
            changes = changes.len(),
            "source read"
        );
        self.entries = scan.entries.into();
        self.failed = scan.failed;
        self.dirs = scan.dirs;
        self.listings = scan.listings;
        self.unlisted = scan.unlisted;
        self.problems = scan.problems;
        self.problems_not_listed = scan.problems_not_listed;
        self.dropped = scan.dropped;
        self.unread = scan.unread;
        self.look_again = scan.look_again;
        self.other_spellings = scan.other_spellings;
        self.note_not_loaded();
        changes
    }

    /// Adds what another answer about the names of a folder changes ([`Source::unread`]): that folder,
    /// or for the source's own, which is no item, the items in it.
    fn note_unlisted(&self, scan: &Scan, changes: &mut Vec<Change>) {
        let folders: BTreeSet<&ItemPath> = scan
            .unlisted
            .keys()
            .chain(self.unlisted.keys())
            .filter(|path| scan.unlisted.get(*path) != self.unlisted.get(*path))
            .collect();
        if folders.is_empty() {
            return;
        }
        let told: HashSet<ItemPath> = changes
            .iter()
            .filter_map(|change| match change {
                Change::Added(path) | Change::Changed(path) | Change::Removed(path) => {
                    Some(path.clone())
                }
                Change::SourceReplaced => None,
            })
            .collect();
        let of_root = folders.contains(&ItemPath::root());
        let concerned = scan
            .entries
            .keys()
            .filter(|path| folders.contains(path) || (of_root && path.parent().is_root()));
        changes.extend(
            concerned
                .filter(|path| !told.contains(*path))
                .map(|path| Change::Changed(path.clone())),
        );
    }

    fn go_offline(&mut self, reason: OfflineReason) {
        if let SourceState::Offline { reason: old, .. } = &mut self.state {
            *old = reason;
            return;
        }
        tracing::info!("a source went offline");
        self.state = SourceState::Offline {
            since: SystemTime::now(),
            reason,
        };
    }

    /// Reads the whole folder; `same`: it is the one that was read before.
    fn scan(&self, root: &Dir, same: bool) -> Result<Scan, FsError> {
        let mut scan = Scan::new();
        scan.keeps = same;
        self.scan_dir(root, &ItemPath::root(), &mut scan)?;
        self.take_kept(&mut scan);
        scan.dirs.sort();
        scan.dirs.dedup();
        remove_duplicate_ids(&mut scan, self.entries.by_path());
        Ok(scan)
    }

    /// `path` is there and cannot be read now: what was read of it before stays, and of everything in
    /// it, if it is a folder ([`Source::take_kept`]). What is not known of it is said
    /// ([`Scan::unread`]). `current`: the version of the file or the folder that is there, if that
    /// could be told.
    fn keep(&self, path: &ItemPath, current: Option<Signature>, scan: &mut Scan) {
        scan.look_again = true;
        let known = scan.keeps
            && (self
                .entries
                .get(path)
                .is_some_and(|entry| matches!(entry.item, Item::Connection(_)))
                || self.failed.contains_key(path)
                || self
                    .dropped
                    .get(path)
                    .is_some_and(|dropped| matches!(dropped.id, DroppedId::Connection(_))));
        scan.unread |= !known;
        if !scan.keeps {
            return;
        }
        scan.kept.insert(path.clone(), current);
        let was_folder = path.is_root()
            || self
                .entries
                .get(path)
                .is_some_and(|entry| matches!(entry.item, Item::Folder(_)));
        if was_folder {
            // Where somebody put a file in the folder's place, that is another version as well.
            let listed = self.listings.get(path);
            let changed = listed
                .zip(current.as_ref())
                .map(|(listed, current)| !listed.same_contents(current));
            let held = Held::again(self.unlisted.get(path).copied(), changed, scan.now);
            scan.unlisted.insert(path.clone(), held);
            if let Some(listed) = listed {
                scan.listings.insert(path.clone(), *listed);
            }
        }
    }

    /// Puts into `scan` what was read before of everything it keeps: once, at its end, so that a
    /// source full of files that cannot be read costs no more than one that is read.
    ///
    /// What is kept counts as what is read does ([`Limits`]), or folders that are made unreadable one
    /// after the other, with new ones beside them, would pile up without an end. What goes beyond is
    /// not kept, and is something that could not be read.
    fn take_kept(&self, scan: &mut Scan) {
        let kept = std::mem::take(&mut scan.kept);
        if kept.is_empty() {
            return;
        }
        // A folder whose names could not be listed was read itself.
        let read: HashSet<&ItemPath> = kept
            .keys()
            .filter(|path| scan.entries.contains_key(*path))
            .collect();
        let is_kept = |path: &ItemPath| {
            let mut at = path.clone();
            loop {
                if kept.contains_key(&at) && !(at == *path && read.contains(path)) {
                    return true;
                }
                if at.is_root() {
                    return false;
                }
                at = at.parent();
            }
        };
        let limits = self.limits;
        // Whether there is room for what was at `path`. What lies in a folder that was listed was
        // counted there; items count as both.
        let has_room = |path: &ItemPath, is_item: bool, scan: &mut Scan| {
            if kept.contains_key(path) {
                return true;
            }
            let (entries, items) = (
                scan.seen < limits.max_entries,
                scan.items < limits.max_items,
            );
            if entries && (items || !is_item) {
                scan.seen += 1;
                scan.items += usize::from(is_item);
                return true;
            }
            if !scan.stopped {
                let max = if entries {
                    limits.max_items
                } else {
                    limits.max_entries
                };
                scan.problem(ItemPath::root().as_str(), ProblemKind::TooManyItems { max });
                scan.stopped = true;
            }
            scan.unread = true;
            false
        };
        // In path order: what is left out takes what is in it along, as that comes after it.
        for (path, entry) in self.entries.iter().filter(|(path, _)| is_kept(path)) {
            if has_room(path, true, scan) {
                // What is known of a folder that is not open is the folder's own version, not its
                // file's.
                let current = match &entry.item {
                    Item::Connection(_) => kept.get(path).copied().flatten(),
                    Item::Folder(_) => None,
                };
                let entry = entry.not_readable_now(current, scan.now);
                scan.entries.insert(path.clone(), entry);
            }
        }
        for (path, failed) in self.failed.iter().filter(|(path, _)| is_kept(path)) {
            if path.file_name() == FOLDER_FILE && read.contains(&path.parent()) {
                continue;
            }
            let is_item = path.file_name() != FOLDER_FILE;
            if !scan.failed.contains_key(path) && has_room(path, is_item, scan) {
                scan.failed.insert(path.clone(), failed.clone());
            }
        }
        for (path, dropped) in self.dropped.iter().filter(|(path, _)| is_kept(path)) {
            // A folder left out for its id has its entry as well, which was counted.
            let is_item = matches!(dropped.id, DroppedId::Connection(_));
            let fits = if is_item {
                scan.dropped.contains_key(path) || has_room(path, true, scan)
            } else {
                scan.entries.contains_key(path)
            };
            if fits {
                scan.dropped.entry(path.clone()).or_insert(*dropped);
            }
        }
        for path in self.dirs.iter().filter(|path| is_kept(path)) {
            if !path.is_root() && !scan.entries.contains_key(path) {
                continue;
            }
            scan.dirs.push(path.clone());
            if let Some(listed) = self.listings.get(path) {
                scan.listings.entry(path.clone()).or_insert(*listed);
            }
            if let Some(held) = self.unlisted.get(path) {
                scan.unlisted.entry(path.clone()).or_insert(*held);
            }
        }
        for (path, names) in &self.other_spellings.0 {
            // Its own spelling was seen in the folder it is in.
            if path.is_root() || !is_kept(&path.parent()) {
                continue;
            }
            for name in names {
                let at = path.parent().join(name);
                let counted = scan.entries.contains_key(&at) || scan.failed.contains_key(&at);
                if counted || has_room(&at, false, scan) {
                    let here = scan.other_spellings.0.entry(path.clone()).or_default();
                    here.insert(name.clone());
                }
            }
        }
    }

    /// The deepest folder read.
    fn max_depth(&self) -> usize {
        self.limits.max_depth.min(HARD_MAX_DEPTH)
    }

    /// Reads the folder `dir` at `path`, and every folder in it, depth first. Only the folders on
    /// the way down are open (one per level, at most [`HARD_MAX_DEPTH`] + 1), however many a
    /// folder holds. An error means the source as a whole cannot be reached.
    fn scan_dir(&self, dir: &Dir, path: &ItemPath, scan: &mut Scan) -> Result<(), FsError> {
        scan.dirs.push(path.clone());
        // Before its names: what changes while they are listed makes it another version.
        let version = dir.signature().ok();
        let budget = self.limits.max_entries.saturating_sub(scan.seen);
        let (names, more) = match fsops::list(dir, budget) {
            Ok(listing) => listing,
            Err(error) if error.is_unreachable() => return Err(error),
            Err(error) => {
                scan.problem(path.as_str(), ProblemKind::Unreadable(error.to_string()));
                scan.unshown(path.as_str());
                self.keep(path, version, scan);
                return Ok(());
            }
        };
        if let Some(version) = version {
            scan.listings.insert(path.clone(), version);
        }
        scan.seen += names.len();
        let mut too_long = false;
        // The files and folders that may be items, by what Windows and macOS compare.
        let mut spelled: HashMap<String, ItemPath> = HashMap::new();
        for listed in &names {
            if scan.stopped {
                return Ok(());
            }
            let name = listed.name.as_str();
            if listed.problem == Some(NameProblem::NotText) {
                let shown = path.join(&shown_name(name));
                scan.problem(shown.as_str(), ProblemKind::BadName);
                scan.unshown(shown.as_str());
                scan.unread = true;
                continue;
            }
            if is_hidden(name) {
                let hidden = path.join(name);
                if !scan.own.contains(&hidden) {
                    scan.unshown(hidden.as_str());
                }
                continue;
            }
            if !is_valid_component(name) {
                let shown = path.join(&shown_name(name));
                scan.problem(shown.as_str(), ProblemKind::BadName);
                scan.unshown(shown.as_str());
                scan.unread = true;
                continue;
            }
            let Some(child) = path.child(name) else {
                if !too_long {
                    scan.problem(path.as_str(), ProblemKind::PathTooLong);
                    too_long = true;
                }
                scan.unshown(path.join(name).as_str());
                scan.unread = true;
                continue;
            };
            if let Some(problem) = listed.problem {
                scan.problem(child.as_str(), ProblemKind::NotOnThisSystem(problem));
                scan.unshown(child.as_str());
                scan.unread = true;
                continue;
            }
            let key = name_key(name);
            scan.other_spellings.note(&child);
            let found = match look(dir, name) {
                Ok(Some(found)) => found,
                // Removed while we looked.
                Ok(None) => continue,
                Err(error) if error.is_unreachable() => return Err(error),
                // Told when the folder was loaded.
                Err(_) if name == FOLDER_FILE && !path.is_root() => continue,
                Err(error) => {
                    scan.problem(child.as_str(), ProblemKind::Unreadable(error.to_string()));
                    scan.unshown(child.as_str());
                    self.keep(&child, None, scan);
                    continue;
                }
            };
            let kind = found.kind;
            if name != FOLDER_FILE && same_file_name(name, FOLDER_FILE) {
                self.other_folder_file(dir, path, &child, found.signature.id(), scan)?;
                continue;
            }
            match kind {
                // In place of a folder's own file: told when the folder was loaded.
                EntryKind::Link if name == FOLDER_FILE && !path.is_root() => {
                    scan.unshown(child.as_str());
                    continue;
                }
                EntryKind::Link => {
                    scan.problem(child.as_str(), ProblemKind::SymbolicLink);
                    scan.unshown(child.as_str());
                    // What it points to may be a connection, or a folder of them.
                    scan.unread |= name != FOLDER_FILE;
                    continue;
                }
                EntryKind::Folder if child.depth() > self.max_depth() => {
                    let max = self.max_depth();
                    scan.problem(child.as_str(), ProblemKind::TooDeep { max });
                    scan.unshown(child.as_str());
                    scan.unread = true;
                    continue;
                }
                EntryKind::Folder => {}
                EntryKind::File if is_connection_file(name) => {}
                // A folder's own file belongs to the folder item.
                EntryKind::File if name == FOLDER_FILE => continue,
                // Other files (a README, an editor's backup) and special files are not ours.
                _ => {
                    scan.unshown(child.as_str());
                    continue;
                }
            }
            if let Err(problem) = portable(name) {
                scan.problem(child.as_str(), ProblemKind::NotOnWindows(problem));
            }
            if let Some(other) = spelled.insert(key, child.clone()) {
                scan.problem(child.as_str(), ProblemKind::SameFileName { other });
            }
            scan.items += 1;
            if scan.items > self.limits.max_items {
                let max = self.limits.max_items;
                scan.problem(path.as_str(), ProblemKind::TooManyItems { max });
                scan.stopped = true;
                scan.unread = true;
                return Ok(());
            }
            if kind == EntryKind::Folder {
                let child_dir = match open_dir(dir, name) {
                    Ok(child_dir) => child_dir,
                    Err(error) if error.is_unreachable() => return Err(error),
                    Err(error) => {
                        scan.problem(child.as_str(), ProblemKind::Unreadable(error.to_string()));
                        scan.unshown(child.as_str());
                        if is_gone(&error) {
                            scan.unread = true;
                        } else {
                            self.keep(&child, Some(found.signature), scan);
                        }
                        continue;
                    }
                };
                self.load_folder(&child_dir, &child, scan)?;
                // `child_dir` stays open only while its own folders are read.
                self.scan_dir(&child_dir, &child, scan)?;
            } else {
                self.load_connection(dir, &child, scan)?;
            }
        }
        if more {
            let max = self.limits.max_entries;
            scan.problem(path.as_str(), ProblemKind::TooManyItems { max });
            scan.stopped = true;
            scan.unread = true;
        }
        Ok(())
    }

    /// Notes `child`, a `folder.toml` of the folder `path` spelled otherwise (`Folder.toml`). Windows
    /// and macOS read it as the folder's own file, Linux does not; so it is told everywhere, and
    /// where it was not read the folder is one whose file could not be used: what it says for its
    /// connections is not known here, and none of them may connect as if it said nothing.
    fn other_folder_file(
        &self,
        dir: &Dir,
        path: &ItemPath,
        child: &ItemPath,
        id: FileId,
        scan: &mut Scan,
    ) -> Result<(), FsError> {
        if path.is_root() {
            // Reserved and ignored, as `folder.toml` is there.
            return Ok(());
        }
        scan.problem(child.as_str(), FileError::FolderFileName.into());
        let was_read = match look(dir, FOLDER_FILE) {
            Ok(found) => found.is_some_and(|found| found.signature.id() == id),
            Err(error) if error.is_unreachable() => return Err(error),
            Err(_) => false,
        };
        if !was_read {
            scan.unshown(child.as_str());
            if let Some(Entry {
                item: Item::Folder(folder),
                ..
            }) = scan.entries.get_mut(path)
                && folder.folder.is_none()
            {
                folder.unreadable = true;
            }
        }
        Ok(())
    }

    /// Reads a file unless its cached state says it did not change. `Ok(None)` when there is none
    /// (any more).
    fn read_file(
        &self,
        dir: &Dir,
        name: &str,
        key: &ItemPath,
        cached: Option<Signature>,
        scan: &mut Scan,
    ) -> Result<Option<FileRead>, FsError> {
        let current = match look(dir, name) {
            Ok(Some(found)) if found.kind == EntryKind::File => found.signature,
            Ok(Some(found)) => {
                let kind = match found.kind {
                    EntryKind::Link => ProblemKind::SymbolicLink,
                    _ => FileError::NotAFile.into(),
                };
                scan.problem(key.as_str(), kind);
                return Ok(Some(FileRead::Failed));
            }
            Ok(None) => return Ok(None),
            Err(error) if error.is_unreachable() => return Err(error),
            Err(error) => {
                scan.problem(key.as_str(), ProblemKind::Unreadable(error.to_string()));
                scan.unshown(key.as_str());
                return Ok(Some(FileRead::NotNow(None)));
            }
        };
        if cached == Some(current) {
            return Ok(Some(FileRead::Unchanged(current)));
        }
        if let Some(failed) = self.failed.get(key)
            && failed.signature == current
            && is_trusted(&current, SystemTime::now())
        {
            scan.failed.insert(key.clone(), failed.clone());
            scan.problem(key.as_str(), failed.error.clone().into());
            return Ok(Some(FileRead::Failed));
        }
        match fsops::read(dir, name, self.limits.max_file_bytes) {
            Ok(Some((bytes, signature))) => Ok(Some(FileRead::Read(bytes, signature))),
            Ok(None) => Ok(None),
            Err(FsError::Link | FsError::NotAFile) => {
                scan.problem(key.as_str(), FileError::NotAFile.into());
                Ok(Some(FileRead::Failed))
            }
            Err(FsError::TooLarge { .. }) => {
                let error = FileError::TooLarge {
                    max: self.limits.max_file_bytes,
                };
                scan.fail(key, current, error, None);
                Ok(Some(FileRead::Failed))
            }
            Err(error) if error.is_unreachable() => Err(error),
            Err(error) => {
                scan.problem(key.as_str(), ProblemKind::Unreadable(error.to_string()));
                scan.unshown(key.as_str());
                Ok(Some(FileRead::NotNow(Some(current))))
            }
        }
    }

    fn load_connection(&self, dir: &Dir, path: &ItemPath, scan: &mut Scan) -> Result<(), FsError> {
        let now = scan.now;
        let previous = self.entries.get(path).filter(|e| e.trusted);
        let cached = previous.and_then(|e| e.signature);
        match self.read_file(dir, path.file_name(), path, cached, scan)? {
            None => {}
            // With an entry in `scan.failed` what is known of its id is there.
            Some(FileRead::Failed) => scan.unread |= !scan.failed.contains_key(path),
            Some(FileRead::NotNow(current)) => self.keep(path, current, scan),
            Some(FileRead::Unchanged(_)) => {
                if let Some(previous) = previous {
                    scan.entries.insert(path.clone(), previous.clone());
                }
            }
            Some(FileRead::Read(bytes, signature)) => {
                match parse_connection(&bytes, self.limits.max_file_bytes) {
                    Ok(parsed) => {
                        let item = Item::Connection(Box::new(ConnectionItem {
                            path: path.clone(),
                            connection: parsed.value,
                            revision: Revision::of(&bytes),
                            unknown_keys: parsed.unknown_keys,
                            warnings: parsed.warnings,
                        }));
                        scan.entries
                            .insert(path.clone(), Entry::new(item, signature, now));
                    }
                    Err(error) => scan.fail(path, signature, error, connection_id_in(&bytes)),
                }
            }
        }
        Ok(())
    }

    fn load_folder(&self, dir: &Dir, path: &ItemPath, scan: &mut Scan) -> Result<(), FsError> {
        let now = scan.now;
        let file_key = path.join(FOLDER_FILE);
        // A file that could not be used is not "unchanged": its problem has to be told again, and
        // one left out for its id is good once the other folder is gone.
        let previous = self
            .entries
            .get(path)
            .filter(|e| e.trusted && !matches!(&e.item, Item::Folder(f) if f.unreadable));
        let cached = previous.and_then(|e| e.signature);
        let bare = |path: &ItemPath| FolderItem {
            path: path.clone(),
            folder: None,
            unreadable: false,
            revision: None,
            unknown_keys: Vec::new(),
            warnings: Vec::new(),
        };
        let read = self.read_file(dir, FOLDER_FILE, &file_key, cached, scan)?;
        let entry = match read {
            None => Entry {
                item: Item::Folder(bare(path)),
                signature: None,
                trusted: true,
                held: None,
            },
            Some(FileRead::NotNow(current)) => {
                scan.look_again = true;
                let before = self
                    .entries
                    .get(path)
                    .filter(|entry| scan.keeps && matches!(entry.item, Item::Folder(_)));
                if let Some(dropped) = self.dropped.get(path).filter(|_| scan.keeps) {
                    scan.dropped.insert(path.clone(), *dropped);
                }
                match before {
                    Some(before) if matches!(&before.item, Item::Folder(f) if f.folder.is_some()) => {
                        before.not_readable_now(current, now)
                    }
                    // What it says was not known before either. It had no file, perhaps: it has one now.
                    _ => {
                        let failed = self.failed.get(&file_key).filter(|_| scan.keeps);
                        let changed = before.and_then(|before| {
                            let current = current?;
                            match &before.item {
                                Item::Folder(f) if !f.unreadable => Some(true),
                                _ => before
                                    .signature
                                    .or(failed.map(|failed| failed.signature))
                                    .map(|read| !read.same_contents(&current)),
                            }
                        });
                        // The mistake in it is still the one of this version.
                        let revision =
                            before
                                .zip(failed)
                                .and_then(|(before, _)| match &before.item {
                                    Item::Folder(f) => f.revision,
                                    Item::Connection(_) => None,
                                });
                        // Kept, to compare with at the next refresh.
                        if let Some(failed) = failed {
                            scan.failed.insert(file_key.clone(), failed.clone());
                        }
                        let held = before.and_then(|before| before.held);
                        Entry {
                            item: Item::Folder(FolderItem {
                                unreadable: true,
                                revision,
                                ..bare(path)
                            }),
                            signature: before.and_then(|before| before.signature),
                            trusted: false,
                            held: Some(Held::again(held, changed, now)),
                        }
                    }
                }
            }
            Some(FileRead::Failed) => {
                // The same file that could not be used before is still the version read then.
                let signature = |failed: &HashMap<ItemPath, Failed>| {
                    failed.get(&file_key).map(|failed| failed.signature)
                };
                let before = signature(&self.failed);
                let revision = match self.entries.get(path).map(|e| &e.item) {
                    Some(Item::Folder(f))
                        if before.is_some() && before == signature(&scan.failed) =>
                    {
                        f.revision
                    }
                    _ => None,
                };
                Entry {
                    item: Item::Folder(FolderItem {
                        unreadable: true,
                        revision,
                        ..bare(path)
                    }),
                    signature: None,
                    trusted: true,
                    held: None,
                }
            }
            Some(FileRead::Unchanged(signature)) => match previous {
                Some(previous) => previous.clone(),
                None => Entry::new(Item::Folder(bare(path)), signature, now),
            },
            Some(FileRead::Read(bytes, signature)) => {
                let item = match parse_folder(&bytes, self.limits.max_file_bytes, path.file_name())
                {
                    Ok(parsed) => FolderItem {
                        path: path.clone(),
                        folder: Some(parsed.value),
                        unreadable: false,
                        revision: Some(Revision::of(&bytes)),
                        unknown_keys: parsed.unknown_keys,
                        warnings: parsed.warnings,
                    },
                    Err(error) => {
                        scan.fail(&file_key, signature, error, None);
                        FolderItem {
                            unreadable: true,
                            revision: Some(Revision::of(&bytes)),
                            ..bare(path)
                        }
                    }
                };
                Entry::new(Item::Folder(item), signature, now)
            }
        };
        scan.entries.insert(path.clone(), entry);
        Ok(())
    }

    // Writing.

    fn root_for_write(&mut self) -> Result<Dir, WriteError> {
        match &self.state {
            SourceState::Offline { reason, .. } => return Err(WriteError::Offline(reason.clone())),
            SourceState::Online { writable: false } => return Err(WriteError::ReadOnly),
            SourceState::Online { writable: true } => {}
        }
        let root = open_root(&self.root).map_err(|error| {
            let reason = OfflineReason::from(&error);
            self.go_offline(reason.clone());
            WriteError::Offline(reason)
        })?;
        if self.identity != Some(root.id()?) {
            return Err(WriteError::SourceReplaced);
        }
        Ok(root)
    }

    /// What a step that changes something failed with. When it may have been done all the same, the
    /// source is read again first, so that what it shows is what there is; a source that still does
    /// not answer goes offline by that.
    fn change_failed(&mut self, error: FsError) -> WriteError {
        self.settle(WriteError::of_change(error))
    }

    /// As [`Source::change_failed`], for an error that was told already.
    fn settle(&mut self, error: WriteError) -> WriteError {
        if error.may_have_happened() {
            tracing::info!("a source stopped answering while it was being changed");
            self.refresh();
        }
        error
    }

    /// Whether a file or folder called `name` can be made in `dir`, the folder `parent`, on this
    /// system and beside what is there on the others: nothing has the name, nor another spelling of
    /// it that Windows and macOS take for the same. Those are known from the last refresh and from a
    /// look at the usual one, so a folder is not listed for every new file.
    fn is_free(&self, dir: &Dir, parent: &ItemPath, name: &str) -> Result<bool, FsError> {
        let key = name_key(name);
        if self.other_spellings.holds(parent, &key) {
            return Ok(false);
        }
        match look(dir, name) {
            Ok(None) => {}
            // This system has no such name: an item deleted on another one is brought back.
            Ok(Some(_)) | Err(FsError::BadName(_)) => return Ok(false),
            Err(error) => return Err(error),
        }
        if key == name {
            return Ok(true);
        }
        match look(dir, &key) {
            Ok(found) => Ok(found.is_none()),
            // Longer than a name can be: nothing is called so.
            Err(FsError::BadName(_)) => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// The first of `names` that is free in `into` (the folder `parent`) for `old` of `dir`, which is
    /// renamed to it. `None`: none was.
    fn rename_to_free(
        &self,
        dir: &Dir,
        old: &str,
        into: &Dir,
        parent: &ItemPath,
        names: &[String],
    ) -> Result<Option<Placed>, FsError> {
        for name in names {
            if !self.is_free(into, parent, name)? {
                continue;
            }
            match fsops::rename(dir, old, into, name) {
                Ok(synced) => {
                    let path = parent.join(name);
                    return Ok(Some(Placed { path, synced }));
                }
                Err(FsError::AlreadyExists) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Gives the file or folder at `path` (in `dir`) the first of `names` that is free there, or
    /// leaves it its own when that comes first. Nothing fails for this: the name of a file is only a
    /// convenience, and what it holds is saved.
    ///
    /// When the disk stopped answering meanwhile, where the file is now is not known: the source is
    /// then offline, and the next refresh says.
    fn rename_here(&mut self, dir: &Dir, path: &ItemPath, names: &[String]) -> Placed {
        let old = path.file_name();
        let parent = path.parent();
        let names = match names.iter().position(|name| same_file_name(name, old)) {
            Some(own) => &names[..own],
            None => names,
        };
        let synced = match self.rename_to_free(dir, old, dir, &parent, names) {
            Ok(Some(placed)) => {
                self.other_spellings.forget(path);
                return placed;
            }
            Ok(None) => Synced::Done,
            Err(error) => {
                tracing::debug!("a saved item kept its old file name: {error}");
                if WriteError::of_change(error).may_have_happened() {
                    self.go_offline(OfflineReason::Unreachable(
                        "it stopped answering while a file was being renamed".to_owned(),
                    ));
                    Synced::Failed
                } else {
                    Synced::Done
                }
            }
        };
        Placed {
            path: path.clone(),
            synced,
        }
    }

    fn check_new_connection_id(
        &self,
        id: ConnectionId,
        except: Option<&ItemPath>,
    ) -> Result<(), WriteError> {
        let held = self
            .entries
            .connection(id)
            .is_some_and(|path| Some(path) != except);
        // A connection that is loaded (`except`) may be saved though another file has its id.
        let left_out = except.is_none() && self.not_loaded.ids.contains(&id);
        if held || left_out {
            Err(WriteError::DuplicateId)
        } else {
            Ok(())
        }
    }

    fn check_room(&self) -> Result<(), WriteError> {
        if self.entries.len() >= self.limits.max_items {
            return Err(WriteError::TooManyItems {
                max: self.limits.max_items,
            });
        }
        Ok(())
    }

    fn check_size(&self, text: &str) -> Result<(), WriteError> {
        if u64::try_from(text.len()).map_or(true, |len| len > self.limits.max_file_bytes) {
            return Err(WriteError::TooLarge {
                max: self.limits.max_file_bytes,
            });
        }
        Ok(())
    }

    /// Records a connection just written, as if it had been read.
    fn remember_connection(&mut self, dir: &Dir, path: ItemPath, text: &str) {
        self.other_spellings.note(&path);
        let signature = look(dir, path.file_name())
            .ok()
            .flatten()
            .map(|found| found.signature);
        if let Ok(parsed) = parse_connection(text.as_bytes(), self.limits.max_file_bytes) {
            let item = Item::Connection(Box::new(ConnectionItem {
                path: path.clone(),
                connection: parsed.value,
                revision: Revision::of(text.as_bytes()),
                unknown_keys: parsed.unknown_keys,
                warnings: parsed.warnings,
            }));
            // Written just now: inside the racy window, so the next refresh reads it once more.
            self.entries.insert(
                path,
                Entry {
                    item,
                    signature,
                    trusted: false,
                    held: None,
                },
            );
        }
    }

    /// Saves a new connection in `folder` (the root for the top level), under a file name made
    /// from its name, which is written in NFC. A name the folder has already is refused
    /// ([`WriteError::NameTaken`]). Returns where it was saved.
    pub fn create_connection(
        &mut self,
        folder: &ItemPath,
        connection: &Connection,
    ) -> Result<Saved, WriteError> {
        connection.check().map_err(WriteError::Invalid)?;
        self.check_new_connection_id(connection.id, None)?;
        self.check_name(folder, connection.name.as_str(), None)?;
        self.check_room()?;
        let connection = &with_nfc_name(connection);
        let names: Vec<String> = connection_file_names(connection.name.as_str())
            .take(MAX_NAME_TRIES)
            .collect();
        if !fits(folder, &names) {
            return Err(WriteError::PathTooLong);
        }
        let root = self.root_for_write()?;
        let dir = open_path(&root, folder).map_err(not_found)?;
        let text = render_connection(connection, None);
        self.check_size(&text)?;
        for name in names {
            if !self.is_free(&dir, folder, &name)? {
                continue;
            }
            match fsops::write(&dir, &name, text.as_bytes(), Replace::New) {
                Ok(written) => {
                    let path = folder.join(&name);
                    self.remember_connection(&dir, path.clone(), &text);
                    return Ok(Saved {
                        path,
                        revision: Revision::of(text.as_bytes()),
                        synced: written.folder,
                    });
                }
                Err(FsError::AlreadyExists) => continue,
                Err(error) => return Err(self.change_failed(error)),
            }
        }
        Err(WriteError::Io(io::Error::other(
            "no free file name: a thousand files already have names like this connection's",
        )))
    }

    /// [`Source::create_connection`] for one the user made in the editor. What it also returns says
    /// what saving it allowed ([`TypedChange::allowed`]). Everything else that makes a connection
    /// (an import, a copy) uses the other call, as nobody typed what is in it.
    pub fn create_typed_connection(
        &mut self,
        folder: &ItemPath,
        connection: &Connection,
    ) -> Result<(Saved, TypedChange), WriteError> {
        let saved = self.create_connection(folder, connection)?;
        let change = TypedChange::made(connection.clone(), self.folders_now(folder));
        Ok((saved, change))
    }

    /// Saves an edited connection over the version `base` it was read as.
    ///
    /// If the file changed or went away since (someone else saved it), nothing is written and
    /// [`WriteError::Conflict`] carries their version: both are kept, and the caller shows the
    /// conflict screen. Keys this version does not know and comments are kept. A new name renames
    /// the file to match, after the content is written: a crash in between, or a rename that
    /// fails, leaves the new content under the old file name, never two files; the file name is
    /// only a convenience, the connection is saved either way.
    ///
    /// A new name that another item of the folder has is refused ([`WriteError::NameTaken`]). A
    /// connection that shares its name with another one already (someone else wrote it) can still
    /// be saved while it keeps that name.
    pub fn save_connection(
        &mut self,
        path: &ItemPath,
        base: &Revision,
        connection: &Connection,
    ) -> Result<Saved, WriteError> {
        self.save_over(path, base, connection)
            .map(|(saved, _)| saved)
    }

    /// [`Source::save_connection`] for what the user changed in the editor. What it also returns
    /// says what saving it allowed ([`TypedChange::allowed`]): it has what the file said when it
    /// was written over, and what the folders above it say now, which may be something else than
    /// when the editor was opened.
    pub fn save_typed_connection(
        &mut self,
        path: &ItemPath,
        base: &Revision,
        connection: &Connection,
    ) -> Result<(Saved, TypedChange), WriteError> {
        let (saved, before) = self.save_over(path, base, connection)?;
        let folders = self.folders_now(&saved.path.parent());
        Ok((
            saved,
            TypedChange::edited(before, connection.clone(), folders),
        ))
    }

    /// The folders above an item of `folder` as their files are now, the nearest first: `None` for
    /// one whose file is there, or may be, and could not be used. One without a file is left out.
    fn folders_now(&self, folder: &ItemPath) -> Vec<Option<Folder>> {
        let root = open_root(&self.root).ok();
        let max = self.limits.max_file_bytes;
        let mut folders = Vec::new();
        let mut at = folder.clone();
        while !at.is_root() {
            // A copy's file can be read, and still says nothing (`remove_duplicate_ids`).
            let left_out = matches!(self.item(&at), Some(Item::Folder(f)) if f.unreadable);
            let dir = match &root {
                Some(root) if !left_out => open_path(root, &at).ok(),
                _ => None,
            };
            match dir.map(|dir| self.read_folder_file(&dir)) {
                Some(Ok(None)) => {}
                Some(Ok(Some(bytes))) => {
                    let parsed = parse_folder(&bytes, max, at.file_name());
                    folders.push(parsed.ok().map(|parsed| parsed.value));
                }
                Some(Err(_)) | None => folders.push(None),
            }
            at = at.parent();
        }
        folders
    }

    /// Saves a connection, and returns what the file said before, if it could be read as one.
    fn save_over(
        &mut self,
        path: &ItemPath,
        base: &Revision,
        connection: &Connection,
    ) -> Result<(Saved, Option<Connection>), WriteError> {
        if !matches!(self.item(path), Some(Item::Connection(_))) {
            return Err(WriteError::NotFound);
        }
        connection.check().map_err(WriteError::Invalid)?;
        self.check_new_connection_id(connection.id, Some(path))?;
        let root = self.root_for_write()?;
        let parent = path.parent();
        let dir = open_path(&root, &parent).map_err(gone_or_failed)?;
        let name = path.file_name();
        let (bytes, signature) = match fsops::read(&dir, name, self.limits.max_file_bytes) {
            Ok(Some(read)) => read,
            Ok(None) | Err(FsError::Link | FsError::NotAFile) => {
                return Err(WriteError::Conflict(Conflict::Deleted));
            }
            Err(FsError::TooLarge { .. }) => {
                return Err(WriteError::Unreadable(FileError::TooLarge {
                    max: self.limits.max_file_bytes,
                }));
            }
            Err(error) => return Err(error.into()),
        };
        let current = Revision::of(&bytes);
        let theirs = parse_connection(&bytes, self.limits.max_file_bytes);
        if current != *base {
            return Err(WriteError::Conflict(Conflict::Changed {
                theirs: Box::new(theirs.map(|p| p.value)),
                revision: current,
                modified: signature.modified(),
            }));
        }
        check_rewritable(&bytes, self.limits.max_file_bytes).map_err(WriteError::Unreadable)?;
        let previous_text = String::from_utf8_lossy(&bytes);
        let old_name = theirs.as_ref().ok().map(|p| p.value.name.clone());
        if let Ok(theirs) = &theirs
            && theirs.value.id != connection.id
        {
            return Err(WriteError::IdChanged);
        }
        // Nothing changed: the file is left exactly as it is (no write to a shared folder, no
        // change event for everyone else).
        if let Ok(theirs) = &theirs
            && theirs.value == *connection
        {
            let saved = Saved {
                path: path.clone(),
                revision: current,
                synced: Synced::Done,
            };
            return Ok((saved, Some(theirs.value.clone())));
        }
        let old_name = old_name.map(|name| name.to_nfc());
        if !old_name
            .as_ref()
            .is_some_and(|old| same_name(old.as_str(), connection.name.as_str()))
        {
            self.check_name(&parent, connection.name.as_str(), Some(path))?;
        }
        let connection = &with_nfc_name(connection);
        let text = render_connection(connection, Some(&previous_text));
        self.check_size(&text)?;
        let written = fsops::write(&dir, name, text.as_bytes(), Replace::Existing)
            .map_err(|error| self.change_failed(error))?;

        // The content is saved; from here on nothing fails the save.
        let placed = if old_name.as_ref() == Some(&connection.name) {
            Placed {
                path: path.clone(),
                synced: Synced::Done,
            }
        } else {
            let names: Vec<String> = connection_file_names(connection.name.as_str())
                .take(MAX_NAME_TRIES)
                .take_while(|name| parent.child(name).is_some())
                .collect();
            self.rename_here(&dir, path, &names)
        };
        self.entries.remove(path);
        self.remember_connection(&dir, placed.path.clone(), &text);
        let saved = Saved {
            path: placed.path,
            revision: Revision::of(text.as_bytes()),
            synced: weaker(written.folder, placed.synced),
        };
        Ok((saved, theirs.ok().map(|theirs| theirs.value)))
    }

    /// Makes a folder in `parent` with a `folder.toml`, atomically: it is built under a hidden
    /// name and renamed into place, so others never see it half made. Its name is written in NFC;
    /// one that `parent` has already is refused ([`WriteError::NameTaken`]).
    pub fn create_folder(
        &mut self,
        parent: &ItemPath,
        folder: &Folder,
    ) -> Result<Placed, WriteError> {
        let max = self.max_depth();
        if parent.depth() + 1 > max {
            return Err(WriteError::TooDeep { max });
        }
        let id_taken = self.entries.folder(folder.id).is_some()
            || self
                .dropped
                .values()
                .any(|d| d.id == DroppedId::Folder(folder.id));
        if id_taken {
            return Err(WriteError::DuplicateId);
        }
        self.check_name(parent, folder.name.as_str(), None)?;
        self.check_room()?;
        let folder = &folder_with_nfc_name(folder);
        let names: Vec<String> = folder_dir_names(folder.name.as_str())
            .take(MAX_NAME_TRIES)
            .collect();
        if !fits(parent, &names) {
            return Err(WriteError::PathTooLong);
        }
        let root = self.root_for_write()?;
        let parent_dir = open_path(&root, parent).map_err(not_found)?;
        let text = render_folder(folder, None);
        let hidden = temp_name(names.first().map_or("folder", String::as_str));
        fsops::make_dir(&parent_dir, &hidden).map_err(|error| self.change_failed(error))?;
        let built = (|| {
            let dir = open_dir(&parent_dir, &hidden)?;
            let written = fsops::write(&dir, FOLDER_FILE, text.as_bytes(), Replace::New)?;
            // Windows renames no folder that is open.
            drop(dir);
            let placed = self.rename_to_free(&parent_dir, &hidden, &parent_dir, parent, &names)?;
            Ok::<_, FsError>(placed.map(|placed| Placed {
                synced: weaker(written.folder, placed.synced),
                ..placed
            }))
        })();
        let error = match built {
            Ok(Some(placed)) => {
                self.remember_folder(&parent_dir, &placed.path, &text);
                return Ok(placed);
            }
            Ok(None) => WriteError::Io(io::Error::other(
                "no free folder name: a thousand folders already have names like it",
            )),
            Err(error) => WriteError::of_change(error),
        };
        if !error.may_have_happened() {
            // The hidden folder is ours; if removing it fails it is a leftover that
            // `sweep_leftovers` removes later. When the disk stopped answering it may be the new folder
            // already, and is left alone.
            let _ = fsops::remove(&parent_dir, &hidden);
        }
        Err(self.settle(error))
    }

    /// Takes out everything that was read at `path` and under it.
    fn forget(&mut self, path: &ItemPath) {
        for gone in self.entries.under(path) {
            self.entries.remove(&gone);
        }
        self.failed.retain(|p, _| !p.starts_with(path));
        self.dropped.retain(|p, _| !p.starts_with(path));
        self.dirs.retain(|p| !p.starts_with(path));
        self.listings.retain(|p, _| !p.starts_with(path));
        self.unlisted.retain(|p, _| !p.starts_with(path));
        self.other_spellings.forget(path);
        self.note_not_loaded();
    }

    /// Records a folder just made, as if it had been read.
    fn remember_folder(&mut self, parent: &Dir, path: &ItemPath, text: &str) {
        let Ok(parsed) = parse_folder(
            text.as_bytes(),
            self.limits.max_file_bytes,
            path.file_name(),
        ) else {
            return;
        };
        let signature = open_dir(parent, path.file_name())
            .and_then(|dir| look(&dir, FOLDER_FILE))
            .ok()
            .flatten()
            .map(|found| found.signature);
        let item = Item::Folder(FolderItem {
            path: path.clone(),
            folder: Some(parsed.value),
            unreadable: false,
            revision: Some(Revision::of(text.as_bytes())),
            unknown_keys: parsed.unknown_keys,
            warnings: parsed.warnings,
        });
        // What was last read at this path is not in the folder just made.
        self.forget(path);
        self.other_spellings.note(path);
        // As for a connection: the next refresh reads it once more.
        let entry = Entry {
            item,
            signature,
            trusted: false,
            held: None,
        };
        self.entries.insert(path.clone(), entry);
        if let Err(at) = self.dirs.binary_search(path) {
            self.dirs.insert(at, path.clone());
        }
    }

    /// Saves a folder's name and notes into its `folder.toml` (made if it has none), over the
    /// version `base` it was read as (`None`: it had no file). A new name renames the folder,
    /// after the file is written; if that rename fails, the folder keeps its directory name and
    /// the new name is still saved. A new name that another item beside it has is refused
    /// ([`WriteError::NameTaken`]), as for [`Source::save_connection`]. Returns where the folder is.
    ///
    /// A folder whose file could not be used ([`FolderItem::unreadable`]) is refused, with what is
    /// wrong with it: what the file gives the connections in the folder is not known, so the caller
    /// did not show it, and the save would take it away without a word.
    /// [`Source::replace_unreadable_folder_file`] does that when the user wants it.
    pub fn save_folder(
        &mut self,
        path: &ItemPath,
        base: Option<&Revision>,
        folder: &Folder,
    ) -> Result<Placed, WriteError> {
        self.write_folder(path, base, folder, false)
            .map(|(placed, _)| placed)
    }

    /// [`Source::save_folder`] for what the user typed in the folder's page. What it also returns,
    /// given to [`Source::by_typed_folder`], says what saving it allowed. A new folder needs no such
    /// call, as nothing is in it; its connections are typed, moved or copied there.
    pub fn save_typed_folder(
        &mut self,
        path: &ItemPath,
        base: Option<&Revision>,
        folder: &Folder,
    ) -> Result<(Placed, TypedFolder), WriteError> {
        let (placed, before) = self.write_folder(path, base, folder, false)?;
        Ok((placed, TypedFolder::edited(before, folder.clone())))
    }

    /// What typing `change` for the folder at `path` does to the connections below it
    /// ([`TypedFolder::on`]): `path` is where the folder was placed, `id` this source's local id,
    /// `index` holds the connections of every open source, read after the save, and `standing` gives
    /// what this computer knows of a connection's approval.
    ///
    /// It can also be asked before saving, with what the folder says now and what is typed so far and
    /// [`Source::connections_with`] in the index: how many will ask, for the page's last line. Nothing
    /// of that answer is kept as an approval.
    ///
    /// The connections are as they were last read. One that somebody changed meanwhile has other
    /// powers than the ones approved here, and asks.
    ///
    /// # Errors
    /// What `standing` could not find out.
    pub fn by_typed_folder<'a, E>(
        &'a self,
        path: &ItemPath,
        change: &'a TypedFolder,
        id: SourceId,
        index: &ConnectionIndex<'_>,
        standing: impl Fn(ConnectionId) -> Result<Standing, E>,
    ) -> Result<AllowedByFolder, E> {
        let mut allowed = AllowedByFolder::default();
        for item in self.items() {
            let Item::Connection(item) = item else {
                continue;
            };
            if !item.path.starts_with(path) {
                continue;
            }
            let with = |folder| self.above(item.path.parent(), Some((path, folder)));
            let connection = &item.connection;
            let before = connection.effective(&with(change.before()));
            let after = connection.effective(&with(Some(change.after())));
            let standing = standing(connection.id)?;
            match (change.on(&before, &after, id, index, standing), standing) {
                (ByFolder::Same, _) => {}
                (ByFolder::Approved(powers), Standing::Approved(was)) => {
                    allowed.approved.push(StaysApproved {
                        connection: connection.id,
                        was,
                        powers: *powers,
                    })
                }
                // Without an approval there is none to go on.
                (ByFolder::Approved(_), Standing::Never | Standing::Withdrawn)
                | (ByFolder::Asks, _) => {
                    allowed.asks.push(connection.id);
                }
            }
        }
        Ok(allowed)
    }

    /// [`Source::save_folder`] also over a `folder.toml` that could not be used: for when the user
    /// was told that what it says for the connections in the folder (their jump host, their
    /// sign-in) is lost, and wants `folder` in its place. Its id is one no other folder of the
    /// source has.
    ///
    /// What is not even TOML of this format is not written over by this call either
    /// ([`WriteError::Unreadable`]): a newer version may have written it.
    pub fn replace_unreadable_folder_file(
        &mut self,
        path: &ItemPath,
        base: Option<&Revision>,
        folder: &Folder,
    ) -> Result<Placed, WriteError> {
        let loaded = self.entries.folder(folder.id);
        let id_taken = loaded.is_some_and(|holder| holder != path)
            || self
                .dropped
                .iter()
                .any(|(p, dropped)| dropped.id == DroppedId::Folder(folder.id) && p != path);
        if id_taken {
            return Err(WriteError::DuplicateId);
        }
        self.write_folder(path, base, folder, true)
            .map(|(placed, _)| placed)
    }

    /// Saves a folder's file, and returns what it said before, if there was one that could be read.
    fn write_folder(
        &mut self,
        path: &ItemPath,
        base: Option<&Revision>,
        folder: &Folder,
        replace_unreadable: bool,
    ) -> Result<(Placed, Option<Folder>), WriteError> {
        let Some(Item::Folder(item)) = self.item(path) else {
            return Err(WriteError::NotFound);
        };
        let unreadable = item.unreadable;
        let old_name = item.name().to_owned();
        let root = self.root_for_write()?;
        let dir = open_path(&root, path).map_err(gone_or_failed)?;
        let current = self.read_folder_file(&dir)?;
        let current_revision = current.as_deref().map(Revision::of);
        if current_revision.as_ref() != base {
            return Err(WriteError::Conflict(Conflict::FolderChanged {
                revision: current_revision,
            }));
        }
        if current.is_none() && unreadable && !replace_unreadable {
            // Its file has another spelling of the name, which Windows and macOS read.
            return Err(WriteError::Unreadable(FileError::FolderFileName));
        }
        let mut before = None;
        if let Some(bytes) = &current {
            let max = self.limits.max_file_bytes;
            check_rewritable(bytes, max).map_err(WriteError::Unreadable)?;
            if !replace_unreadable {
                let parsed = parse_folder(bytes, max, path.file_name());
                before = Some(parsed.map_err(WriteError::Unreadable)?.value);
                // It can be read, and is left out for its id, which another folder holds.
                if unreadable {
                    return Err(WriteError::DuplicateId);
                }
            }
        }
        if !same_name(&old_name, folder.name.as_str()) {
            self.check_name(&path.parent(), folder.name.as_str(), Some(path))?;
        }
        let folder = &folder_with_nfc_name(folder);
        let previous_text = current.as_deref().map(String::from_utf8_lossy);
        let text = render_folder(folder, previous_text.as_deref());
        self.check_size(&text)?;
        let replace = if current.is_some() {
            Replace::Existing
        } else {
            Replace::New
        };
        let written = match fsops::write(&dir, FOLDER_FILE, text.as_bytes(), replace) {
            Ok(written) => written,
            // Someone made the file since it was read as missing.
            Err(FsError::AlreadyExists) => {
                let revision = self.read_folder_file(&dir)?.as_deref().map(Revision::of);
                return Err(WriteError::Conflict(Conflict::FolderChanged { revision }));
            }
            Err(error) => return Err(self.change_failed(error)),
        };
        // Windows renames no folder that is open.
        drop(dir);

        // The file is saved; from here on nothing fails the save.
        let mut placed = Placed {
            path: path.clone(),
            synced: Synced::Done,
        };
        if to_nfc(&old_name) != folder.name.as_str()
            && let Ok(parent_dir) = open_path(&root, &path.parent())
        {
            let names = self.folder_names_that_fit(path, folder.name.as_str());
            placed = self.rename_here(&parent_dir, path, &names);
            self.rekey(path, &placed.path);
        }
        placed.synced = weaker(written.folder, placed.synced);
        self.refresh();
        Ok((placed, before))
    }

    /// Reads a folder's `folder.toml`: `None` when it has none.
    fn read_folder_file(&self, dir: &Dir) -> Result<Option<Vec<u8>>, WriteError> {
        match fsops::read(dir, FOLDER_FILE, self.limits.max_file_bytes) {
            Ok(found) => Ok(found.map(|(bytes, _)| bytes)),
            Err(FsError::Link | FsError::NotAFile) => {
                Err(WriteError::Unreadable(FileError::NotAFile))
            }
            Err(FsError::TooLarge { .. }) => Err(WriteError::Unreadable(FileError::TooLarge {
                max: self.limits.max_file_bytes,
            })),
            Err(error) => Err(error.into()),
        }
    }

    /// The directory names the folder at `path` may get for its new name, where everything in it
    /// still fits.
    fn folder_names_that_fit(&self, path: &ItemPath, name: &str) -> Vec<String> {
        let parent = path.parent();
        let longest = self.longest_path_under(path);
        folder_dir_names(name)
            .take(MAX_NAME_TRIES)
            .take_while(|candidate| {
                let grows = candidate.len().saturating_sub(path.file_name().len());
                parent.child(candidate).is_some() && longest + grows <= MAX_PATH_BYTES
            })
            .collect()
    }

    /// Moves what was read at `from` and inside it to `to`, after Asya Connect itself moved it
    /// there, so the next refresh sees the items that held their ids still holding them (a copy of
    /// one of them elsewhere must not make the original look new).
    fn rekey(&mut self, from: &ItemPath, to: &ItemPath) {
        if from == to {
            return;
        }
        let moved = |p: &ItemPath| {
            let rest = &p.as_str()[from.as_str().len()..];
            ItemPath::from_trusted(format!("{to}{rest}"))
        };
        for key in self.entries.under(from) {
            if let Some(mut entry) = self.entries.remove(&key) {
                let new_key = moved(&key);
                match &mut entry.item {
                    Item::Connection(c) => c.path = new_key.clone(),
                    Item::Folder(f) => f.path = new_key.clone(),
                }
                self.entries.insert(new_key, entry);
            }
        }
        let failed: Vec<ItemPath> = self
            .failed
            .keys()
            .filter(|p| p.starts_with(from))
            .cloned()
            .collect();
        for key in failed {
            if let Some(entry) = self.failed.remove(&key) {
                self.failed.insert(moved(&key), entry);
            }
        }
        let folders = self.listings.keys().chain(self.unlisted.keys());
        let in_it: Vec<ItemPath> = folders.filter(|p| p.starts_with(from)).cloned().collect();
        for key in in_it {
            if let Some(listed) = self.listings.remove(&key) {
                self.listings.insert(moved(&key), listed);
            }
            if let Some(held) = self.unlisted.remove(&key) {
                self.unlisted.insert(moved(&key), held);
            }
        }
    }

    /// The length of the longest path read inside `path` (its own if nothing is in it).
    fn longest_path_under(&self, path: &ItemPath) -> usize {
        self.entries
            .iter()
            .filter(|(p, _)| p.starts_with(path))
            .map(|(p, _)| p.as_str().len())
            .max()
            .unwrap_or(path.as_str().len())
    }

    /// Moves a connection or a folder into `new_parent` in the same source, keeping its file
    /// name when it is free there. (To another source is a copy with a new id and a delete.) When
    /// `new_parent` has the item's name already, nothing is moved ([`WriteError::NameTaken`]): the
    /// item gets another name first. Moving it to where it is changes nothing.
    pub fn move_item(
        &mut self,
        path: &ItemPath,
        new_parent: &ItemPath,
    ) -> Result<Placed, WriteError> {
        let Some(item) = self.item(path) else {
            return Err(WriteError::NotFound);
        };
        if new_parent.starts_with(path) {
            return Err(WriteError::IntoItself);
        }
        if parent_str(path) == new_parent.as_str() {
            return Ok(Placed {
                path: path.clone(),
                synced: Synced::Done,
            });
        }
        self.check_name(new_parent, item.name(), None)?;
        let derived = derived_names(item, item.name());
        // A name by hand is kept, unless Windows could not open it.
        let own = path.file_name().to_owned();
        let names = std::iter::once(own)
            .filter(|own| is_portable(own))
            .chain(derived)
            .take(MAX_NAME_TRIES)
            .collect();
        let names = self.names_that_fit(path, new_parent, names)?;
        let root = self.root_for_write()?;
        let old_dir = open_path(&root, &path.parent()).map_err(not_found)?;
        let new_dir = open_path(&root, new_parent).map_err(not_found)?;
        let placed = self
            .move_to_free_name(&old_dir, path, &new_dir, new_parent, &names)
            .map_err(|error| self.settle(error))?;
        self.rekey(path, &placed.path);
        self.refresh();
        Ok(placed)
    }

    /// Renames the item at `path` (in `old_dir`) to the first of `names` that is free in `new_dir`,
    /// the folder `new_parent`.
    fn move_to_free_name(
        &self,
        old_dir: &Dir,
        path: &ItemPath,
        new_dir: &Dir,
        new_parent: &ItemPath,
        names: &[String],
    ) -> Result<Placed, WriteError> {
        match self.rename_to_free(old_dir, path.file_name(), new_dir, new_parent, names) {
            Ok(Some(placed)) => Ok(placed),
            Ok(None) => Err(WriteError::Io(io::Error::other(
                "no free name in the target folder",
            ))),
            Err(FsError::NotFound) => Err(WriteError::Conflict(Conflict::Deleted)),
            Err(error) => Err(WriteError::of_change(error)),
        }
    }

    /// Moves a connection or a folder into `new_parent` in the same source under a new name, over
    /// the version `base` it was read as (`None`: a folder without a file): one call for what the
    /// user decided in one place, when `new_parent` has the old name already. A name it has as
    /// well is refused ([`WriteError::NameTaken`]), and everything else [`Source::move_item`] and a
    /// save refuse, before anything is written. Into the folder it is in, it is only renamed.
    ///
    /// The new name is written first, then the item is moved: a crash in between leaves it where
    /// it was under its new name, never twice and never half. If the move itself fails, the file
    /// is put back as it was, but only when it still is the one just written: when somebody
    /// deleted, moved or changed it in between, nothing more is written and the conflict is
    /// returned. Nor is it put back when it is not known whether it was moved
    /// ([`WriteError::may_have_happened`]): it may be in its new place, and is whole wherever it is.
    pub fn move_item_as(
        &mut self,
        path: &ItemPath,
        base: Option<&Revision>,
        new_parent: &ItemPath,
        name: &Name,
    ) -> Result<Saved, WriteError> {
        let Some(item) = self.item(path) else {
            return Err(WriteError::NotFound);
        };
        if new_parent.starts_with(path) {
            return Err(WriteError::IntoItself);
        }
        let (is_folder, unreadable) = match item {
            Item::Folder(folder) => (true, folder.unreadable),
            Item::Connection(_) => (false, false),
        };
        let name = name.to_nfc();
        let here = parent_str(path) == new_parent.as_str();
        self.check_name(new_parent, name.as_str(), here.then_some(path))?;
        let names = derived_names(item, name.as_str());
        let names = self.names_that_fit(path, new_parent, names)?;
        let root = self.root_for_write()?;
        let old_dir = open_path(&root, &path.parent()).map_err(not_found)?;
        let new_dir = open_path(&root, new_parent).map_err(not_found)?;

        // The item's own file: the connection's, or the folder's `folder.toml`.
        let file_dir = open_file_dir(&old_dir, path, is_folder).map_err(gone_or_failed)?;
        let file = if is_folder {
            FOLDER_FILE
        } else {
            path.file_name()
        };
        let current = match fsops::read(&file_dir, file, self.limits.max_file_bytes) {
            Ok(Some(read)) => Some(read),
            Ok(None) if is_folder => None,
            Err(FsError::Link | FsError::NotAFile) if is_folder => {
                return Err(WriteError::Unreadable(FileError::NotAFile));
            }
            Ok(None) | Err(FsError::Link | FsError::NotAFile) => {
                return Err(WriteError::Conflict(Conflict::Deleted));
            }
            Err(FsError::TooLarge { .. }) => {
                return Err(WriteError::Unreadable(FileError::TooLarge {
                    max: self.limits.max_file_bytes,
                }));
            }
            Err(error) => return Err(error.into()),
        };
        let revision = current.as_ref().map(|(bytes, _)| Revision::of(bytes));
        let text = match &current {
            _ if is_folder => {
                if revision.as_ref() != base {
                    return Err(WriteError::Conflict(Conflict::FolderChanged { revision }));
                }
                if current.is_none() && unreadable {
                    return Err(WriteError::Unreadable(FileError::FolderFileName));
                }
                let max = self.limits.max_file_bytes;
                match &current {
                    Some((bytes, _)) => {
                        check_rewritable(bytes, max).map_err(WriteError::Unreadable)?;
                        let parsed = parse_folder(bytes, max, path.file_name())
                            .map_err(WriteError::Unreadable)?;
                        let folder = Folder {
                            name: name.clone(),
                            ..parsed.value
                        };
                        render_folder(&folder, Some(&String::from_utf8_lossy(bytes)))
                    }
                    None => render_folder(&Folder::new(name.clone()), None),
                }
            }
            Some((bytes, signature)) => {
                let max = self.limits.max_file_bytes;
                let parsed = parse_connection(bytes, max);
                let now = Revision::of(bytes);
                if base != Some(&now) {
                    return Err(WriteError::Conflict(Conflict::Changed {
                        theirs: Box::new(parsed.map(|p| p.value)),
                        revision: now,
                        modified: signature.modified(),
                    }));
                }
                check_rewritable(bytes, max).map_err(WriteError::Unreadable)?;
                let connection = Connection {
                    name: name.clone(),
                    ..parsed.map_err(WriteError::Unreadable)?.value
                };
                render_connection(&connection, Some(&String::from_utf8_lossy(bytes)))
            }
            // A connection without a file went away above.
            None => return Err(WriteError::Conflict(Conflict::Deleted)),
        };
        self.check_size(&text)?;

        let replace = match &current {
            Some(_) => Replace::Existing,
            None => Replace::New,
        };
        let written = match fsops::write(&file_dir, file, text.as_bytes(), replace) {
            Ok(written) => written,
            // Someone made the folder's file since it was found missing.
            Err(FsError::AlreadyExists) => {
                let revision = self
                    .read_folder_file(&file_dir)?
                    .as_deref()
                    .map(Revision::of);
                return Err(WriteError::Conflict(Conflict::FolderChanged { revision }));
            }
            Err(error) => return Err(self.change_failed(error)),
        };
        // Windows renames no folder that is open.
        drop(file_dir);
        #[cfg(test)]
        tests::between_the_steps();
        let moved = if here {
            Ok(self.rename_here(&old_dir, path, &names))
        } else {
            self.move_to_free_name(&old_dir, path, &new_dir, new_parent, &names)
        };
        let placed = match moved {
            Ok(placed) => placed,
            Err(error) if error.may_have_happened() => return Err(self.settle(error)),
            Err(error) => {
                let old = current.as_ref().map(|(bytes, _)| bytes.as_slice());
                let max = self.limits.max_file_bytes;
                let conflict = match open_file_dir(&old_dir, path, is_folder) {
                    Ok(dir) => put_back(&dir, file, max, text.as_bytes(), old, is_folder),
                    Err(error) if is_gone(&error) => Err(gone(is_folder)),
                    Err(_) => {
                        tracing::info!("an item that could not be moved kept its new name");
                        Ok(())
                    }
                };
                self.refresh();
                return Err(match (error, conflict) {
                    // The whole folder is gone, which says more than that its file is.
                    (
                        error @ WriteError::Conflict(Conflict::Deleted),
                        Err(WriteError::Conflict(Conflict::FolderChanged { revision: None })),
                    )
                    | (error, Ok(())) => error,
                    (_, Err(conflict)) => conflict,
                });
            }
        };
        self.rekey(path, &placed.path);
        self.refresh();
        Ok(Saved {
            path: placed.path,
            revision: Revision::of(text.as_bytes()),
            synced: weaker(written.folder, placed.synced),
        })
    }

    /// `names` for the item at `path` in `new_parent`, when it fits there with everything in it:
    /// the depth of its folders, and the longest path.
    fn names_that_fit(
        &self,
        path: &ItemPath,
        new_parent: &ItemPath,
        names: Vec<String>,
    ) -> Result<Vec<String>, WriteError> {
        if let Some(Item::Folder(_)) = self.item(path) {
            let deepest = self
                .entries
                .iter()
                .filter(|(p, e)| p.starts_with(path) && matches!(e.item, Item::Folder(_)))
                .map(|(p, _)| p.depth())
                .max()
                .unwrap_or(path.depth());
            let max = self.max_depth();
            if deepest - path.depth() + new_parent.depth() + 1 > max {
                return Err(WriteError::TooDeep { max });
            }
        }
        let inner = self.longest_path_under(path) - path.as_str().len();
        let fitting: Vec<String> = names
            .into_iter()
            .take_while(|name| {
                new_parent
                    .child(name)
                    .is_some_and(|p| p.as_str().len() + inner <= MAX_PATH_BYTES)
            })
            .collect();
        if fitting.is_empty() {
            return Err(WriteError::PathTooLong);
        }
        Ok(fitting)
    }

    /// Deletes a connection over the version `base` it was read as, recoverably: it is renamed to
    /// a hidden name in the same folder (`.asya-connect-deleted.<uuid v7>.<name>`) and disappears
    /// from the source at once, for everyone. If the file changed since it was read, nothing is
    /// deleted and the conflict carries their version. [`Source::undo_delete`] brings it back;
    /// [`Source::finish_delete`] removes it for good when Undo is no longer offered. A leftover
    /// from a crash is removed by [`Source::sweep_leftovers`].
    pub fn delete_connection(
        &mut self,
        path: &ItemPath,
        base: &Revision,
    ) -> Result<Deleted, WriteError> {
        if !matches!(self.item(path), Some(Item::Connection(_))) {
            return Err(WriteError::NotFound);
        }
        let root = self.root_for_write()?;
        let dir = open_path(&root, &path.parent()).map_err(not_found)?;
        let name = path.file_name();
        match fsops::read(&dir, name, self.limits.max_file_bytes) {
            Ok(Some((bytes, signature))) => {
                let current = Revision::of(&bytes);
                if *base != current {
                    let theirs = parse_connection(&bytes, self.limits.max_file_bytes);
                    return Err(WriteError::Conflict(Conflict::Changed {
                        theirs: Box::new(theirs.map(|p| p.value)),
                        revision: current,
                        modified: signature.modified(),
                    }));
                }
            }
            Ok(None) | Err(FsError::Link | FsError::NotAFile) => {
                return Err(WriteError::Conflict(Conflict::Deleted));
            }
            Err(FsError::TooLarge { .. }) => {
                return Err(WriteError::Unreadable(FileError::TooLarge {
                    max: self.limits.max_file_bytes,
                }));
            }
            Err(error) => return Err(error.into()),
        }
        self.trash(&dir, path, false)
    }

    /// Deletes a folder with everything in it, recoverably, as [`Source::delete_connection`]
    /// does.
    ///
    /// The folder is read again first, and nothing is deleted when
    ///
    /// - what it holds changed since it was read (a connection or folder added, changed or
    ///   removed by someone else, a file that could not be read changed):
    ///   [`Conflict::FolderContentsChanged`], and a refresh shows what changed;
    /// - it holds entries the tree does not show (a README, a file whose name is not allowed, a
    ///   symbolic link, a folder nested too deep, a hidden entry, a file that cannot be read (now),
    ///   a copy left out for its id): [`Conflict::UnshownEntries`] lists them, so the user is
    ///   asked. Calling again with that list as `accepted` deletes them too, as long as they
    ///   are still exactly those entries.
    pub fn delete_folder(
        &mut self,
        path: &ItemPath,
        accepted: Option<&Unshown>,
    ) -> Result<Deleted, WriteError> {
        self.delete_folder_holding(path, accepted, &[])
    }

    /// [`Source::delete_folder`] for a folder that holds items the caller deleted itself and
    /// still holds for Undo (`own`): they are not entries the user did not see, and go with the
    /// folder. Bringing the folder back brings them back where they were, for their own Undo.
    pub fn delete_folder_holding(
        &mut self,
        path: &ItemPath,
        accepted: Option<&Unshown>,
        own: &[Deleted],
    ) -> Result<Deleted, WriteError> {
        if path.is_root() || !matches!(self.item(path), Some(Item::Folder(_))) {
            return Err(WriteError::NotFound);
        }
        let root = self.root_for_write()?;
        let dir = open_path(&root, &path.parent()).map_err(not_found)?;
        let folder_dir = open_dir(&dir, path.file_name())
            .map_err(gone_or_failed)?
            .with_patience(Patience::new(PATIENCE));
        // Read what it holds now, as a refresh would, and compare with what was read.
        let mut now = Scan::new();
        now.unshown = Some(UnshownList::default());
        now.own = own
            .iter()
            .filter(|deleted| deleted.parent.starts_with(path))
            .map(|deleted| deleted.parent.join(&deleted.hidden))
            .collect();
        self.load_folder(&folder_dir, path, &mut now)?;
        self.scan_dir(&folder_dir, path, &mut now)?;
        self.take_kept(&mut now);
        // Windows renames no folder that is open.
        drop(folder_dir);
        // What the last refresh left out for a duplicate id is left out of this read too, as
        // long as it did not change.
        let mut left_out = Vec::new();
        now.entries.retain(|p, entry| {
            if self.dropped.get(p).map(|d| d.signature) != Some(entry.signature) {
                return true;
            }
            match &mut entry.item {
                Item::Connection(_) => {
                    left_out.push(p.clone());
                    false
                }
                Item::Folder(f) => {
                    f.folder = None;
                    f.unreadable = true;
                    left_out.push(p.join(FOLDER_FILE));
                    true
                }
            }
        });
        let read_before = self
            .entries
            .iter()
            .filter(|(p, _)| p.starts_with(path))
            .map(|(p, e)| (p, &e.item));
        let read_now = now.entries.iter().map(|(p, e)| (p, &e.item));
        let failed_before = self
            .failed
            .iter()
            .filter(|(p, _)| p.starts_with(path))
            .map(|(p, f)| (p, f.signature))
            .collect::<BTreeMap<_, _>>();
        let failed_now = now
            .failed
            .iter()
            .map(|(p, f)| (p, f.signature))
            .collect::<BTreeMap<_, _>>();
        if now.stopped || !read_before.eq(read_now) || failed_before != failed_now {
            return Err(WriteError::Conflict(Conflict::FolderContentsChanged));
        }
        let mut list = now.unshown.take().unwrap_or_default();
        left_out.sort();
        for path in failed_now.keys().copied().chain(&left_out) {
            if !list.has(path.as_str()) {
                list.push(path.as_str());
            }
        }
        let unshown = list.finish();
        if !unshown.is_empty() && accepted != Some(&unshown) {
            return Err(WriteError::Conflict(Conflict::UnshownEntries(unshown)));
        }
        self.trash(&dir, path, true)
    }

    /// Renames an item to its hidden deleted name and forgets it.
    fn trash(
        &mut self,
        dir: &Dir,
        path: &ItemPath,
        is_folder: bool,
    ) -> Result<Deleted, WriteError> {
        let name = path.file_name();
        let hidden = trash_name(name);
        let synced = match fsops::rename(dir, name, dir, &hidden) {
            Ok(synced) => synced,
            Err(FsError::NotFound) => return Err(WriteError::Conflict(Conflict::Deleted)),
            Err(error) => {
                let error = self.change_failed(error);
                let deleted = Deleted {
                    parent: path.parent(),
                    original: name.to_owned(),
                    hidden,
                    is_folder,
                    synced: Synced::Failed,
                };
                return self.after_lost_answer(error, deleted, Some(name));
            }
        };
        self.forget(path);
        Ok(Deleted {
            parent: path.parent(),
            original: name.to_owned(),
            hidden,
            is_folder,
            synced,
        })
    }

    /// What became of a rename to `deleted`'s hidden name that failed with `error`, after which the
    /// source was read again. An answer that got lost is no failure when the item is there under that
    /// name: without its [`Deleted`] no Undo could be offered, and a sweep would remove it. `still`: the
    /// name it must not have any more, as it is not deleted while it can be seen.
    fn after_lost_answer(
        &mut self,
        error: WriteError,
        mut deleted: Deleted,
        still: Option<&str>,
    ) -> Result<Deleted, WriteError> {
        let source = match error {
            WriteError::NotKnown(source) | WriteError::TwoNames(source) => source,
            error => return Err(error),
        };
        #[cfg(test)]
        tests::before_the_look(&deleted.hidden);
        match self.is_under_hidden_name(&deleted, still) {
            Ok(Some(found)) => {
                deleted.synced = found.synced;
                // The server may have done it only after the source was read again.
                if still.is_some() && self.item(&deleted.path()).is_some() {
                    if found.is_free {
                        self.forget(&deleted.path());
                    } else {
                        // Somebody else's item has the name by now, and is the one to be shown.
                        self.refresh();
                    }
                }
                Ok(deleted)
            }
            // The server answers again, and did not do it. It still could: a request can be on its way.
            Ok(None) | Err(_) => Err(WriteError::DeletedNotKnown {
                deleted: Box::new(deleted),
                source,
            }),
        }
    }

    /// Whether the item is under its hidden name, and not under the name `still` as well (a rename
    /// that stopped half-way).
    fn is_under_hidden_name(
        &mut self,
        deleted: &Deleted,
        still: Option<&str>,
    ) -> Result<Option<UnderHidden>, WriteError> {
        let root = self.root_for_write()?;
        let dir = open_path(&root, &deleted.parent)?;
        let Some(found) = look(&dir, &deleted.hidden)? else {
            return Ok(None);
        };
        let old = match still {
            Some(still) => look(&dir, still)?,
            None => None,
        };
        if old.is_some_and(|old| old.signature.id() == found.signature.id()) {
            return Ok(None);
        }
        Ok(Some(UnderHidden {
            synced: fsops::sync(&dir),
            is_free: old.is_none(),
        }))
    }

    /// Brings a deleted item back, under its old file name, or a free one like it if that was taken
    /// meanwhile. Its own name does not change, also when another item has it by now: both are then
    /// told by [`Source::same_names`]. Returns where it is. It takes the item by reference: when it
    /// fails (the source is offline or read-only, no free name is left), the caller still holds it,
    /// to try again or to [`Source::keep_for_restore`] it. If someone renamed or moved a folder
    /// above it meanwhile, it is found by its hidden name, which is unique, and comes back there;
    /// [`WriteError::NotFound`] means it is nowhere in the source any more.
    pub fn undo_delete(&mut self, deleted: &Deleted) -> Result<Placed, WriteError> {
        match self.undo_in_place(deleted) {
            Err(WriteError::NotFound) => {}
            done => return done,
        }
        match self.find_hidden(&deleted.parent, &deleted.hidden)? {
            Some(found) if found.parent != deleted.parent || found.hidden != deleted.hidden => self
                .undo_in_place(&Deleted {
                    parent: found.parent,
                    original: deleted.original.clone(),
                    hidden: found.hidden,
                    is_folder: found.is_folder,
                    synced: deleted.synced,
                }),
            _ => Err(WriteError::NotFound),
        }
    }

    /// [`Source::undo_delete`] in the folder the item was deleted in.
    fn undo_in_place(&mut self, deleted: &Deleted) -> Result<Placed, WriteError> {
        let root = self.root_for_write()?;
        let dir = open_path(&root, &deleted.parent).map_err(not_found)?;
        if let (Some(hidden), Some(old)) = (
            look(&dir, &deleted.hidden)?,
            look(&dir, &deleted.original).ok().flatten(),
        ) && hidden.signature.id() == old.signature.id()
            && hidden.links > 1
        {
            // The rename that deleted it stopped half-way: it is one file under both names, and a
            // second name for it would be a second item.
            fsops::remove(&dir, &deleted.hidden).map_err(|error| self.change_failed(error))?;
            let placed = Placed {
                path: deleted.path(),
                synced: fsops::sync(&dir),
            };
            self.refresh();
            return Ok(placed);
        }
        let stem = deleted
            .original
            .strip_suffix(CONNECTION_SUFFIX)
            .unwrap_or(&deleted.original);
        let candidates: Vec<String> = if deleted.is_folder {
            std::iter::once(deleted.original.clone())
                .chain(folder_dir_names(stem))
                .take(MAX_NAME_TRIES)
                .collect()
        } else {
            std::iter::once(deleted.original.clone())
                .chain(connection_file_names(stem))
                .take(MAX_NAME_TRIES)
                .collect()
        };
        // Longer than the original only by a `-<n>` suffix; a folder's contents were read within
        // the limit under its original name.
        let names: Vec<String> = candidates
            .into_iter()
            .filter(|name| deleted.parent.child(name).is_some())
            .collect();
        match self.rename_to_free(&dir, &deleted.hidden, &dir, &deleted.parent, &names) {
            Ok(Some(placed)) => {
                self.refresh();
                Ok(placed)
            }
            Ok(None) => Err(WriteError::Io(io::Error::other(
                "no free name to restore to",
            ))),
            Err(FsError::NotFound) => Err(WriteError::NotFound),
            Err(error) => Err(self.change_failed(error)),
        }
    }

    /// Keeps a deleted item whose Undo was asked for but could not be done (the source was
    /// offline or read-only, no free name was left): it is renamed to a name that
    /// [`Source::sweep_leftovers`] never removes, and [`Source::restore_kept`] brings it back
    /// when the source can be written again. Returns the item under its new name, for a later
    /// [`Source::undo_delete`]; on failure the item is still under its old name, or it is not known
    /// under which ([`WriteError::DeletedNotKnown`]): an Undo finds it under either.
    pub fn keep_for_restore(&mut self, deleted: &Deleted) -> Result<Deleted, WriteError> {
        let Some(kept) = restore_name(&deleted.hidden) else {
            // Already kept.
            return Ok(deleted.clone());
        };
        let root = self.root_for_write()?;
        let dir = open_path(&root, &deleted.parent).map_err(not_found)?;
        let synced = match fsops::rename(&dir, &deleted.hidden, &dir, &kept) {
            Ok(synced) => synced,
            Err(FsError::NotFound) => return Err(WriteError::NotFound),
            Err(error) => {
                let error = self.change_failed(error);
                let deleted = Deleted {
                    hidden: kept,
                    synced: Synced::Failed,
                    ..deleted.clone()
                };
                // Under both names it is kept as well.
                return self.after_lost_answer(error, deleted, None);
            }
        };
        Ok(Deleted {
            hidden: kept,
            synced,
            ..deleted.clone()
        })
    }

    /// Brings back the deleted item called `hidden` in the folder `parent` (what
    /// [`Deleted::hidden`] gave), as [`Source::undo_delete`] does; if a folder above it was
    /// renamed or moved meanwhile, it is found by its name, which is unique, in any folder read.
    /// A name that is not a deleted item's is refused with [`WriteError::NotFound`], as is one
    /// that is nowhere any more.
    pub fn undo_hidden(&mut self, parent: &ItemPath, hidden: &str) -> Result<Placed, WriteError> {
        let original = match deleted_original(hidden) {
            Some(original)
                if is_valid_component(hidden)
                    && is_valid_component(original)
                    && !is_hidden(original) =>
            {
                original.to_owned()
            }
            _ => return Err(WriteError::NotFound),
        };
        let Some(found) = self.find_hidden(parent, hidden)? else {
            return Err(WriteError::NotFound);
        };
        self.undo_delete(&Deleted {
            parent: found.parent,
            original,
            hidden: found.hidden,
            is_folder: found.is_folder,
            synced: Synced::Done,
        })
    }

    /// Where the deleted item called `hidden` is now, and whether it is a folder: in `parent`,
    /// where it was deleted, or, if someone renamed or moved a folder above it meanwhile, in
    /// whichever folder holds that name (it is unique: it carries a UUID), looked for in the
    /// folders read, then once more after reading the source again. It may also have the other of the
    /// two names a deleted item can have ([`Source::keep_for_restore`]), when the answer to giving it
    /// that got lost. `None` when none holds it.
    fn find_hidden(
        &mut self,
        parent: &ItemPath,
        hidden: &str,
    ) -> Result<Option<Hidden>, WriteError> {
        let names: Vec<String> = std::iter::once(hidden.to_owned())
            .chain(other_hidden_name(hidden))
            .collect();
        {
            let root = self.root_for_write()?;
            match open_path(&root, parent) {
                Ok(dir) => {
                    for name in &names {
                        if let Some(found) = look(&dir, name)? {
                            return Ok(Some(Hidden::new(parent, name, found.kind)));
                        }
                    }
                }
                Err(error) if is_gone(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        for read_again in [false, true] {
            if read_again {
                self.refresh();
            }
            let root = self.root_for_write()?;
            for path in self.dirs.iter().filter(|path| *path != parent) {
                // A folder that cannot be opened now is passed over.
                let Ok(dir) = open_path(&root, path) else {
                    continue;
                };
                for name in &names {
                    if let Ok(Some(found)) = look(&dir, name) {
                        return Ok(Some(Hidden::new(path, name, found.kind)));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Brings back every item kept by [`Source::keep_for_restore`] in the folders read, as
    /// [`Source::undo_delete`] does. An item that cannot be brought back yet is counted and
    /// stays kept.
    pub fn restore_kept(&mut self) -> Result<Restored, WriteError> {
        let root = self.root_for_write()?;
        let mut found = Vec::new();
        let mut budget = self.limits.max_entries;
        for path in &self.dirs {
            let Ok(dir) = open_path(&root, path) else {
                continue;
            };
            let listed = fsops::each_name(&dir, budget, |name| {
                // The name may be anyone's who can write the folder: only one that brings
                // back an item under a name an item may have is taken.
                let Some(original) = restore_original(name)
                    .filter(|original| is_valid_component(original) && !is_hidden(original))
                else {
                    return ControlFlow::Continue(());
                };
                let is_folder = matches!(
                    look(&dir, name),
                    Ok(Some(found)) if found.kind == EntryKind::Folder
                );
                found.push(Deleted {
                    parent: path.clone(),
                    original: original.to_owned(),
                    hidden: name.to_owned(),
                    is_folder,
                    synced: Synced::Done,
                });
                ControlFlow::Continue(())
            });
            if let Ok((looked, more)) = listed {
                budget = budget.saturating_sub(looked);
                if more {
                    break;
                }
            }
        }
        drop(root);
        let mut restored = Restored::default();
        for deleted in found {
            match self.undo_delete(&deleted) {
                Ok(placed) => restored.restored.push(placed.path),
                Err(error) => {
                    tracing::debug!("a kept item could not be brought back yet: {error}");
                    restored.failed += 1;
                }
            }
        }
        Ok(restored)
    }

    /// Removes a deleted item for good. Once it is removed this succeeds, even if the folder
    /// could not be synced to disk afterwards (at worst a crash brings the hidden item back, and
    /// the next sweep removes it). After an error part of a folder may be gone; what is left is
    /// hidden, and the sweep's.
    pub fn finish_delete(&mut self, deleted: Deleted) -> Result<(), WriteError> {
        let root = self.root_for_write()?;
        let dir = match open_path(&root, &deleted.parent) {
            Ok(dir) => dir,
            // Its folder went too: nothing left to remove.
            Err(FsError::NotFound) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        fsops::remove(&dir, &deleted.hidden).map_err(|error| self.change_failed(error))?;
        if fsops::sync(&dir) == Synced::Failed {
            tracing::debug!("a folder could not be synced after a deleted item was removed");
        }
        Ok(())
    }

    /// Removes Asya Connect's own leftovers older than [`LEFTOVER_AGE`] (a week) in every folder
    /// read: deleted items whose Undo ended without [`Source::finish_delete`] (a crash), and
    /// temporary files of interrupted writes. Their age comes from the UUID v7 in their names,
    /// never from the file's dates. A leftover that cannot be removed is counted and left; the
    /// sweep goes on with the others. Folders are read entry by entry, without holding their
    /// listing, at most [`Limits::max_entries`] entries are looked at in all, and at most a thousand
    /// are removed from one folder; the next sweep goes on.
    pub fn sweep_leftovers(&mut self) -> Result<Swept, WriteError> {
        let root = self.root_for_write()?;
        let now = SystemTime::now();
        let mut swept = Swept::default();
        let mut budget = self.limits.max_entries;
        for path in &self.dirs {
            let dir = match open_path(&root, path) {
                Ok(dir) => dir,
                // Gone since the refresh.
                Err(FsError::NotFound) => continue,
                Err(_) => {
                    swept.failed += 1;
                    continue;
                }
            };
            // Removed after the listing, which removing would upset.
            let mut stale = Vec::new();
            let listed = fsops::each_name(&dir, budget, |name| {
                if is_stale_leftover(name, now, LEFTOVER_AGE) {
                    stale.push(name.to_owned());
                }
                if stale.len() < SWEEP_BATCH {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            });
            for name in stale {
                match fsops::remove(&dir, &name) {
                    Ok(()) => swept.removed += 1,
                    Err(_) => swept.failed += 1,
                }
            }
            match listed {
                // The budget is spent.
                Ok((_, true)) => break,
                Ok((looked, false)) => budget = budget.saturating_sub(looked),
                Err(_) => swept.failed += 1,
            }
        }
        if swept.removed > 0 && fsops::sync(&root) == Synced::Failed {
            tracing::debug!("a source's folder could not be synced after a sweep");
        }
        tracing::debug!(
            removed = swept.removed,
            failed = swept.failed,
            "leftovers swept"
        );
        Ok(swept)
    }
}

/// A deleted item that is under its hidden name.
struct UnderHidden {
    /// Whether that is on the disk.
    synced: Synced,
    /// Whether nothing has its old name.
    is_free: bool,
}

/// Where a deleted item is, and under which hidden name.
struct Hidden {
    parent: ItemPath,
    hidden: String,
    is_folder: bool,
}

impl Hidden {
    fn new(parent: &ItemPath, hidden: &str, kind: EntryKind) -> Self {
        Self {
            parent: parent.clone(),
            hidden: hidden.to_owned(),
            is_folder: kind == EntryKind::Folder,
        }
    }
}

/// How a file read went.
enum FileRead {
    /// Same signature as cached.
    Unchanged(Signature),
    /// Read now.
    Read(Vec<u8>, Signature),
    /// Could not be used; the problem was recorded.
    Failed,
    /// Could not be read for the moment; the problem was recorded. With the version that is there, if
    /// that could be told.
    NotNow(Option<Signature>),
}

impl Entry {
    fn new(item: Item, signature: Signature, now: SystemTime) -> Self {
        Self {
            item,
            signature: Some(signature),
            trusted: is_trusted(&signature, now),
            held: None,
        }
    }

    /// This entry, kept because it cannot be read: it is read as soon as it can be. `current`: the
    /// version of its file that is there, if that could be told.
    fn not_readable_now(&self, current: Option<Signature>, now: SystemTime) -> Self {
        let changed = self
            .signature
            .zip(current)
            .map(|(read, current)| !read.same_contents(&current));
        Self {
            trusted: false,
            held: Some(Held::again(self.held, changed, now)),
            ..self.clone()
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(item: Item) -> Self {
        Self {
            item,
            signature: None,
            trusted: false,
            held: None,
        }
    }
}

/// What of `entry`'s own file cannot be read now.
fn unread_item(entry: &Entry) -> Option<Unread> {
    let held = entry.held?;
    let name = entry.item.name().to_owned();
    Some(Unread {
        part: match &entry.item {
            Item::Connection(_) => UnreadPart::Connection(name),
            Item::Folder(_) => UnreadPart::FolderSettings(name),
        },
        since: held.since,
        changed: held.changed,
    })
}

/// `nearer`, unless what is further away is known to have changed and it is not.
fn first_changed(
    nearer: Option<Unread>,
    further: impl FnOnce() -> Option<Unread>,
) -> Option<Unread> {
    match nearer {
        Some(nearer) if nearer.changed => Some(nearer),
        Some(nearer) => Some(
            further()
                .filter(|further| further.changed)
                .unwrap_or(nearer),
        ),
        None => further(),
    }
}

fn is_trusted(signature: &Signature, now: SystemTime) -> bool {
    signature
        .modified()
        .and_then(|modified| now.duration_since(modified).ok())
        .is_some_and(|age| age >= RACY_WINDOW)
}

impl Scan {
    fn new() -> Self {
        Self {
            now: SystemTime::now(),
            entries: BTreeMap::new(),
            failed: HashMap::new(),
            dirs: Vec::new(),
            listings: HashMap::new(),
            unlisted: HashMap::new(),
            problems: Vec::new(),
            problems_not_listed: 0,
            dropped: HashMap::new(),
            unread: false,
            look_again: false,
            keeps: true,
            kept: HashMap::new(),
            other_spellings: Spellings::default(),
            unshown: None,
            own: Vec::new(),
            seen: 0,
            items: 0,
            stopped: false,
        }
    }

    /// Records an entry the tree does not show, when they are being collected.
    fn unshown(&mut self, path: &str) {
        if let Some(list) = &mut self.unshown {
            list.push(path);
        }
    }

    /// Records a problem: the first [`MAX_PROBLEMS`] are kept, the rest counted.
    fn problem(&mut self, path: &str, kind: ProblemKind) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(Problem {
                path: path.to_owned(),
                kind,
            });
        } else {
            self.problems_not_listed += 1;
        }
    }

    /// Records a file that could not be used; `id` is the one a connection file says it has.
    fn fail(
        &mut self,
        key: &ItemPath,
        signature: Signature,
        error: FileError,
        id: Option<ConnectionId>,
    ) {
        self.problem(key.as_str(), error.clone().into());
        let failed = Failed {
            signature,
            error,
            id,
        };
        self.failed.insert(key.clone(), failed);
    }
}

/// What happens to the items that share one id.
enum Resolution {
    /// The item that held the id at the previous refresh keeps it; these are dropped.
    Kept {
        kept: ItemPath,
        dropped: Vec<ItemPath>,
    },
    /// None held it: all of them are dropped.
    Neither(Vec<ItemPath>),
}

/// Resolves every id held by more than one path in `held` (path order). `previous_holder` says
/// whether a path held the id at the previous refresh.
fn resolve<I: std::hash::Hash + Eq>(
    held: Vec<(I, ItemPath)>,
    previous_holder: impl Fn(&I, &ItemPath) -> bool,
) -> Vec<Resolution> {
    let mut by_id: HashMap<I, Vec<ItemPath>> = HashMap::new();
    for (id, path) in held {
        by_id.entry(id).or_default().push(path);
    }
    let mut resolutions: Vec<(ItemPath, Resolution)> = by_id
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(id, paths)| {
            let first = paths[0].clone();
            let resolution = match paths.iter().position(|p| previous_holder(&id, p)) {
                Some(at) => {
                    let mut dropped = paths;
                    let kept = dropped.remove(at);
                    Resolution::Kept { kept, dropped }
                }
                None => Resolution::Neither(paths),
            };
            (first, resolution)
        })
        .collect();
    // In path order, so the problems read the same at every refresh.
    resolutions.sort_by(|a, b| a.0.cmp(&b.0));
    resolutions.into_iter().map(|(_, r)| r).collect()
}

/// Applies the rule for ids held by more than one file (the module's documentation): the item
/// that held the id at the previous refresh keeps it; if none did, none is loaded. A dropped
/// connection is not loaded; a dropped folder keeps its place in the tree but loses its
/// `folder.toml`'s properties.
fn remove_duplicate_ids(scan: &mut Scan, previous: &BTreeMap<ItemPath, Entry>) {
    let connections: Vec<(ConnectionId, ItemPath)> = scan
        .entries
        .iter()
        .filter_map(|(path, entry)| match &entry.item {
            Item::Connection(c) => Some((c.connection.id, path.clone())),
            Item::Folder(_) => None,
        })
        .collect();
    let held_connection = |id: &ConnectionId, path: &ItemPath| {
        matches!(
            previous.get(path).map(|e| &e.item),
            Some(Item::Connection(c)) if c.connection.id == *id
        )
    };
    for resolution in resolve(connections, held_connection) {
        for (path, kind) in dropped_with_reasons(resolution, |p| p.clone()) {
            if let Some(entry) = scan.entries.remove(&path)
                && let Item::Connection(c) = &entry.item
            {
                let dropped = Dropped {
                    signature: entry.signature,
                    id: DroppedId::Connection(c.connection.id),
                };
                scan.dropped.insert(path.clone(), dropped);
            }
            scan.problem(path.as_str(), kind);
        }
    }

    let folders: Vec<(FolderId, ItemPath)> = scan
        .entries
        .iter()
        .filter_map(|(path, entry)| match &entry.item {
            Item::Folder(FolderItem {
                folder: Some(f), ..
            }) => Some((f.id, path.clone())),
            _ => None,
        })
        .collect();
    let held_folder = |id: &FolderId, path: &ItemPath| {
        matches!(
            previous.get(path).map(|e| &e.item),
            Some(Item::Folder(FolderItem { folder: Some(f), .. })) if f.id == *id
        )
    };
    for resolution in resolve(folders, held_folder) {
        for (path, kind) in dropped_with_reasons(resolution, |p| p.join(FOLDER_FILE)) {
            if let Some(Entry {
                item: Item::Folder(f),
                signature,
                ..
            }) = scan.entries.get_mut(&path)
                && let Some(folder) = f.folder.take()
            {
                f.unreadable = true;
                let dropped = Dropped {
                    signature: *signature,
                    id: DroppedId::Folder(folder.id),
                };
                scan.dropped.insert(path.clone(), dropped);
            }
            scan.problem(path.join(FOLDER_FILE).as_str(), kind);
        }
    }
}

/// The paths a resolution drops, each with the problem reported for it. `file` gives the file a
/// path's id is in (a folder's is its `folder.toml`).
fn dropped_with_reasons(
    resolution: Resolution,
    file: impl Fn(&ItemPath) -> ItemPath,
) -> Vec<(ItemPath, ProblemKind)> {
    match resolution {
        Resolution::Kept { kept, dropped } => dropped
            .into_iter()
            .map(|path| (path, ProblemKind::DuplicateId { kept: file(&kept) }))
            .collect(),
        Resolution::Neither(paths) => {
            let others: Vec<ItemPath> = paths
                .iter()
                .enumerate()
                .map(|(at, _)| file(&paths[if at == 0 { 1 } else { 0 }]))
                .collect();
            paths
                .into_iter()
                .zip(others)
                .map(|(path, other)| (path, ProblemKind::IdConflict { other }))
                .collect()
        }
    }
}

/// The file names an item called `name` may get, the first choice first.
fn derived_names(item: &Item, name: &str) -> Vec<String> {
    match item {
        Item::Connection(_) => connection_file_names(name).take(MAX_NAME_TRIES).collect(),
        Item::Folder(_) => folder_dir_names(name).take(MAX_NAME_TRIES).collect(),
    }
}

/// Opens the folder that holds the item's own file: itself, for a folder.
fn open_file_dir<'a>(
    parent: &'a Dir,
    path: &ItemPath,
    is_folder: bool,
) -> Result<Place<'a>, FsError> {
    if is_folder {
        open_dir(parent, path.file_name()).map(Place::Below)
    } else {
        Ok(Place::Root(parent))
    }
}

/// The conflict when the file to put back is not there any more.
fn gone(is_folder: bool) -> WriteError {
    WriteError::Conflict(if is_folder {
        Conflict::FolderChanged { revision: None }
    } else {
        Conflict::Deleted
    })
}

/// Undoes the first step of a move under a new name whose second step failed: `file` of `dir` gets
/// the bytes it had (`old`; `None`: a folder's file that was not there), if it still is what the
/// first step wrote. In the time between, somebody else may have deleted it, moved it or saved it:
/// then nothing is written, and the conflict is returned. A failure to put it back is none: the
/// item is whole and in its old place, only its name is the new one.
fn put_back(
    dir: &Dir,
    file: &str,
    max_bytes: u64,
    written: &[u8],
    old: Option<&[u8]>,
    is_folder: bool,
) -> Result<(), WriteError> {
    let (bytes, signature) = match fsops::read(dir, file, max_bytes) {
        Ok(Some(read)) => read,
        Ok(None) | Err(FsError::Link | FsError::NotAFile) => return Err(gone(is_folder)),
        // Nothing this large was written here.
        Err(FsError::TooLarge { .. }) => {
            return Err(WriteError::Unreadable(FileError::TooLarge {
                max: max_bytes,
            }));
        }
        Err(_) => {
            tracing::info!("an item that could not be moved kept its new name");
            return Ok(());
        }
    };
    if bytes != written {
        let revision = Revision::of(&bytes);
        return Err(WriteError::Conflict(if is_folder {
            Conflict::FolderChanged {
                revision: Some(revision),
            }
        } else {
            let theirs = parse_connection(&bytes, max_bytes).map(|parsed| parsed.value);
            Conflict::Changed {
                theirs: Box::new(theirs),
                revision,
                modified: signature.modified(),
            }
        }));
    }
    let back = match old {
        Some(old) => fsops::write(dir, file, old, Replace::Existing).map(drop),
        None => fsops::remove(dir, file),
    };
    if back.is_err() {
        tracing::info!("an item that could not be moved kept its new name");
    }
    Ok(())
}

/// An item that is not where it was read was deleted or moved away by someone.
fn gone_or_failed(error: FsError) -> WriteError {
    if is_gone(&error) {
        WriteError::Conflict(Conflict::Deleted)
    } else {
        error.into()
    }
}

/// `connection` with its name in NFC, as it is written.
fn with_nfc_name(connection: &Connection) -> Connection {
    Connection {
        name: connection.name.to_nfc(),
        ..connection.clone()
    }
}

/// `folder` with its name in NFC, as it is written.
fn folder_with_nfc_name(folder: &Folder) -> Folder {
    Folder {
        name: folder.name.to_nfc(),
        ..folder.clone()
    }
}

/// Whether every one of `names` fits under `parent` within [`MAX_PATH_BYTES`].
fn fits(parent: &ItemPath, names: &[String]) -> bool {
    names.iter().all(|name| parent.child(name).is_some())
}

fn diff(old: &BTreeMap<ItemPath, Entry>, new: &BTreeMap<ItemPath, Entry>) -> Vec<Change> {
    let mut changes = Vec::new();
    for (path, entry) in new {
        match old.get(path) {
            None => changes.push(Change::Added(path.clone())),
            Some(previous) if previous.item != entry.item || previous.held != entry.held => {
                changes.push(Change::Changed(path.clone()));
            }
            Some(_) => {}
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            changes.push(Change::Removed(path.clone()));
        }
    }
    changes
}

/// A name that is not allowed, made safe to show: every character that is not allowed becomes
/// U+FFFD, and it is cut to 255 bytes.
fn shown_name(name: &str) -> String {
    let mut shown: String = name
        .chars()
        .map(|c| {
            if is_valid_component(&c.to_string()) || c == '.' {
                c
            } else {
                '\u{FFFD}'
            }
        })
        .collect();
    while shown.len() > 255 {
        shown.pop();
    }
    shown
}

/// A folder to work in that is not there.
fn not_found(error: FsError) -> WriteError {
    match error {
        FsError::NotFound => WriteError::NotFound,
        error => error.into(),
    }
}

#[cfg(test)]
mod tests;
