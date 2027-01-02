//! inotify: one watch for each folder of the source.
//!
//! Each folder is watched through a descriptor opened the way a refresh opens it, one name at a
//! time without following symbolic links, and handed to inotify as `/proc/self/fd/<n>`: a folder
//! swapped for a link to somewhere else is never watched (a path given to inotify would be
//! followed through every link on the way). `asya-connect-fs` shows no descriptors, so the folders are
//! opened here; nothing is read from them or written to them.
//!
//! A watch stays with its folder when that is moved, wherever it goes. So one that says it was moved is
//! given up, with those below it, and the refresh that follows says what is there now.

use std::collections::{HashMap, HashSet};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::fs::{CWD, Mode, OFlags, openat};
use rustix::io::Errno;
use tokio::io::unix::AsyncFd;

use super::Notice;
use crate::names::{ItemPath, is_hidden};
use crate::raw;

/// Room for many events per read; an event with the longest name needs 16 + 256 bytes.
const EVENT_BUFFER: usize = 64 * 1024;

pub(super) struct Watch {
    fd: AsyncFd<OwnedFd>,
    root: PathBuf,
    by_path: HashMap<ItemPath, i32>,
    by_wd: HashMap<i32, ItemPath>,
    buffer: Vec<MaybeUninit<u8>>,
}

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watch")
            .field("root", &self.root)
            .field("folders", &self.by_path.len())
            .finish_non_exhaustive()
    }
}

impl Watch {
    pub(super) fn new(root: &Path) -> io::Result<Self> {
        let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
        Ok(Self {
            fd: raw::readable(fd)?,
            root: root.to_path_buf(),
            by_path: HashMap::new(),
            by_wd: HashMap::new(),
            buffer: vec![MaybeUninit::uninit(); EVENT_BUFFER],
        })
    }

    pub(super) fn set(&mut self, dirs: &[ItemPath]) -> io::Result<bool> {
        let wanted: HashSet<&ItemPath> = dirs.iter().collect();
        let gone: Vec<ItemPath> = self
            .by_path
            .keys()
            .filter(|p| !wanted.contains(p))
            .cloned()
            .collect();
        for path in gone {
            forget(self.fd.get_ref(), &path, &mut self.by_wd, &mut self.by_path);
        }
        let flags = WatchFlags::CREATE
            | WatchFlags::DELETE
            | WatchFlags::MODIFY
            | WatchFlags::CLOSE_WRITE
            | WatchFlags::MOVED_FROM
            | WatchFlags::MOVED_TO
            | WatchFlags::ATTRIB
            | WatchFlags::DELETE_SELF
            | WatchFlags::MOVE_SELF
            | WatchFlags::ONLYDIR
            | WatchFlags::EXCL_UNLINK;
        // `DONT_FOLLOW` is not set: `/proc/self/fd/<n>` is a link to the folder already opened.
        let mut added = false;
        let Ok(root) = openat(CWD, &self.root, FOLDER, Mode::empty()) else {
            // Not reachable now; the retry timer brings the caller back.
            return Ok(false);
        };
        for path in dirs {
            if self.by_path.contains_key(path) {
                continue;
            }
            let dir = match open_below(&root, path) {
                Ok(dir) => dir,
                // Removed, or replaced by a link or a file, since the refresh.
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => continue,
                Err(errno) => return Err(errno.into()),
            };
            let by_fd = format!("/proc/self/fd/{}", dir.as_raw_fd());
            match inotify::add_watch(self.fd.get_ref(), by_fd.as_str(), flags) {
                Ok(wd) => {
                    self.by_path.insert(path.clone(), wd);
                    self.by_wd.insert(wd, path.clone());
                    added = true;
                }
                Err(Errno::ACCESS) => {}
                // No `/proc`: folders cannot be watched safely, so they are polled. Or no watches
                // left.
                Err(errno) => return Err(errno.into()),
            }
        }
        Ok(added)
    }

    pub(super) fn sees_root(&self) -> bool {
        self.by_path.contains_key(&ItemPath::root())
    }

    pub(super) async fn next(&mut self) -> io::Result<Option<Notice>> {
        let mut guard = self.fd.readable_mut().await?;
        let found = drain(
            guard.get_inner(),
            &mut self.buffer,
            &mut self.by_wd,
            &mut self.by_path,
        )?;
        guard.clear_ready();
        Ok(found)
    }
}

/// How a folder is opened to be watched.
const FOLDER: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// Opens the folder at `path` below `root`, never through a symbolic link.
fn open_below(root: &OwnedFd, path: &ItemPath) -> Result<OwnedFd, Errno> {
    let flags = FOLDER | OFlags::NOFOLLOW;
    let mut dir = openat(root, ".", flags, Mode::empty())?;
    for name in path.components() {
        dir = openat(&dir, name, flags, Mode::empty())?;
    }
    Ok(dir)
}

/// Gives up the watch of one folder.
fn forget(
    fd: &OwnedFd,
    path: &ItemPath,
    by_wd: &mut HashMap<i32, ItemPath>,
    by_path: &mut HashMap<ItemPath, i32>,
) {
    if let Some(wd) = by_path.remove(path) {
        by_wd.remove(&wd);
        // Fails when the kernel already dropped it (the folder is gone); nothing to do.
        let _ = inotify::remove_watch(fd, wd);
    }
}

/// Reads every queued event. Returns the notice they add up to, if any is relevant: events about
/// hidden names (Asya Connect's own temporary files) are not, since the rename that ends a write
/// is.
fn drain(
    fd: &OwnedFd,
    buffer: &mut [MaybeUninit<u8>],
    by_wd: &mut HashMap<i32, ItemPath>,
    by_path: &mut HashMap<ItemPath, i32>,
) -> io::Result<Option<Notice>> {
    let mut notice = None;
    let mut moved = Vec::new();
    let mut reader = inotify::Reader::new(fd, buffer);
    loop {
        let event = match reader.next() {
            Ok(event) => event,
            Err(Errno::AGAIN) => break,
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno.into()),
        };
        let flags = event.events();
        if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
            notice = Some(Notice::Overflow);
            continue;
        }
        if flags.contains(ReadFlags::IGNORED) {
            // The watch is gone: its folder was removed, or the file system was unmounted. One that
            // was given up here is not known any more, and is no news.
            if by_wd.remove(&event.wd()).is_some() {
                by_path.retain(|_, wd| *wd != event.wd());
                notice.get_or_insert(Notice::Changed);
            }
            continue;
        }
        if flags.contains(ReadFlags::MOVE_SELF) {
            moved.push(event.wd());
        }
        let hidden = event
            .file_name()
            .is_some_and(|name| is_hidden(&name.to_string_lossy()));
        if !hidden {
            notice.get_or_insert(Notice::Changed);
        }
    }
    for wd in moved {
        // By the number, as a folder that was moved within the source may be known by both its paths.
        let tops: Vec<ItemPath> = by_path
            .iter()
            .filter(|&(_, known)| *known == wd)
            .map(|(path, _)| path.clone())
            .collect();
        let below: Vec<ItemPath> = by_path
            .keys()
            .filter(|path| tops.iter().any(|top| path.starts_with(top)))
            .cloned()
            .collect();
        for path in below {
            forget(fd, &path, by_wd, by_path);
        }
    }
    Ok(notice)
}
