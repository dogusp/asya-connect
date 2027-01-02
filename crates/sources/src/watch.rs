//! Noticing changes made to a source by others: the system says so where it can, a timer asks where
//! it cannot.
//!
//! | | What says so | File |
//! |---|---|---|
//! | Linux | inotify, one watch for each folder | `watch/linux.rs` |
//! | Windows | `ReadDirectoryChangesW`, one for the whole tree | `watch/windows.rs` |
//! | macOS | File System Events, one for the whole tree | `watch/macos.rs` |
//!
//! They only know of changes made through this computer. On a share (NFS, SMB, Ceph...) a
//! colleague's save on another one is not reported, or not reliably, and a FUSE file system (sshfs,
//! rclone, gvfs) reports for some of its backends only. So the kind of disk is asked first
//! ([`asya_connect_fs::Folder::volume`]), and everything but a local disk is checked on a timer
//! instead (every 10 seconds, ARCHITECTURE section 3.1; the caller also refreshes when the window
//! gains focus). Either way the [`Watcher`] only says *when* to call [`crate::Source::refresh`]; the
//! refresh finds *what* changed, cheaply, by each file's size, number and times. What the system says
//! about a change (which file, what was done) is not relied on.
//!
//! Events come in bursts (an editor writes a temporary file, renames it, changes its mode), so a
//! notice is sent once the folder has been quiet for 200 ms, or after one second of continuous
//! changes at most.
//!
//! # Each system's part
//!
//! `sys::Watch` is the only thing that differs:
//!
//! - `new(root)`: watches nothing yet;
//! - `set(folders)`: watches these, or the whole tree, and says whether something may have been missed
//!   just before; called again it starts anew what had ended;
//! - `sees_root()`: whether the source's own folder is watched now;
//! - `next()`: waits for changes and says what they add up to, `None` for our own hidden files alone.
//!   Dropped before it is ready, it loses nothing.

use std::io;
use std::path::Path;
use std::time::Duration;

use asya_connect_fs::VolumeKind;
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::error::WatchError;
use crate::names::ItemPath;

// Linux waits on inotify itself and needs none; it has the tests, which run on every system.
#[cfg(any(windows, target_os = "macos", test))]
mod signal;

#[cfg_attr(target_os = "linux", path = "watch/linux.rs")]
#[cfg_attr(target_os = "macos", path = "watch/macos.rs")]
#[cfg_attr(windows, path = "watch/windows.rs")]
mod sys;

/// How often a source that cannot be watched is checked.
pub const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// How long the folder must be quiet before a notice.
const QUIET: Duration = Duration::from_millis(200);
/// The longest a burst of changes delays a notice.
const MAX_DELAY: Duration = Duration::from_secs(1);

/// How a source is watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchMethod {
    /// The system says when something changed.
    System,
    /// A refresh at this interval.
    Poll(Duration),
}

impl WatchMethod {
    /// How a source on a disk of this kind is watched.
    pub fn of(volume: VolumeKind) -> Self {
        if volume.is_local() {
            Self::System
        } else {
            Self::Poll(POLL_INTERVAL)
        }
    }
}

/// Words for where a source is, for the settings screen ("NFS share").
pub fn describe_volume(volume: VolumeKind) -> &'static str {
    match volume {
        VolumeKind::Local => "Local folder",
        VolumeKind::Nfs => "NFS share",
        VolumeKind::Smb => "SMB share",
        VolumeKind::Fuse => "Mounted folder",
        VolumeKind::Network(_) => "Network folder",
        VolumeKind::Unknown => "Folder",
    }
}

/// Why the watcher says to refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// Something in a watched folder changed.
    Changed,
    /// More changes than the system could keep: some were lost, so refresh everything.
    Overflow,
    /// The timer of a polled source, or of a watched source whose folder went away.
    Tick,
}

/// Says when a source should be refreshed. Must be made and used inside a Tokio runtime with
/// I/O and time enabled (making one outside a runtime is refused).
#[derive(Debug)]
pub struct Watcher {
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    System(Box<Watched>),
    Poll(Interval, Duration),
}

#[derive(Debug)]
struct Watched {
    watch: sys::Watch,
    /// Ticks while the source's own folder is not watched (it went away), so the caller
    /// refreshes and sees it come back.
    retry: Interval,
    /// Changes already taken from the system whose notice is not given yet (the burst is not over),
    /// and when it is given at the latest. Kept here, not in [`Watched::changed`]'s locals, so a
    /// caller that stops waiting (a `select!` taking another branch) loses nothing: the next call
    /// goes on.
    burst: Option<(Notice, Instant)>,
}

fn interval(period: Duration) -> Interval {
    let mut interval = tokio::time::interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

impl Watcher {
    /// A watcher for the source at `root`. With [`WatchMethod::System`] it watches nothing until
    /// [`Watcher::watch`] is given the source's folders; if the system cannot, the error says so and
    /// the caller uses [`WatchMethod::Poll`]. It must be made inside a Tokio runtime
    /// ([`WatchError::NoRuntime`] otherwise), and a polling period must not be zero.
    pub fn new(root: &Path, method: WatchMethod) -> Result<Self, WatchError> {
        // Timers and the reactor panic outside a runtime; refuse instead.
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(WatchError::NoRuntime);
        }
        let kind = match method {
            WatchMethod::Poll(period) if period.is_zero() => return Err(WatchError::ZeroPeriod),
            WatchMethod::Poll(period) => Kind::Poll(interval(period), period),
            WatchMethod::System => Kind::System(Box::new(Watched {
                watch: sys::Watch::new(root).map_err(WatchError::NotOffered)?,
                retry: interval(POLL_INTERVAL),
                burst: None,
            })),
        };
        Ok(Self { kind })
    }

    /// How this watcher works.
    pub fn method(&self) -> WatchMethod {
        match &self.kind {
            Kind::System(_) => WatchMethod::System,
            Kind::Poll(_, period) => WatchMethod::Poll(*period),
        }
    }

    /// Watches exactly these folders of the source ([`crate::Source::directories`] after a
    /// refresh). Returns whether something new is watched: the caller then refreshes once more, since
    /// something may have been written there before. A folder that cannot be watched any more (it was
    /// removed, or replaced by a link) is skipped; when the system cannot watch, that is an error, and
    /// the caller then polls instead.
    ///
    /// This opens folders, so it may wait for the disk for a moment; it is only ever a local one.
    pub fn watch(&mut self, dirs: &[ItemPath]) -> Result<bool, WatchError> {
        match &mut self.kind {
            Kind::System(watched) => watched.watch.set(dirs).map_err(WatchError::NotOffered),
            Kind::Poll(..) => Ok(false),
        }
    }

    /// Waits until the source should be refreshed.
    ///
    /// Cancel-safe: dropping the future before it is ready (a `tokio::select!` that takes
    /// another branch) loses no change; what was already read is kept, and the next call gives
    /// its notice.
    pub async fn changed(&mut self) -> Result<Notice, WatchError> {
        match &mut self.kind {
            Kind::Poll(interval, _) => {
                interval.tick().await;
                Ok(Notice::Tick)
            }
            Kind::System(watched) => watched.changed().await.map_err(WatchError::Io),
        }
    }
}

impl Watched {
    async fn changed(&mut self) -> io::Result<Notice> {
        // Every `.await` below is a point where the caller may stop waiting; whatever was read
        // before it is already in `self.burst`.
        loop {
            if let Some((notice, deadline)) = self.burst {
                // Wait for the burst to end: no event for `QUIET`, or `MAX_DELAY` in all.
                let wait = QUIET.min(deadline.saturating_duration_since(Instant::now()));
                if wait.is_zero() {
                    self.burst = None;
                    return Ok(notice);
                }
                match tokio::time::timeout(wait, self.watch.next()).await {
                    Ok(found) => {
                        if found? == Some(Notice::Overflow) {
                            self.burst = Some((Notice::Overflow, deadline));
                        }
                    }
                    Err(_) => {
                        self.burst = None;
                        return Ok(notice);
                    }
                }
                continue;
            }
            let root_watched = self.watch.sees_root();
            tokio::select! {
                found = self.watch.next() => {
                    if let Some(notice) = found? {
                        self.burst = Some((notice, Instant::now() + MAX_DELAY));
                    }
                }
                _ = self.retry.tick(), if !root_watched => return Ok(Notice::Tick),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_local_disk_is_left_to_the_system() {
        assert_eq!(WatchMethod::of(VolumeKind::Local), WatchMethod::System);
        for kind in [
            VolumeKind::Nfs,
            VolumeKind::Smb,
            VolumeKind::Fuse,
            VolumeKind::Network("9p"),
            VolumeKind::Unknown,
        ] {
            assert_eq!(WatchMethod::of(kind), WatchMethod::Poll(POLL_INTERVAL));
            assert_ne!(describe_volume(kind), describe_volume(VolumeKind::Local));
        }
    }
}
