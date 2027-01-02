//! File System Events: one stream for the whole tree, by its path without links.
//!
//! The system reports the paths of files and folders below it, a little after the change. It may also
//! report what happened just before the stream was made; that brings a refresh more than is needed.
//! When it lost track (`MustScanSubDirs`, or events were dropped) that is an overflow. When the
//! folder itself is renamed, removed or replaced (`RootChanged`) the stream goes on for the path, and a
//! new one is made once the source is read again. A link on the way to it that leads elsewhere now is
//! not reported, as the stream goes by the path without links: the timer finds that (`super`).

use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use objc2_core_services::{
    kFSEventStreamEventFlagKernelDropped, kFSEventStreamEventFlagMustScanSubDirs,
    kFSEventStreamEventFlagRootChanged, kFSEventStreamEventFlagUserDropped,
};

use super::Notice;
use super::signal::Signal;
use crate::names::ItemPath;
use crate::raw::Stream;

/// How long the system gathers changes before it reports them.
const LATENCY: Duration = Duration::from_millis(200);
/// It lost some, or reports a folder instead of what is in it.
const LOST: u32 = kFSEventStreamEventFlagMustScanSubDirs
    | kFSEventStreamEventFlagUserDropped
    | kFSEventStreamEventFlagKernelDropped;

#[derive(Debug)]
pub(super) struct Watch {
    root: PathBuf,
    running: Option<Running>,
}

#[derive(Debug)]
struct Running {
    signal: Arc<Signal>,
    /// Ends the reports when it is dropped.
    _stream: Stream,
}

impl Watch {
    pub(super) fn new(root: &Path) -> io::Result<Self> {
        Ok(Self {
            root: root.to_path_buf(),
            running: None,
        })
    }

    pub(super) fn set(&mut self, _dirs: &[ItemPath]) -> io::Result<bool> {
        if self.sees_root() {
            return Ok(false);
        }
        self.running = None;
        // The reports name paths without links, so what is asked for is one too.
        let root = match self.root.canonicalize() {
            Ok(root) if root.is_dir() => root,
            // Not there now; the retry timer brings the caller back.
            Ok(_) => return Ok(false),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let signal = Arc::new(Signal::default());
        let to = Arc::clone(&signal);
        let below = root.clone();
        let stream = Stream::start(&root, LATENCY, move |path, flags| {
            match meaning(&below, path, flags) {
                Some(Meaning::Gone) => to.end(),
                Some(Meaning::Notice(notice)) => to.give(notice),
                None => {}
            }
        })?;
        self.running = Some(Running {
            signal,
            _stream: stream,
        });
        Ok(true)
    }

    pub(super) fn sees_root(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|running| !running.signal.has_ended())
    }

    pub(super) async fn next(&mut self) -> io::Result<Option<Notice>> {
        match &self.running {
            Some(running) => Ok(Some(running.signal.next().await)),
            // Nothing is watched: only the timer goes on.
            None => std::future::pending().await,
        }
    }
}

/// What one report means.
#[derive(Debug, PartialEq, Eq)]
enum Meaning {
    /// The source's folder is not at its path any more, or another one is.
    Gone,
    Notice(Notice),
}

fn meaning(root: &Path, path: &Path, flags: u32) -> Option<Meaning> {
    if flags & kFSEventStreamEventFlagRootChanged != 0 {
        return Some(Meaning::Gone);
    }
    if flags & LOST != 0 {
        return Some(Meaning::Notice(Notice::Overflow));
    }
    (!is_ours(root, path)).then_some(Meaning::Notice(Notice::Changed))
}

/// Whether a path is one of our hidden files, or in one of our hidden folders. Ours are renamed when
/// they are ready, and that is reported under the new name too.
fn is_ours(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root).is_ok_and(|below| {
        below.components().any(
            |part| matches!(part, Component::Normal(name) if name.as_bytes().starts_with(b".")),
        )
    })
}

#[cfg(test)]
mod tests {
    use objc2_core_services::{
        kFSEventStreamEventFlagItemCreated, kFSEventStreamEventFlagItemIsFile,
    };

    use super::*;

    const MADE: u32 = kFSEventStreamEventFlagItemCreated | kFSEventStreamEventFlagItemIsFile;

    #[test]
    fn a_report_is_a_change_an_overflow_or_the_end() {
        let root = Path::new("/Users/someone/.config/source");
        let of = |path: &str, flags| meaning(root, &root.join(path), flags);
        let changed = Some(Meaning::Notice(Notice::Changed));
        assert_eq!(of("web.toml", MADE), changed);
        assert_eq!(of("prod/web.toml", MADE), changed);
        assert_eq!(of("", MADE), changed);
        // A hidden folder above the source hides nothing in it.
        for ours in [
            ".asya-connect-tmp.x",
            "prod/.asya-connect-tmp.x",
            ".asya-connect-tmp.x/folder.toml",
        ] {
            assert_eq!(of(ours, MADE), None, "{ours}");
        }
        for lost in [
            kFSEventStreamEventFlagMustScanSubDirs,
            kFSEventStreamEventFlagMustScanSubDirs | kFSEventStreamEventFlagUserDropped,
            kFSEventStreamEventFlagKernelDropped,
        ] {
            let overflow = Some(Meaning::Notice(Notice::Overflow));
            assert_eq!(of(".hidden", lost), overflow);
        }
        assert_eq!(
            of("", kFSEventStreamEventFlagRootChanged),
            Some(Meaning::Gone)
        );
    }
}
