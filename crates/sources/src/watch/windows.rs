//! `ReadDirectoryChangesW`: one call at a time for the whole tree, on a thread that waits for it.
//!
//! The folder is opened once, sharing it with everybody, and everything below it is reported by its
//! path from there. Junctions in it are not followed. Windows keeps what happens between two calls
//! with the open folder, so nothing is lost from the first call on.
//!
//! What it does not report is that the folder itself is renamed, or another one put at its path. The
//! timer finds that (`super`). The thread looks as well, when nothing was reported for ten seconds, so
//! that it does not keep a folder open that is no source any more when nobody asks.
//!
//! A folder in which a hidden file is made is itself reported as changed. That brings a refresh more
//! than is needed, which costs a look at each file.

use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;

use asya_connect_fs::{FileId, FsError};
use windows_sys::Win32::Foundation::ERROR_NOTIFY_ENUM_DIR;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, SECURITY_IDENTIFICATION,
};

use super::Notice;
use super::signal::Signal;
use crate::fsops::open_root;
use crate::names::ItemPath;
use crate::raw::{self, Event, Waited};

/// Room for the changes of one call, in units of 4 bytes: 64 KiB.
const BUFFER: usize = 16 * 1024;
/// How often the path of the folder is looked at again.
const CHECK: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub(super) struct Watch {
    root: PathBuf,
    running: Option<Running>,
}

/// The thread that waits. It ends when this is dropped.
#[derive(Debug)]
struct Running {
    signal: Arc<Signal>,
    stop: Arc<Event>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.set();
    }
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
        match start(&self.root) {
            Ok(running) => {
                self.running = Some(running);
                Ok(true)
            }
            // Not there now; the retry timer brings the caller back.
            Err(Failed::Gone) => Ok(false),
            Err(Failed::Io(error)) => Err(error),
        }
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

enum Failed {
    /// The folder is not there, or another one is by now.
    Gone,
    Io(io::Error),
}

impl From<io::Error> for Failed {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Which folder the path leads to.
fn id_of(root: &Path) -> Result<FileId, FsError> {
    open_root(root)?.id()
}

/// Why the folder that was `before` cannot be watched. One that went away just now is not there,
/// whatever the system calls the error: it is no reason to stop watching for good.
fn why(root: &Path, before: FileId, error: io::Error) -> Failed {
    match id_of(root) {
        Ok(now) if now == before => Failed::Io(error),
        // `InUse`: it is being removed.
        Ok(_) | Err(FsError::NotFound | FsError::NotAFolder | FsError::InUse(_)) => Failed::Gone,
        Err(_) => Failed::Io(error),
    }
}

/// Starts the thread, and returns when Windows notes changes from then on.
fn start(root: &Path) -> Result<Running, Failed> {
    let id = |root: &Path| {
        id_of(root).map_err(|error| match error {
            FsError::NotFound | FsError::NotAFolder | FsError::InUse(_) => Failed::Gone,
            error => Failed::Io(error.into()),
        })
    };
    let before = id(root)?;
    let folder: OwnedHandle = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(root)
        .map_err(|error| why(root, before, error))?
        .into();
    if id(root)? != before {
        return Err(Failed::Gone);
    }
    let signal = Arc::new(Signal::default());
    let stop = Arc::new(Event::new()?);
    let (started, has_started) = sync_channel(1);
    let listener = Listener {
        folder,
        id: before,
        root: root.to_path_buf(),
        stop: Arc::clone(&stop),
        signal: Arc::clone(&signal),
    };
    std::thread::Builder::new()
        .name("connect-watch".to_owned())
        .spawn(move || listener.run(started))?;
    let running = Running { signal, stop };
    match has_started.recv() {
        Ok(result) => result.map_err(|error| why(root, before, error))?,
        Err(_) => return Err(io::Error::other("the thread that watches did not start").into()),
    }
    Ok(running)
}

struct Listener {
    folder: OwnedHandle,
    id: FileId,
    root: PathBuf,
    stop: Arc<Event>,
    signal: Arc<Signal>,
}

impl Listener {
    fn run(self, started: SyncSender<io::Result<()>>) {
        let mut started = Some(started);
        let mut buffer = vec![0_u32; BUFFER];
        loop {
            let waited = raw::changes(
                self.folder.as_handle(),
                &self.stop,
                &mut buffer,
                CHECK,
                &mut || {
                    if let Some(started) = started.take() {
                        // The other end waits for this.
                        let _ = started.send(Ok(()));
                    }
                },
            );
            match waited {
                Ok(Waited::Stopped) => return,
                Ok(Waited::Nothing) => {
                    if id_of(&self.root).ok() != Some(self.id) {
                        break;
                    }
                }
                // More than fits the buffer.
                Ok(Waited::Changes(0)) => self.signal.give(Notice::Overflow),
                Ok(Waited::Changes(bytes)) => {
                    if changed_names(&buffer, bytes)
                        .iter()
                        .any(|name| !is_ours(name))
                    {
                        self.signal.give(Notice::Changed);
                    }
                }
                Err(error) if error.raw_os_error() == Some(ERROR_NOTIFY_ENUM_DIR.cast_signed()) => {
                    self.signal.give(Notice::Overflow);
                }
                Err(error) => {
                    if let Some(started) = started.take() {
                        let _ = started.send(Err(error));
                        return;
                    }
                    // The folder was removed, or its disk was taken out.
                    tracing::debug!("a source's folder is not watched any more: {error}");
                    break;
                }
            }
        }
        self.signal.end();
    }
}

/// Whether a changed path is one of our hidden files, or in one of our hidden folders. Ours are
/// renamed when they are ready, and that is reported under the new name too.
fn is_ours(path: &OsStr) -> bool {
    let units: Vec<u16> = path.encode_wide().collect();
    units
        .split(|unit| *unit == u16::from(b'\\'))
        .any(|name| name.first() == Some(&u16::from(b'.')))
}

/// The paths in the first `bytes` bytes of `buffer`, which holds `FILE_NOTIFY_INFORMATION` records:
/// the offset of the next one (0: none), what was done, the length of the path in bytes, the path. A
/// record that does not fit ends the list; one path that stands for everything is then given, so that
/// nothing is missed.
fn changed_names(buffer: &[u32], bytes: usize) -> Vec<OsString> {
    let all: Vec<u8> = buffer
        .iter()
        .flat_map(|unit| unit.to_ne_bytes())
        .take(bytes)
        .collect();
    let number = |at: usize| {
        let bytes = all.get(at..)?.first_chunk::<4>()?;
        usize::try_from(u32::from_ne_bytes(*bytes)).ok()
    };
    let mut names = Vec::new();
    let mut at = 0;
    loop {
        let name = number(at + 8).and_then(|length| all.get(at + 12..)?.get(..length));
        let (Some(next), Some(name)) = (number(at), name) else {
            names.push(OsString::new());
            return names;
        };
        let units: Vec<u16> = name
            .chunks_exact(2)
            .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
            .collect();
        names.push(OsString::from_wide(&units));
        if next == 0 {
            return names;
        }
        at += next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records as Windows writes them.
    fn records(names: &[&str]) -> (Vec<u32>, usize) {
        let mut bytes: Vec<u8> = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_ne_bytes).collect();
            let size = (12 + name.len()).next_multiple_of(4);
            let next = if index + 1 == names.len() { 0 } else { size };
            for number in [next, 1, name.len()] {
                bytes.extend(u32::try_from(number).unwrap().to_ne_bytes());
            }
            bytes.extend(&name);
            bytes.resize(bytes.len().next_multiple_of(4), 0);
        }
        let length = bytes.len();
        let units = bytes
            .chunks_exact(4)
            .map(|unit| u32::from_ne_bytes([unit[0], unit[1], unit[2], unit[3]]))
            .collect();
        (units, length)
    }

    /// Whatever step finds it, and whatever Windows calls it.
    #[test]
    fn a_folder_that_goes_away_while_watching_begins_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("source");
        assert!(matches!(start(&root), Err(Failed::Gone)));
        std::fs::create_dir(&root).unwrap();
        let before = id_of(&root).unwrap();
        for code in [2, 3, 5, 59, 303] {
            let error = || io::Error::from_raw_os_error(code);
            assert!(matches!(why(&root, before, error()), Failed::Io(_)));
            std::fs::rename(&root, dir.path().join("moved")).unwrap();
            assert!(matches!(why(&root, before, error()), Failed::Gone));
            std::fs::create_dir(&root).unwrap();
            assert!(matches!(why(&root, before, error()), Failed::Gone));
            std::fs::remove_dir(&root).unwrap();
            std::fs::rename(dir.path().join("moved"), &root).unwrap();
        }
    }

    #[test]
    fn records_are_read_to_the_last() {
        let names = ["web.toml", r"prod\db.toml", ".x"];
        let (buffer, bytes) = records(&names);
        assert_eq!(changed_names(&buffer, bytes), names);
    }

    #[test]
    fn a_broken_record_counts_as_a_change() {
        let (mut buffer, bytes) = records(&[".hidden"]);
        for bytes in [0, 4, 11, bytes - 4] {
            let names = changed_names(&buffer, bytes);
            assert!(names.iter().any(|name| !is_ours(name)), "{bytes}");
        }
        buffer[0] = u32::MAX;
        assert!(
            changed_names(&buffer, bytes)
                .iter()
                .any(|name| !is_ours(name))
        );
    }

    #[test]
    fn only_hidden_names_are_ours() {
        for ours in [
            ".asya-connect-tmp.x",
            r"prod\.asya-connect-tmp.x",
            r".asya-connect-tmp.x\folder.toml",
        ] {
            assert!(is_ours(OsStr::new(ours)), "{ours}");
        }
        for theirs in ["web.toml", r"prod\web.toml", "prod", "", "a.b"] {
            assert!(!is_ours(OsStr::new(theirs)), "{theirs}");
        }
    }
}
