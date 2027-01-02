//! Windows: what this process can know of a file that a worker had to write, for a transfer and for a
//! session's shared folders.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsHandle, BorrowedHandle};

use asya_connect_ipc::OwnedRaw;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_APPEND_DATA, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    SYNCHRONIZE,
};

use super::FileNow;
use crate::folder::listing::{Became, REPARSE_POINT, became};
use crate::raw::files;

/// What a worker may do with every file it gets to read.
pub(crate) const READ: u32 = FILE_READ_DATA | LOOK;
/// And with one it may write, apart from looking.
pub(crate) const WRITE: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA;
/// What it takes to ask what something is.
pub(crate) const LOOK: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// No right to remove, rename or run the file, or to change its times, its attributes or who may use
/// it, whatever this process may.
pub(super) fn workers(file: &File) -> io::Result<OwnedRaw> {
    let asked = |handle: BorrowedHandle<'_>| {
        files::object(handle).map_err(|_| io::Error::other("the rights of a file are not told"))
    };
    let rights = asked(file.as_handle())?.rights & (READ | WRITE);
    let handed = files::duplicate(file.as_handle(), rights)?;
    // What leaves this process is asked once more what it allows.
    if asked(handed.as_handle())?.rights & !(READ | WRITE) != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(handed)
}

pub(super) fn worker_has(file: &File) -> bool {
    worker_still_has_it(file.as_handle())
}

pub(super) fn as_it_is(file: &File) -> io::Result<FileNow> {
    Ok(match what_it_became(file.as_handle())? {
        None | Some(Became::Kept) => FileNow::Ordinary,
        Some(Became::Removed) => {
            tracing::warn!("a session made a file stand for something else: taken back");
            FileNow::Ordinary
        }
        Some(Became::Distrusted | Became::LeftAlone) => {
            tracing::warn!("a session's file turned into something that is not known here");
            FileNow::SomethingElse
        }
    })
}

pub(super) fn size(file: &File) -> io::Result<u64> {
    let itself = files::reopen(file.as_handle(), LOOK)?;
    let facts = files::facts(itself.as_handle())?.ok_or(io::ErrorKind::InvalidInput)?;
    u64::try_from(facts.len).map_err(io::Error::other)
}

/// Whether anybody but this process has the same opening of a file: the system counts the handles of
/// all processes, so a worker that says nothing, or something false, is counted right. To be measured
/// (`windows-folder`, W7): that the count is right for a handle that was copied into a worker, and when
/// that worker was killed.
pub(crate) fn worker_still_has_it(kept: BorrowedHandle<'_>) -> bool {
    // What cannot be told counts as open.
    files::object(kept).map_or(true, |object| object.handles > 1)
}

/// Looks at a file that was an ordinary one when the worker got it to write, and makes it that again if
/// it is a name for another place by now. By a handle of its own, as another call on the worker's
/// opening can wait for one of the worker's. `None` if it is still what it was. To be measured
/// (`windows-folder`, W7): which tags a worker can set through its handle at all.
pub(crate) fn what_it_became(file: BorrowedHandle<'_>) -> io::Result<Option<Became>> {
    let itself = files::reopen(file, LOOK)?;
    let Some(facts) = files::facts(itself.as_handle())? else {
        return Ok(None);
    };
    if facts.attributes & REPARSE_POINT == 0 {
        return Ok(None);
    }
    let became = became(facts.tag);
    if became == Became::Removed {
        let itself = files::reopen(file, LOOK | FILE_WRITE_ATTRIBUTES)?;
        files::remove_reparse_point(itself.as_handle())?;
    }
    Ok(Some(became))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::Duration;

    use super::super::{Handed, NotGivenBack};
    use super::*;

    /// `REPARSE_GUID_DATA_BUFFER` of a tag that is nobody's: tag, length of the data, reserved, GUID,
    /// data.
    fn reparse_point(tag: u32) -> Vec<u8> {
        let mut buffer = tag.to_ne_bytes().to_vec();
        buffer.extend([8, 0, 0, 0]);
        buffer.extend([0x5A; 16]);
        buffer.extend(b"made up!");
        buffer
    }

    /// A download, and the worker's handle of it.
    fn handed(folder: &tempfile::TempDir) -> (Handed, File) {
        let file = File::options()
            .write(true)
            .create_new(true)
            .open(folder.path().join("new.part"))
            .unwrap();
        let (kept, workers) = Handed::new(file).unwrap();
        (kept, File::from(workers))
    }

    #[test]
    fn a_worker_s_handle_can_write_and_nothing_else() {
        let folder = tempfile::tempdir().unwrap();
        let (_kept, worker) = handed(&folder);
        let rights = files::object(worker.as_handle()).unwrap().rights;
        assert_eq!(rights, WRITE | LOOK);
        assert!(
            worker
                .set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_worker_that_keeps_its_handle_is_found_out() {
        let folder = tempfile::tempdir().unwrap();
        let (kept, worker) = handed(&folder);
        let soon = Duration::from_millis(50);
        assert_eq!(kept.given_back(soon).await, Err(NotGivenBack));
        // A second one counts as well.
        let second = worker.try_clone().unwrap();
        drop(worker);
        assert_eq!(kept.given_back(soon).await, Err(NotGivenBack));
        drop(second);
        assert_eq!(kept.given_back(soon).await, Ok(()));
    }

    #[test]
    fn a_name_for_another_place_is_taken_off_and_the_unknown_is_told() {
        let folder = tempfile::tempdir().unwrap();
        let (kept, mut worker) = handed(&folder);
        worker.write_all(b"content").unwrap();
        files::set_reparse_point(worker.as_handle(), &reparse_point(0x2000_1234)).unwrap();
        drop(worker);
        assert_eq!(kept.as_it_is().unwrap(), FileNow::Ordinary);
        let path = folder.path().join("new.part");
        assert_eq!(std::fs::read(&path).unwrap(), b"content");

        let (kept, workers) = Handed::new(kept.into_file()).unwrap();
        let worker = File::from(workers);
        files::set_reparse_point(worker.as_handle(), &reparse_point(0x0000_1234)).unwrap();
        drop(worker);
        assert_eq!(kept.as_it_is().unwrap(), FileNow::SomethingElse);
    }
}
