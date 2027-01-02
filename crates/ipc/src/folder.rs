//! What a worker asks about the files of a folder its session may use, where it can open none
//! itself (Windows, docs/PORT.md 3.3). The messages exist in every build, so that they are decoded
//! and fuzzed on every system; on the others the main process refuses one as a broken protocol.
//!
//! **A path here is only bounded, not checked.** Its names come from a worker and may be anything
//! (`..`, a colon, a reserved name): whoever answers checks each one before it opens anything. In
//! the other direction a name comes from the user's disk.

use serde::{Deserialize, Serialize};

use crate::bounded::{BoundedString, BoundedVec};

/// The longest name, in bytes: 255 UTF-16 units of at most 3 bytes each, and some room.
pub const MAX_FOLDER_NAME_BYTES: usize = 1020;

/// The deepest path, in names.
pub const MAX_FOLDER_DEPTH: usize = 64;

/// The most names in one answer to [`FolderOp::List`]. As many as fit one packet when each is as
/// long as it may be.
pub const MAX_FOLDER_ENTRIES: usize = 60;

/// The most requests of one worker that may wait for their answer.
pub const MAX_FOLDER_REQUESTS: usize = 32;

/// The most files one session may have open. Counted by whoever opens them.
pub const MAX_FOLDER_FILES: usize = 64;

/// One name of a path.
pub type FolderName = BoundedString<MAX_FOLDER_NAME_BYTES>;

/// A path below the folder, name by name from the top; the folder itself when empty.
pub type FolderPath = BoundedVec<FolderName, MAX_FOLDER_DEPTH>;

/// A worker asks for something in a folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRequest {
    /// Chosen by the worker and given back in the answer; no two that wait have the same.
    pub id: u32,
    /// Which of the session's folders.
    pub folder: u8,
    /// What in it.
    pub path: FolderPath,
    /// What to do.
    pub what: FolderOp,
}

/// What is asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FolderOp {
    /// Open a file. Answered with [`FolderResult::Opened`].
    Open {
        /// For writing too.
        write: bool,
        /// Make it if it is not there.
        create: bool,
        /// Only if it is not there yet.
        new: bool,
    },
    /// List a folder. Answered with [`FolderResult::Listed`].
    List {
        /// How many entries came already.
        after: u32,
    },
    /// Say what it is. Answered with [`FolderResult::Looked`].
    Look,
    /// Make a folder. Answered with [`FolderResult::Done`].
    MakeFolder,
    /// Move it. Answered with [`FolderResult::Done`]. Both paths together must fit one packet: two
    /// that are both about as long as a path may be cannot be asked for.
    Rename {
        /// Where to, in the same folder.
        to: FolderPath,
        /// Also over a file that is there.
        replace: bool,
    },
    /// Remove a file or an empty folder. Answered with [`FolderResult::Done`].
    Remove,
}

/// The answer to a [`FolderRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderAnswer {
    /// The request's number.
    pub id: u32,
    /// What came of it.
    pub result: FolderResult,
}

/// What came of a [`FolderRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FolderResult {
    /// The file is open. Carries one handle.
    Opened,
    /// A piece of a listing.
    Listed {
        /// The entries.
        entries: BoundedVec<FolderEntry, MAX_FOLDER_ENTRIES>,
        /// Whether there are more.
        more: bool,
    },
    /// What the path is.
    Looked(EntryInfo),
    /// It is done.
    Done,
    /// It was not done.
    Failed(FolderProblem),
}

/// One entry of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderEntry {
    /// Its name.
    pub name: FolderName,
    /// What it is.
    pub info: EntryInfo,
}

/// What a file or folder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryInfo {
    /// The kind.
    pub kind: EntryKind,
    /// The size in bytes; 0 for what is no file.
    pub size: u64,
    /// When it was last written, in milliseconds since 1970 (UTC).
    pub modified_ms: i64,
    /// Whether it may not be written.
    pub read_only: bool,
}

/// The kinds of entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    /// A file.
    File,
    /// A folder.
    Folder,
    /// A link, a junction or a placeholder. It is shown and never followed.
    Link,
    /// Something else.
    Other,
}

/// Why something in a folder was not done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum FolderProblem {
    /// There is no such thing.
    #[error("it does not exist")]
    NotFound,
    /// The user may not do this.
    #[error("permission denied")]
    Denied,
    /// It is there already.
    #[error("it exists already")]
    Exists,
    /// A name on the path is no folder.
    #[error("it is not a folder")]
    NotAFolder,
    /// A file was expected.
    #[error("it is a folder")]
    IsAFolder,
    /// A folder that holds something is not removed.
    #[error("the folder is not empty")]
    NotEmpty,
    /// A link, or a name that is not allowed.
    #[error("this name is not allowed")]
    NotAllowed,
    /// The session may only read this folder.
    #[error("the folder is read-only")]
    ReadOnly,
    /// No space is left.
    #[error("the disk is full")]
    Full,
    /// Another program uses it.
    #[error("another program is using it")]
    InUse,
    /// The session has as many files open as it may ([`MAX_FOLDER_FILES`]).
    #[error("too many files are open")]
    TooManyOpen,
    /// Another problem.
    #[error("the file could not be used")]
    Other,
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::error::Error;
    use crate::message::{FromWorker, ToWorker};

    fn arb_path() -> impl Strategy<Value = FolderPath> {
        proptest::collection::vec(".{0,20}", 0..5).prop_map(|names| {
            let names = names.iter().map(|n| FolderName::truncating(n)).collect();
            BoundedVec::new(names).unwrap_or_default()
        })
    }

    fn arb_info() -> impl Strategy<Value = EntryInfo> {
        (
            prop_oneof![
                Just(EntryKind::File),
                Just(EntryKind::Folder),
                Just(EntryKind::Link),
                Just(EntryKind::Other)
            ],
            any::<u64>(),
            any::<i64>(),
            any::<bool>(),
        )
            .prop_map(|(kind, size, modified_ms, read_only)| EntryInfo {
                kind,
                size,
                modified_ms,
                read_only,
            })
    }

    pub(crate) fn arb_request() -> impl Strategy<Value = FolderRequest> {
        let what = prop_oneof![
            (any::<bool>(), any::<bool>(), any::<bool>())
                .prop_map(|(write, create, new)| FolderOp::Open { write, create, new }),
            any::<u32>().prop_map(|after| FolderOp::List { after }),
            Just(FolderOp::Look),
            Just(FolderOp::MakeFolder),
            (arb_path(), any::<bool>()).prop_map(|(to, replace)| FolderOp::Rename { to, replace }),
            Just(FolderOp::Remove),
        ];
        (any::<u32>(), any::<u8>(), arb_path(), what).prop_map(|(id, folder, path, what)| {
            FolderRequest {
                id,
                folder,
                path,
                what,
            }
        })
    }

    pub(crate) fn arb_answer() -> impl Strategy<Value = FolderAnswer> {
        let entry = (".{0,20}", arb_info()).prop_map(|(name, info)| FolderEntry {
            name: FolderName::truncating(&name),
            info,
        });
        let result = prop_oneof![
            Just(FolderResult::Opened),
            (proptest::collection::vec(entry, 0..5), any::<bool>()).prop_map(|(entries, more)| {
                FolderResult::Listed {
                    entries: BoundedVec::new(entries).unwrap_or_default(),
                    more,
                }
            }),
            arb_info().prop_map(FolderResult::Looked),
            Just(FolderResult::Done),
            Just(FolderResult::Failed(FolderProblem::InUse)),
        ];
        (any::<u32>(), result).prop_map(|(id, result)| FolderAnswer { id, result })
    }

    fn longest_path() -> Result<FolderPath, Error> {
        let name = FolderName::new("n".repeat(MAX_FOLDER_NAME_BYTES))?;
        Ok(BoundedVec::new(vec![name; MAX_FOLDER_DEPTH])?)
    }

    #[test]
    fn the_longest_path_and_the_fullest_listing_fit_a_packet() -> Result<(), Error> {
        let request = FolderRequest {
            id: u32::MAX,
            folder: u8::MAX,
            path: longest_path()?,
            what: FolderOp::List { after: u32::MAX },
        };
        FromWorker::FolderRequest(request).encode()?;
        let entry = FolderEntry {
            name: FolderName::new("n".repeat(MAX_FOLDER_NAME_BYTES))?,
            info: EntryInfo {
                kind: EntryKind::Other,
                size: u64::MAX,
                modified_ms: i64::MIN,
                read_only: true,
            },
        };
        let answer = FolderAnswer {
            id: u32::MAX,
            result: FolderResult::Listed {
                entries: BoundedVec::new(vec![entry; MAX_FOLDER_ENTRIES])?,
                more: true,
            },
        };
        ToWorker::FolderAnswer(answer).encode()?;
        Ok(())
    }

    #[test]
    fn a_rename_that_does_not_fit_is_refused_before_it_is_sent() -> Result<(), Error> {
        let request = FolderRequest {
            id: 0,
            folder: 0,
            path: longest_path()?,
            what: FolderOp::Rename {
                to: longest_path()?,
                replace: false,
            },
        };
        assert!(matches!(
            FromWorker::FolderRequest(request).encode(),
            Err(Error::PacketSize { .. })
        ));
        Ok(())
    }
}
