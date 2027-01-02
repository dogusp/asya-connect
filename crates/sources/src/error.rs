//! Errors of this crate: what is wrong with one file ([`FileError`]), what a load found
//! ([`Problem`]), why a write did not happen ([`WriteError`]) and why a watch could not start
//! ([`WatchError`]).
//!
//! A write can also end without anybody knowing how ([`WriteError::NotKnown`],
//! [`WriteError::DeletedNotKnown`], [`WriteError::TwoNames`]): a server that stopped answering may have
//! done what it was asked. That is neither a success nor "nothing was changed", and has variants of its
//! own.
//!
//! Every message is a sentence the interface can show. Text taken from a file (a key path, a
//! name) is never put into a message except as a known key name of the format; values from the
//! file are not quoted, so a message cannot carry what a hostile file wrote.

use std::fmt;
use std::io;

use asya_connect_fs::{FsError, NameProblem};
use asya_connect_model::{Connection, FieldError, FieldProblem};

use crate::Revision;
use crate::names::ItemPath;

/// Where in a file a problem is: a key path such as `ssh.tunnels[2].listen_port`, built from the
/// format's own key names only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyPath(String);

impl KeyPath {
    pub(crate) fn top(key: &str) -> Self {
        Self(key.to_owned())
    }

    pub(crate) fn child(&self, key: &str) -> Self {
        if self.0.is_empty() {
            Self(key.to_owned())
        } else {
            Self(format!("{}.{key}", self.0))
        }
    }

    pub(crate) fn index(&self, index: usize) -> Self {
        Self(format!("{}[{index}]", self.0))
    }

    /// The path as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why one source file cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// Larger than the limit.
    #[error("The file is larger than {max} bytes.")]
    TooLarge {
        /// The limit in bytes.
        max: u64,
    },
    /// Not UTF-8 text.
    #[error("The file is not UTF-8 text.")]
    NotUtf8,
    /// Not a regular file: a symbolic link, a folder, a device or a pipe in a file's place.
    #[error("It is not a regular file (a link, a folder or a device), so it is left as it is.")]
    NotAFile,
    /// Not valid TOML.
    #[error("The file is not valid TOML (line {line}, column {column}): {message}")]
    Syntax {
        /// The line, from 1.
        line: usize,
        /// The column, from 1, in characters.
        column: usize,
        /// The parser's description of the problem. It does not quote the file; it is still made
        /// plain (no control or invisible characters) and cut to 200 characters before it is kept.
        message: String,
    },
    /// No `format` key: not an Asya Connect file.
    #[error("The file has no `format` key, so it is not an Asya Connect file.")]
    NoFormat,
    /// A format this version does not read.
    #[error(
        "The file is in format {found}, which this version of Asya Connect does not read; it is \
         left as it is."
    )]
    UnsupportedFormat {
        /// The format the file names.
        found: i64,
    },
    /// A required key is missing.
    #[error("`{key}` is missing.")]
    Missing {
        /// The key.
        key: KeyPath,
    },
    /// A key has a value of the wrong type.
    #[error("`{key}` must be {expected}.")]
    WrongType {
        /// The key.
        key: KeyPath,
        /// What it must be, in words.
        expected: &'static str,
    },
    /// A key's value is not one of the allowed words.
    #[error("`{key}` must be one of: {allowed}.")]
    UnknownValue {
        /// The key.
        key: KeyPath,
        /// The allowed values.
        allowed: &'static str,
    },
    /// A key's value is not valid.
    #[error("`{key}`: {problem}")]
    Invalid {
        /// The key.
        key: KeyPath,
        /// What is wrong.
        problem: FieldProblem,
    },
    /// A key that is only allowed together with another one.
    #[error("`{key}` needs `{needs}`.")]
    Needs {
        /// The key.
        key: KeyPath,
        /// The key it needs.
        needs: &'static str,
    },
    /// A folder's own file under another spelling of its name (`Folder.toml`): Windows and macOS
    /// read it as `folder.toml`, Linux does not.
    #[error(
        "A folder's own file is called folder.toml, in small letters. Under this name some \
         computers read it and others do not; rename it."
    )]
    FolderFileName,
    /// The connection's fields are each valid but do not fit together.
    #[error("{}", join_errors(.0))]
    Check(Vec<FieldError>),
}

fn join_errors(errors: &[FieldError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A finding about a file that was loaded anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileWarning {
    /// A key Asya Connect does not know, whose name says it holds a secret (`password`, `token`…).
    /// Asya Connect never writes one and never uses it; the person who keeps the source should
    /// remove it, because everyone who can read the source can read it. Its value is never shown.
    SecretLikeKey(String),
    /// A value Asya Connect knows, free text (notes, a proxy command), that looks like it holds a
    /// secret (a private key block, a password given to a command): everyone who can read the
    /// source can read it. The key path is given; the value is never shown.
    SecretLikeValue(String),
}

impl fmt::Display for FileWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretLikeKey(_) => f.write_str(
                "The file has a key that looks like a secret. Asya Connect does not use it; remove \
                 it from the file, because everyone who can read the source can read it.",
            ),
            Self::SecretLikeValue(_) => f.write_str(
                "Some text in this file looks like a password or a private key. Keep secrets in \
                 your vault and refer to them by name, because everyone who can read the source \
                 can read this file.",
            ),
        }
    }
}

/// What a load of a source found wrong, for one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The path inside the source, as text (names that are not UTF-8 shown with replacement
    /// characters).
    pub path: String,
    /// What is wrong.
    pub kind: ProblemKind,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.kind)
    }
}

/// What a load found wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProblemKind {
    /// The file cannot be used.
    #[error(transparent)]
    File(#[from] FileError),
    /// A symbolic link: never followed, so a source cannot point outside its folder.
    #[error("Symbolic links are not followed; this one is ignored.")]
    SymbolicLink,
    /// A name that is not Unicode, is longer than 255 bytes, or holds control or direction-changing
    /// characters.
    #[error(
        "The name is not allowed (it is not Unicode, is too long or has control characters); it is \
         ignored."
    )]
    BadName,
    /// A name that another system made and this one cannot open (`a:b` on Windows).
    #[error(
        "This computer cannot open a file or folder of this name ({0}), so it is not read here. \
         Rename it on the computer that made it."
    )]
    NotOnThisSystem(NameProblem),
    /// A name that Linux and macOS take and Windows does not. The item is loaded here.
    #[error("It cannot be opened on Windows: {0}. Rename it if this source is used there.")]
    NotOnWindows(NameProblem),
    /// A name that differs from another one of its folder only in case, or in how its accents are
    /// written. Both items are loaded here.
    #[error(
        "Windows and macOS take its name and {other} for one file, so only one of the two is read \
         there. Rename one of them."
    )]
    SameFileName {
        /// The other file or folder.
        other: ItemPath,
    },
    /// A folder deeper than the limit.
    #[error("Folders nest deeper than {max} levels here; this one is not read.")]
    TooDeep {
        /// The limit.
        max: usize,
    },
    /// More items than the limit: the rest of the source was not read.
    #[error("The source has more than {max} items; the rest were not read.")]
    TooManyItems {
        /// The limit.
        max: usize,
    },
    /// A file with an id that another file held at the last read, and still holds (a copied
    /// file): the other keeps it, this one is ignored.
    #[error(
        "This file has the same id as {kept}, which keeps it; this one is ignored. Give it a new id."
    )]
    DuplicateId {
        /// The file that keeps the id.
        kept: ItemPath,
    },
    /// Two or more files that appeared with the same id, none of which held it before: none is
    /// loaded, so a copy can never take the place of the original.
    #[error(
        "This file has the same id as {other}; neither is loaded until one of them gets a new id."
    )]
    IdConflict {
        /// Another file with the id.
        other: ItemPath,
    },
    /// The paths in this folder would be longer than 4,096 bytes: what is in it is not read.
    #[error(
        "The paths in this folder would be longer than 4,096 bytes; what it holds is not read."
    )]
    PathTooLong,
    /// The entry could not be read.
    #[error("It could not be read: {0}")]
    Unreadable(String),
}

/// Why a source cannot be reached: the reason shown next to "Offline".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfflineReason {
    /// The folder does not exist (an unmounted share, a removed disk).
    #[error("The folder is not there.")]
    Missing,
    /// The path exists but is not a folder.
    #[error("The path is not a folder.")]
    NotAFolder,
    /// The folder may not be read.
    #[error("Asya Connect may not read the folder.")]
    PermissionDenied,
    /// The file system did not answer, or answered with an error.
    #[error("The folder could not be read: {0}")]
    Unreachable(String),
}

/// A file changed or was removed by someone else while it was being edited.
#[derive(Debug, Clone, PartialEq)]
pub enum Conflict {
    /// It was changed. Both versions are kept: the caller still has its own, and this is theirs.
    Changed {
        /// Their version, or why it cannot be read.
        theirs: Box<Result<Connection, FileError>>,
        /// The revision of their version, to save over it once the user chose.
        revision: Revision,
        /// When it was saved, from the file's modification time.
        modified: Option<std::time::SystemTime>,
    },
    /// It was changed, and is a folder's file.
    FolderChanged {
        /// The revision of their version (`None` if they removed the file).
        revision: Option<Revision>,
    },
    /// A folder about to be deleted holds something that changed since it was read (a
    /// connection added, changed or removed by someone else): nothing was deleted.
    FolderContentsChanged,
    /// A folder about to be deleted holds entries the tree does not show (a README, a link, a
    /// badly named or hidden file…): nothing was deleted. Ask, and delete again with this list
    /// to delete them too.
    UnshownEntries(crate::source::Unshown),
    /// It was deleted (or moved away).
    Deleted,
}

/// Why a write did not happen, or is not known to have happened. Nothing was changed on disk when one
/// of these is returned, except with [`WriteError::NotKnown`], [`WriteError::DeletedNotKnown`] and
/// [`WriteError::TwoNames`].
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The source cannot be reached.
    #[error("The source is offline: {0}")]
    Offline(OfflineReason),
    /// The source's folder may not be written.
    #[error("The source is read-only.")]
    ReadOnly,
    /// The file changed on disk since it was read; nothing was overwritten.
    #[error("Someone else changed this while you were editing. Nothing was overwritten.")]
    Conflict(Conflict),
    /// The connection's fields do not fit together.
    #[error("{}", join_errors(.0))]
    Invalid(Vec<FieldError>),
    /// Another item in the source already has this id.
    #[error("Another connection or folder in this source already has this id.")]
    DuplicateId,
    /// Another item of the folder has this name already (the name rule,
    /// `asya_connect_model::names`).
    #[error("Another connection or folder here already has this name. Choose another name.")]
    NameTaken {
        /// The item that has it.
        by: ItemPath,
    },
    /// The edited connection has another id than the file it is saved over.
    #[error("A connection's id cannot change.")]
    IdChanged,
    /// The source holds as many items as its limit.
    #[error("The source already holds {max} items, its limit.")]
    TooManyItems {
        /// The limit.
        max: usize,
    },
    /// No such item in the source.
    #[error("There is no such item in the source.")]
    NotFound,
    /// A folder cannot be moved into itself.
    #[error("A folder cannot be moved into itself.")]
    IntoItself,
    /// The folder would be nested deeper than the limit.
    #[error("Folders cannot nest deeper than {max} levels.")]
    TooDeep {
        /// The limit.
        max: usize,
    },
    /// The path would be longer than 4,096 bytes.
    #[error("The path would be longer than 4,096 bytes.")]
    PathTooLong,
    /// The source's folder is no longer the one that was read (a share was unmounted, the folder
    /// was replaced); nothing was written. Refresh the source first.
    #[error("The source's folder was replaced since it was read; nothing was written.")]
    SourceReplaced,
    /// The file would be larger than the limit (unknown keys kept from a newer Asya Connect can
    /// make it so).
    #[error("The file would be larger than {max} bytes.")]
    TooLarge {
        /// The limit.
        max: u64,
    },
    /// The file on disk cannot be read as an Asya Connect file of this format, so it is not
    /// rewritten.
    #[error("The file on disk cannot be rewritten: {0}")]
    Unreadable(FileError),
    /// Another program has the file open and lets nobody else at it (Windows).
    #[error("Another program is using the file, so nothing was changed. Close it and try again.")]
    InUse(#[source] io::Error),
    /// The disk, or the server behind it, stopped answering while it was being changed: **the change
    /// may have been made**, now or when the server is back. The source was read again, or is offline
    /// until it can be; what it then shows is what there is.
    #[error(
        "The folder stopped answering while it was being changed, so it is not known whether the \
         change was made. Look again when it answers."
    )]
    NotKnown(#[source] io::Error),
    /// As [`WriteError::NotKnown`], for an item that was being deleted, or kept for its Undo
    /// ([`crate::Source::keep_for_restore`]): it is in its place, **or hidden, and then a sweep removes it
    /// one day**. So hold what is given here like any other deleted item: [`crate::Source::undo_delete`]
    /// brings it back if it was deleted, and says [`WriteError::NotFound`] if it was not.
    #[error(
        "The folder stopped answering while it was being changed, so it is not known whether this was \
         deleted. Look again when it answers."
    )]
    DeletedNotKnown {
        /// The item, if it was deleted.
        deleted: Box<crate::source::Deleted>,
        /// The system's error.
        source: io::Error,
    },
    /// A rename stopped half-way, on a disk that has no better way than giving a file its new name
    /// and then taking the old one away: **the file may be there under both names**, complete under
    /// each. The source was read again, or is offline until it can be.
    #[error(
        "The folder stopped answering while the file was being renamed, so it may be there twice. \
         Look at both before you delete one."
    )]
    TwoNames(#[source] io::Error),
    /// The system refused or failed.
    #[error("The file could not be written: {0}")]
    Io(#[source] io::Error),
}

impl WriteError {
    /// What an error of a step that **changes** something means: when the disk stopped answering it
    /// is not known whether it did. For a step that only looks, [`From`] says it.
    pub(crate) fn of_change(error: FsError) -> Self {
        match error {
            FsError::Unreachable(source) => Self::NotKnown(source),
            FsError::TwoNames(source) => Self::TwoNames(source),
            error => error.into(),
        }
    }

    /// Whether the change may have been made all the same.
    pub fn may_have_happened(&self) -> bool {
        matches!(
            self,
            Self::NotKnown(_) | Self::DeletedNotKnown { .. } | Self::TwoNames(_)
        )
    }
}

impl From<FsError> for WriteError {
    /// For the steps before anything is changed.
    fn from(error: FsError) -> Self {
        match error {
            FsError::ReadOnly(_) => Self::ReadOnly,
            FsError::InUse(source) => Self::InUse(source),
            FsError::Unreachable(_) => Self::Offline((&error).into()),
            error => Self::Io(error.into()),
        }
    }
}

impl From<&FsError> for OfflineReason {
    fn from(error: &FsError) -> Self {
        match error {
            FsError::NotFound => Self::Missing,
            FsError::NotAFolder => Self::NotAFolder,
            FsError::Denied(_) => Self::PermissionDenied,
            error => Self::Unreachable(error.to_string()),
        }
    }
}

/// Why a watch on a source could not start or stopped.
#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    /// The system does not report the changes of this folder (not offered for its disk, or nothing
    /// left to watch with: Linux counts inotify watches): the caller polls instead.
    #[error("Changes cannot be watched here ({0}); the folder is checked on a timer instead.")]
    NotOffered(io::Error),
    /// The watcher was made outside a Tokio runtime.
    #[error("Watching for changes needs the async runtime, and none is running.")]
    NoRuntime,
    /// A polling period of zero.
    #[error("The period of checking for changes must be longer than zero.")]
    ZeroPeriod,
    /// Reading events failed.
    #[error("Watching for changes failed: {0}")]
    Io(#[from] io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_error() -> io::Error {
        io::ErrorKind::TimedOut.into()
    }

    /// A server that stopped answering: before a change nothing happened, during one nobody knows.
    #[test]
    fn what_may_have_happened_is_never_called_undone() {
        let looked = WriteError::from(FsError::Unreachable(io_error()));
        assert!(matches!(
            looked,
            WriteError::Offline(OfflineReason::Unreachable(_))
        ));
        let changed = WriteError::of_change(FsError::Unreachable(io_error()));
        assert!(matches!(changed, WriteError::NotKnown(_)));
        let renamed = WriteError::of_change(FsError::TwoNames(io_error()));
        assert!(matches!(renamed, WriteError::TwoNames(_)));
        for (error, may) in [(looked, false), (changed, true), (renamed, true)] {
            assert_eq!(error.may_have_happened(), may, "{error:?}");
            assert!(!error.to_string().contains("nothing was changed"));
        }
    }

    #[test]
    fn the_other_errors_mean_the_same_for_every_step() {
        for of in [
            WriteError::from as fn(FsError) -> WriteError,
            WriteError::of_change,
        ] {
            assert!(matches!(
                of(FsError::ReadOnly(io_error())),
                WriteError::ReadOnly
            ));
            assert!(matches!(
                of(FsError::InUse(io_error())),
                WriteError::InUse(_)
            ));
            assert!(matches!(of(FsError::Denied(io_error())), WriteError::Io(_)));
            let exists = of(FsError::AlreadyExists);
            assert!(
                matches!(&exists, WriteError::Io(e) if e.kind() == io::ErrorKind::AlreadyExists)
            );
        }
    }

    #[test]
    fn a_source_is_offline_for_a_reason() {
        let reason = |error: FsError| OfflineReason::from(&error);
        assert_eq!(reason(FsError::NotFound), OfflineReason::Missing);
        assert_eq!(reason(FsError::NotAFolder), OfflineReason::NotAFolder);
        assert_eq!(
            reason(FsError::Denied(io_error())),
            OfflineReason::PermissionDenied
        );
        assert!(matches!(
            reason(FsError::Unreachable(io_error())),
            OfflineReason::Unreachable(_)
        ));
    }
}
