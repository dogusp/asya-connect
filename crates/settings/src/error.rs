//! What can be wrong with a value, with the file, and with writing it.

use std::fmt;

use asya_connect_fs::{FileName, FsError, NameProblem};
use asya_connect_model::{FieldProblem, NotReady};

/// A value out of its bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidValue {
    /// A time to connect outside [`crate::ConnectTimeout::MIN`] to [`crate::ConnectTimeout::MAX`].
    #[error(
        "Choose {} to {} seconds.",
        crate::ConnectTimeout::MIN,
        crate::ConnectTimeout::MAX
    )]
    ConnectTimeout,
    /// A font size outside [`crate::FontSize::MIN`] to [`crate::FontSize::MAX`].
    #[error(
        "Choose a size of {} to {} pixels.",
        crate::FontSize::MIN,
        crate::FontSize::MAX
    )]
    FontSize,
    /// More lines than [`crate::Scrollback::MAX`].
    #[error("Choose at most {} lines.", crate::Scrollback::MAX)]
    Scrollback,
    /// A colour scheme's name that is empty, too long or not one plain line.
    #[error(
        "The name of a colour scheme has 1 to {} characters on one line.",
        crate::SchemeName::MAX_CHARS
    )]
    SchemeName,
    /// Not a full path, too long, or with a zero byte.
    #[error("Give the full path, of at most {} bytes.", crate::FullPath::MAX_BYTES)]
    Path,
    /// A time until the vault locks outside 1 minute to 24 hours.
    #[error("Choose 1 to {} minutes, or \"never\".", crate::LockAfter::MAX_MINUTES)]
    LockAfter,
    /// A certificate's life outside 1 minute to 24 hours.
    #[error("Choose 1 to {} minutes.", crate::CertificateLife::MAX_MINUTES)]
    CertificateLife,
}

/// A setting of the HashiCorp Vault server cannot be read, so the server is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a setting of the HashiCorp Vault server can't be read")]
pub struct ServerNotUnderstood;

impl From<ServerNotUnderstood> for NotReady {
    fn from(_: ServerNotUnderstood) -> Self {
        Self::ServerNotUnderstood
    }
}

/// Why a value in the file is not used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProblemKind {
    /// It is of another type.
    #[error("It should be {expected}.")]
    WrongType {
        /// What it should be, in words.
        expected: &'static str,
    },
    /// It is a word this version does not know.
    #[error("Use one of: {words}.")]
    UnknownWord {
        /// The words there are.
        words: String,
    },
    /// It is out of its bounds.
    #[error(transparent)]
    Invalid(#[from] InvalidValue),
    /// It breaks the rules of names and addresses.
    #[error(transparent)]
    Field(#[from] FieldProblem),
    /// A key of another system's keyboard.
    #[error("That key is for another system.")]
    OtherSystem,
    /// Something it needs is missing.
    #[error("\"{key}\" is missing.")]
    Missing {
        /// What is missing.
        key: &'static str,
    },
    /// Two sources have this id; the first one counts.
    #[error("Another source has this id already.")]
    SameId,
}

/// A value of the file that is not used. The default holds in its place, and the file keeps it until
/// the setting is changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Which, as `terminal.font_size`, safe to show.
    pub key: String,
    /// The line it is on, from 1.
    pub line: Option<usize>,
    /// What is wrong.
    pub kind: ProblemKind,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.key)?;
        if let Some(line) = self.line {
            write!(f, " (line {line})")?;
        }
        write!(f, ": {}", self.kind)
    }
}

/// Why the file as a whole is not used. It is left as it is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Unusable {
    /// It is not TOML.
    #[error("The settings are not valid at line {line}: {message}")]
    Syntax {
        /// The line, from 1.
        line: usize,
        /// What the parser says, as one plain line.
        message: String,
    },
    /// It is not UTF-8.
    #[error("The settings are not a text file.")]
    NotText,
    /// It was written by a newer Asya Connect, in a format with another meaning.
    #[error("The settings were written by a newer Asya Connect.")]
    Newer,
    /// `format` is no version.
    #[error("\"format\" in the settings should be {}.", crate::FORMAT)]
    Format,
    /// It is larger than [`crate::MAX_FILE_BYTES`].
    #[error("The settings are larger than {} bytes.", crate::MAX_FILE_BYTES)]
    TooLarge,
    /// It is a link, a folder or another thing than a file. To keep the settings elsewhere, link
    /// their folder.
    #[error("The settings are not an ordinary file. Link the folder instead of the file.")]
    NotAFile,
    /// It could not be read.
    #[error("The settings can't be read: {0}")]
    Unreadable(String),
}

/// Why settings could not be opened or written. Nothing was changed, unless the disk's own error
/// says otherwise ([`asya_connect_fs::Folder::write`]).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SettingsError {
    /// The system names no home folder.
    #[error("the system names no folder for your settings")]
    NoLocation,
    /// The file is not usable; the user decides first ([`crate::SettingsStore::start_afresh`]).
    #[error(transparent)]
    Unusable(Unusable),
    /// A value that has no form in the file: a path that is not text, or a key this system does not
    /// have.
    #[error("{table}.{key} can't be written down")]
    NotWritable {
        /// The table.
        table: &'static str,
        /// The key in it.
        key: &'static str,
    },
    /// Where the names of credentials lead cannot be read from the file, and one was to be set. The user
    /// mends it there, or gives up what it says ([`crate::Settings::credentials_unknown`]).
    #[error("\"credentials\" in the settings is not a table: mend it, or clear it first")]
    CredentialsUnknown,
    /// The damaged file was put aside and the new one could not be written; nor could the damaged one be
    /// given its name back. It is whole, under this name.
    #[error("the damaged settings are in \"{}\", and new ones can't be written: {error}", .aside.as_os_str().display())]
    LeftAside {
        /// What the damaged file is called now.
        aside: FileName,
        /// Why nothing could be written.
        error: FsError,
    },
    /// The settings would be larger than [`crate::MAX_FILE_BYTES`].
    #[error("the settings would be too large")]
    TooLarge,
    /// Another Asya Connect, or an editor, kept changing them.
    #[error("another program is changing the settings")]
    Busy,
    /// A name could not be made.
    #[error(transparent)]
    Name(#[from] NameProblem),
    /// The disk.
    #[error(transparent)]
    Disk(#[from] FsError),
}
