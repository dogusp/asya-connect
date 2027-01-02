//! What the user prefers: `settings.toml` in their configuration folder, read into typed values and
//! written one value at a time. The format is `docs/SETTINGS-FORMAT.md`.
//!
//! **A preference, never a permission.** The file may be edited by hand, copied from another computer
//! or kept with other dotfiles, so nothing in it can make Asya Connect check or ask less. What the user
//! allowed (powers, credentials for a server, weaker isolation, switched-off questions) is in local
//! state (`crates/state`). Nor does it hold a secret: a credential is a place to look
//! ([`CredentialPlace`]), and a token or password has no key here.
//!
//! - [`Settings`]: every setting with its default; a section per page of the Settings window.
//! - [`SettingsStore`]: reads the file, notices changes by others, writes what changed and nothing
//!   else. A damaged file is never written over before the user said so.
//! - [`Problem`]: a value that could not be used, with its line; the default holds in its place.
//!
//! `crates/state` uses the same types for a connection's own choices, so that both have one set of
//! bounds. Everything here blocks on the disk and belongs on a blocking thread.

mod error;
mod format;
mod keys;
mod places;
mod store;
mod values;

pub use error::{InvalidValue, Problem, ProblemKind, SettingsError, Unusable};
pub use format::{
    Appearance, Connections, FORMAT, Files, HashiCorpVault, Keyboard, MAX_FILE_BYTES, Security,
    Sessions, Settings, Terminal,
};
pub use keys::ReleaseKey;
pub use places::{CredentialKind, CredentialPlace, FieldName, KvPath, KvPlace, SourceEntry};
pub use store::{Loaded, SETTINGS_FILE, SettingsStore};
pub use values::{
    Bell, CertificateLife, ConnectTimeout, Contrast, CursorShape, DownloadFolder, FontSize,
    FullPath, LockAfter, LockMinutes, Movement, NameClash, Picture, SchemeName, Scrollback,
    ServerCertificate, Theme, UiSize, VaultSignIn,
};
