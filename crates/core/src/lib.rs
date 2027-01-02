//! The core of Asya Connect's main process, without the interface toolkit (ARCHITECTURE section 8).
//!
//! It owns the application's state and the sessions; the interface draws what it reports and
//! hands it the user's input. So far it holds the **session manager** (ARCHITECTURE 2.2):
//!
//! - [`locate_worker`] finds the `asya-connect-worker` executable where the package put it (never
//!   in `PATH`), and the caller opens it once with `asya_connect_sandbox::WorkerProgram::open`,
//!   which checks it and pins the file every worker then runs; on Windows `locate_dialogs` finds the
//!   dialogs program in the same way, for `asya_connect_sandbox::UnconfinedProgram::open`;
//! - [`SessionManager::start`] starts one confined worker per session, with its IPC channel and the
//!   folders it may use and nothing else, does the version handshake with a deadline, reads the
//!   worker's report of its lock into the session's [`Isolation`] with the sandbox's own rule, and
//!   checks that the system says the same of it. On Linux a wall can be missing; such a session
//!   starts only if the user allowed reduced isolation ([`SessionConfig::reduced_isolation`]). On
//!   Windows and macOS there is a whole lock or no session;
//! - a running session is supervised by a task of its own, and comes as two halves: a [`Session`] that
//!   can be cloned asks things of it, and [`SessionEvents`] hears from it. Connections given to the worker,
//!   framebuffers, folders, liveness checks with a timeout, a shutdown with a grace period and then
//!   the end by force, the exit collected and classified ([`WorkerExit`]: ended, failed, stopped by
//!   its sandbox, crashed, killed): all of it is the supervisor's, and what the interface has to know
//!   comes as a typed [`SessionEvent`].
//!
//! - [`check_isolation`] starts such a session without a connection, and says how this computer locks it in
//!   ([`Isolation`]): for `asya-connect --check-isolation` and the settings.
//! - `PortalHelper` (Linux only) keeps the portal helper running (ARCHITECTURE 6): the `portal` role
//!   of the same executable, which makes the portal calls the main process cannot make itself (the
//!   portal refuses a caller that is not dumpable), started again with a growing pause when it
//!   ends, given up only when there is no session bus.
//! - [`VaultClient`] makes requests to HashiCorp Vault and OpenBao servers (ARCHITECTURE 4.5),
//!   each in a confined vault-client helper started for it, with connections from the broker and
//!   the token in one-shot memory; it checks again what the helper returns. [`VaultAccount`] keeps
//!   a server's token in the system's credential store ([`SystemTokenStore`]), renews it while in
//!   use and revokes it at sign-out.
//! - [`OwnVault`] is the user's own vault (ARCHITECTURE 3.2), the only place where it is open: unlocking
//!   by password, keyring or security key, every change with its save, and locking by hand, after a time,
//!   with the session and at the end. Its types are given out here, so that the interface needs
//!   neither the vault's crate nor the security keys'.
//!
//! Everything a worker sends is treated as hostile: the IPC endpoint checks each message, and a
//! worker that breaks the protocol is killed at once.

mod check;
#[cfg(target_os = "linux")]
mod desktop;
mod error;
mod exit;
mod isolation;
mod locate;
mod process;
mod session;
mod vault;

pub use asya_connect_platform::secrets::SecretStoreError;
/// What the own vault is made of ([`OwnVault`]).
pub use asya_connect_vault::{
    BackupOutcome, ByOthers, Damage, Entry, EntryError, EntryId, ExportError, Exported, Exposure,
    ImportItem, Imported, IoStep, KeptBackup, KeptReason, MIN_PASSWORD_CHARS, OldCopy,
    PasswordAdvice, PasswordHint, PasswordStrength, Recovery, Saved, Secret, SecretBytes,
    SecretKind, SecretString, SecurityKeyId, Take, Taken, VaultError as OwnVaultFailure, VaultFile,
};
pub use check::{CheckError, check_isolation, check_isolation_of};
#[cfg(target_os = "linux")]
pub use desktop::{PortalHelper, PortalHelperConfig, PortalHelperError, PortalHelperEvent};
pub use error::{ConfigError, LocateError, ProcessError, StartError};
pub use exit::WorkerExit;
pub use isolation::{Isolation, IsolationGap, IsolationLevel};
#[cfg(windows)]
pub use locate::locate_dialogs;
pub use locate::{locate_worker, worker_candidates};
pub use process::raise_open_files_limit;
pub use session::{
    ConnectionRefused, EndCause, Session, SessionConfig, SessionEnded, SessionEvent, SessionEvents,
    SessionId, SessionManager, Timeouts,
};
pub use vault::own::{
    Changed, CreatedWithKeyring, CredentialInfo, ImportId, KeyConversation, KeyDone, KeyEvent,
    KeyStep, LockPolicy, LockReason, NotSaved, OldCopies, OldVersion, OldWaysIn, OwnVault,
    OwnVaultDetails, OwnVaultError, OwnVaultEvent, OwnVaultOpened, PinQuestion, PinTrouble,
    ReadExport, SavedOver, SecurityKeyError, SecurityKeyInfo, StillOpens, WaysIn,
};
pub use vault::{
    AccountEvent, KeptToken, KeptTokens, OpenLinkFailed, Prompting,
    REFUSED_RETRY_EVERY as VAULT_REFUSED_RETRY, RENEWAL_FLOOR as VAULT_RENEWAL_FLOOR,
    RETRY_EVERY as VAULT_RENEWAL_RETRY, RenewalPace, Resumed, ServerTrust, SystemRootsError,
    SystemTokenStore, TokenOrigin, TokenStatus, TokenStore, TokenStoreError, UrlOpener,
    VaultAccount, VaultAccountError, VaultClient, VaultClientConfig, VaultClientError, VaultServer,
    VaultTimeouts,
};
