//! Asya Connect's local state: what belongs to this user on this computer and is never shared
//! (ARCHITECTURE section 3.4). Used by the main process only.
//!
//! One SQLite file, `state.sqlite` in the user's folder for local state ([`default_path`];
//! `$XDG_STATE_HOME/asya-connect` on Linux), holds:
//!
//! - **recent connections** ([`Store::recent`]), at most [`MAX_RECENT`];
//! - **the window and the tree**: the window's size, the pane's width, what is expanded in each
//!   source and the current row ([`WindowState`], [`TreeState`], [`TreeRow`]);
//! - **per-user overrides** of a connection's appearance and habits ([`Overrides`]: font size,
//!   colours, cursor, scrollback, bell, copy on select, the paste question, hidden files, the
//!   download folder, name clashes) and of a remote screen ([`RemoteOverrides`]: picture, effects,
//!   monitors, the folder it shares), which never go into the connection's file (DESIGN "The M2
//!   screens");
//! - **switches** that hold for all connections ([`Switch`]: the line-break paste question, the
//!   question at each use of the SSH agent). They are here and not in the settings, as switching one
//!   off is a permission, and a settings file may come from elsewhere;
//! - **approvals of powers** keyed by (source, connection id, digest) ([`Store::approve`],
//!   ARCHITECTURE section 10.3), with the time, what they were given for, and Withdraw,
//!   which stays as a mark ([`KeptApproval`]);
//! - **hosts of the user's own `~/.ssh/config`** that they approved with what the file does for them, by a
//!   digest over all of it ([`Store::approve_config`]);
//! - **credentials allowed for a service, host and port**, each with the place its name led to then, so
//!   that a name which leads to another secret is asked about again, and the HashiCorp Vault roles that
//!   may sign a certificate for one ([`Store::allow_credential`],
//!   [`AllowedCredential`](asya_connect_model::AllowedCredential), ARCHITECTURE section 10.3). This is
//!   the only place that says so: an entry of the vault does not;
//! - **HashiCorp Vault servers the user signs in to** ([`Store::allow_vault`]), as the settings that name
//!   one may come from elsewhere. Signing in takes an [`AllowedVault`], which only comes from here;
//! - **VNC servers allowed without encryption** ([`Store::allow_unencrypted`]) and what is allowed for
//!   everything ([`Allowance`]: weaker isolation);
//! - **the one list** of all that is allowed ([`Store::allowed`]), to look through, withdraw and undo;
//! - **what was told or asked once** ([`Once`], [`Store::limits_seen`]), the host keys that verified
//!   servers announced ([`Store::announce`]) and the key of the SSH agent that a server took last
//!   ([`Store::agent_key_that_worked`]), which allow nothing.
//!
//! Everything about a connection is keyed by [`ConnectionKey`], (source's local id, connection
//! id), never by the id alone. Not here, by the documents: the list of sources with their local
//! ids, folders and names is in the settings (`settings.toml`, ARCHITECTURE section 3.1), and
//! pinned certificates are in `pins.toml` beside the known hosts (ARCHITECTURE section 3), because
//! losing a pin must never turn a changed certificate into a new one, while losing local state
//! only asks again.
//!
//! **No secret is kept here**: no table has a column for a password, key, passphrase or token
//! (the schema test `no_column_can_hold_a_secret`), a credential is only ever named, and a role by
//! its Vault's address, namespace and mount. Of a proxy command there is only a digest.
//!
//! **Damage** is recovered by itself: a database that is not a regular file, another user's, hard
//! linked, not a database, corrupt, another program's or holding a schema other than its
//! version's is moved aside with the time in its name ([`Recovery`]) and a fresh one made; one
//! that never held data is removed instead. Approvals it held are then asked again, never
//! granted. That happens only while no other process has the database open (each holds a shared
//! lock on `state.sqlite.lock`); otherwise it is left as it is ([`StateError::DamagedInUse`]). A
//! database written by a newer Asya Connect is refused and left unchanged ([`StateError::Newer`]),
//! and a file the user cannot read is refused, not counted as damage ([`StateError::Unreadable`]).
//!
//! **Systems**: the store is the same on Linux, Windows and macOS. Files are `asya-connect-fs`;
//! what differs here is how a download folder's path is kept (`path_bytes`, one file per system).
//!
//! **Threads**: every method blocks ([`Store`]); call it off the interface thread.

mod allowed;
mod error;
mod file;
mod path_bytes;
mod remote;
mod schema;
mod store;
mod values;

pub use allowed::{MAX_AGENT_SUCCESSES, MAX_ANNOUNCED, MAX_LIMITS_SEEN};
pub use error::{Damage, InvalidValue, IoStep, StateError};
pub use file::{MAX_DAMAGED_COPIES, default_path};
pub use schema::SCHEMA_VERSION;
pub use store::{BUSY_TIMEOUT, Journal, MAX_VALUE_BYTES, Opened, Recovery, Store};
pub use values::{
    Allowance, AllowedItem, AllowedVault, AnnouncedKey, Approval, ChosenMonitors, ConfigApproval,
    ConnectionKey, CredentialUse, FrameLimit, Gone, KeptApproval, MAX_EXPANDED, MAX_MONITOR_NAME,
    MAX_MONITORS, MAX_RECENT, MAX_WINDOW_SIDE, Monitors, Once, Overrides, RecentConnection,
    RemoteOverrides, SharedFolder, Switch, TreeRow, TreeState, UnencryptedServer, VncColors,
    WindowState, WithdrawnVault,
};
// A choice of a connection's own is another value of a setting.
pub use asya_connect_settings::{
    Bell, CursorShape, DownloadFolder, FontSize, FullPath, NameClash, Picture, SchemeName,
    Scrollback, VaultServer,
};

#[cfg(test)]
mod tests;
