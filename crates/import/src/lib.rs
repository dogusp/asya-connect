//! Imports of other connection managers' files into Asya Connect's connection model (ARCHITECTURE
//! 3.3): `~/.ssh/config` ([`ssh_config`]), Microsoft `.rdp` files ([`rdp`]), Remmina profiles
//! ([`remmina`]), mRemoteNG's `confCons.xml` ([`mremoteng`]), Remote Desktop Manager exports
//! ([`rdm`]) and CSV ([`csv`]).
//!
//! Every file is untrusted: it may have been written by an attacker to crash, stall or fool the
//! reader. Each reader therefore works on bytes it is handed (it opens no file and reaches
//! nothing), keeps the bounds of [`limits`], and turns every value into the model's checked types
//! or leaves it out and says so; text the file holds is kept as data, never interpreted, and
//! whatever a report quotes from it is a plain [`Label`]. The import helper runs these readers
//! in a confined process (ARCHITECTURE 2.3); the main process takes their result only through
//! the model's types again and after [`Import::check`].
//!
//! An import gives an [`Import`]: folders and connections with fresh ids, ready to be written to
//! a source; a note for everything carried with a change or left out; and every item skipped
//! with its reason. Passwords and passphrases found in a file are **never** part of a
//! connection: they come apart as [`FoundSecret`]s that wipe themselves, so the interface can
//! offer to keep each in the user's vault under a credential name, which
//! [`Import::assign_credential`] then writes into the connections that use it.
//!
//! A file's writer is not the user. What an imported connection would do on the user's computer
//! (its powers) and the credentials its file names are marked ([`ImportedConnection::approvals`])
//! so that the core asks before it uses any of them, also when the import goes into the user's own
//! source (ARCHITECTURE 10.3). A route a file describes and a connection cannot hold (a gateway, a
//! proxy, a jump host) skips the connection: it is never connected to directly instead.
//!
//! No reader logs anything.

pub mod csv;
pub mod limits;
pub mod mremoteng;
pub mod rdm;
pub mod rdp;
pub mod remmina;
pub mod ssh_config;

mod approval;
mod build;
mod error;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod ini;
mod note_list;
mod report;
mod secret;
mod select;
mod text;
mod xml;

use std::collections::{HashMap, HashSet};

use asya_connect_model::{
    Connection, ConnectionId, ConnectionIndex, ConnectionRef, CredentialName, Effective, Folder,
    FolderAbove, FolderId, Host, JumpError, JumpHop, OrFolder, Protocol, Settings, SourceId,
    SshSignIn, jump_chain,
};
use secrecy::ExposeSecret;

pub use asya_connect_model::{NameSet, names};

pub use crate::approval::Approvals;
pub use crate::error::{ImportError, XmlProblem};
pub use crate::report::{
    Adjustment, CredentialProblem, CredentialRole, FileNote, FileProblem, ImportedPower, Label,
    NotCarriedReason, Note, RenameReason, SkipReason, Skipped, TokenProblem,
};
pub use crate::secret::{FoundSecret, SecretKind};
pub use crate::select::{NeededJumpHost, NotCarried, NotCarriedGroup, NotCarriedItem};

/// One file handed to a reader: its name (for reports and for naming a connection after it, as
/// `.rdp` files are) and its bytes.
#[derive(Clone, Copy)]
pub struct InputFile<'a> {
    /// The file's name as the user chose it, without its folder.
    pub name: &'a str,
    /// Its contents.
    pub bytes: &'a [u8],
}

impl std::fmt::Debug for InputFile<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The contents can hold passwords: only their size is shown.
        f.debug_struct("InputFile")
            .field("name", &Label::new(self.name))
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// A folder an import makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFolder {
    /// The folder, with a fresh id.
    pub folder: Folder,
    /// Its parent, as an index into [`Import::folders`] (always lower than this folder's own);
    /// `None` for a folder at the top of the import.
    pub parent: Option<usize>,
    /// What the import says about it.
    pub notes: Vec<Note>,
}

/// A connection an import makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedConnection {
    /// The connection, with a fresh id. Its jump host, if any, is another connection of the
    /// same import (or, after [`Import::skip_present`], one already in Asya Connect).
    pub connection: Connection,
    /// Its folder, as an index into [`Import::folders`]; `None` at the top of the import.
    pub folder: Option<usize>,
    /// The found credentials it uses, by index into [`Import::secrets`].
    pub credentials: Vec<CredentialUse>,
    /// What the import says about it: at most [`limits::MAX_NOTES_PER_ITEM`], what matters most
    /// first.
    pub notes: Vec<Note>,
    /// Whether the file may have said that it, or a jump host on its way, goes through something
    /// (a jump host, a proxy, a gateway) that the import could not see: an `Include` whose file did
    /// not come along, a name to be looked up before its settings are known
    /// (`CanonicalizeHostname`), a PuTTY session or the system's own gateway settings. The notes
    /// say which. It can be imported, but would perhaps go directly where it must not: **the import
    /// screen leaves it unticked until the user ticks it**.
    pub route_may_be_missing: bool,
    /// The roles whose credential the user chose ([`Import::assign_credential`]). Never set from
    /// outside: an import that crossed a process boundary starts with none, and every
    /// credential it names is asked about.
    named_by_user: Vec<CredentialRole>,
}

impl ImportedConnection {
    /// An imported connection as a reader, or the import helper, describes it.
    #[must_use]
    pub fn new(
        connection: Connection,
        folder: Option<usize>,
        credentials: Vec<CredentialUse>,
        notes: Vec<Note>,
        route_may_be_missing: bool,
    ) -> Self {
        Self {
            connection,
            folder,
            credentials,
            notes,
            route_may_be_missing,
            named_by_user: Vec::new(),
        }
    }

    /// What the user has to allow before the connection uses it: its powers, and the
    /// credentials its file names. The core keeps this with the connection on this computer and
    /// asks (ARCHITECTURE 10.3), whichever source the import goes into.
    #[must_use]
    pub fn approvals(&self) -> Approvals {
        let mut credentials = approval::credentials(&self.connection.settings);
        credentials.retain(|(role, _)| !self.named_by_user.contains(role));
        Approvals {
            powers: approval::powers(&self.connection),
            credentials,
            vault_role: approval::vault_role(&self.connection.settings),
        }
    }
}

/// A found credential a connection uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CredentialUse {
    /// The credential, as an index into [`Import::secrets`].
    pub secret: usize,
    /// What it signs in to.
    pub role: CredentialRole,
}

/// The result of an import.
#[derive(Debug, Default)]
pub struct Import {
    /// The folders, parents before their children.
    pub folders: Vec<ImportedFolder>,
    /// The connections, in the file's order; a jump host the import adds (one the file names
    /// without describing it as a connection of its own) comes before the first connection
    /// that needs it.
    pub connections: Vec<ImportedConnection>,
    /// The passwords and passphrases found, each once (the same secret for the same user is one
    /// credential, however many connections use it).
    pub secrets: Vec<FoundSecret>,
    /// What was not imported, and why; at most [`limits::MAX_SKIPPED_LISTED`].
    pub skipped: Vec<Skipped>,
    /// How many more were skipped than [`Import::skipped`] lists.
    pub skipped_unlisted: usize,
    /// What holds for the whole file.
    pub file_notes: Vec<FileNote>,
}

/// Why [`Import::assign_credential`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssignError {
    /// There is no found credential with this index.
    #[error("There is no such credential in this import.")]
    NoSuchSecret,
    /// A key passphrase is not named by connections: the vault finds it by its key file.
    #[error("A key passphrase is found by its key file, not named by connections.")]
    KeyPassphrase,
}

/// What [`Import::check`] found wrong. The readers never make such an import; the check is
/// for an import that crossed a process boundary (the import helper's answer, ARCHITECTURE
/// 3.3), which the main process takes only once it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportCheckError {
    /// A folder's parent is not a folder listed before it.
    #[error("Folder {0} names a parent that does not come before it.")]
    FolderParent(usize),
    /// A connection's folder is not in the import.
    #[error("Connection {0} is in a folder that is not in the import.")]
    ConnectionFolder(usize),
    /// A connection uses a found credential that is not in the import, or for something it is
    /// not for: a passphrase to sign in, a gateway's password without a gateway, two for one
    /// use.
    #[error("Connection {0} uses a credential that is not in the import or not for that use.")]
    Secret(usize),
    /// A found credential is empty, or longer than a vault holds.
    #[error("Credential {0} is empty or too long.")]
    SecretSize(usize),
    /// A connection's own fields do not hold together ([`Connection::check`]).
    #[error("Connection {0} is not valid.")]
    Connection(usize),
    /// A connection's jump host is not there, is not SSH, or the chain loops or is too long.
    #[error("Connection {0} goes through jump hosts that cannot be used.")]
    Jump(usize),
    /// Two items of one folder have the same name (DESIGN "Names").
    #[error("Two items of one folder have the same name.")]
    Name,
    /// Two items have the same id.
    #[error("Two items have the same id.")]
    Id,
    /// More items than [`limits::MAX_ITEMS`], or folders deeper than
    /// [`limits::MAX_FOLDER_DEPTH`].
    #[error("The import is larger or deeper than a source holds.")]
    TooLarge,
    /// More credentials ([`limits::MAX_SECRETS`], [`limits::MAX_SECRETS_BYTES`]), notes
    /// ([`limits::MAX_NOTES_PER_ITEM`], [`limits::MAX_FILE_NOTES`]) or skipped items
    /// ([`limits::MAX_SKIPPED_LISTED`]) than a reader gives.
    #[error("The import says more than an import can.")]
    TooMuch,
}

impl Import {
    /// Checks that the import holds together: indices in range and pointing backwards for
    /// folders, every connection valid by the model's checks, every jump host there, an SSH
    /// connection and without loops, each found credential usable and used for what it is for,
    /// names used once per folder, ids unique, and everything within the bounds of
    /// [`limits`].
    ///
    /// # Errors
    /// The first problem found.
    pub fn check(&self) -> Result<(), ImportCheckError> {
        self.check_with(|_| false)
    }

    /// [`Import::check`] for an import that [`Import::skip_present`] has pointed at connections
    /// Asya Connect has: `outside` says whether an id is one of those. Such a jump host is checked
    /// further when the connection is saved, as any edit is.
    ///
    /// # Errors
    /// The first problem found.
    pub fn check_with(
        &self,
        outside: impl Fn(ConnectionId) -> bool,
    ) -> Result<(), ImportCheckError> {
        if self.folders.len() + self.connections.len() > limits::MAX_ITEMS {
            return Err(ImportCheckError::TooLarge);
        }
        self.check_report()?;
        let mut depth: Vec<usize> = Vec::with_capacity(self.folders.len());
        let mut names: HashMap<Option<usize>, NameSet> = HashMap::new();
        let mut folder_ids: HashSet<FolderId> = HashSet::new();
        for (at, folder) in self.folders.iter().enumerate() {
            let level = match folder.parent {
                None => 1,
                Some(parent) if parent < at => depth.get(parent).copied().unwrap_or(0) + 1,
                Some(_) => return Err(ImportCheckError::FolderParent(at)),
            };
            if level > limits::MAX_FOLDER_DEPTH {
                return Err(ImportCheckError::TooLarge);
            }
            depth.push(level);
            if !names
                .entry(folder.parent)
                .or_default()
                .insert(folder.folder.name.as_str())
            {
                return Err(ImportCheckError::Name);
            }
            if !folder_ids.insert(folder.folder.id) {
                return Err(ImportCheckError::Id);
            }
        }
        let hops: HashMap<ConnectionId, JumpHop> = self
            .connections
            .iter()
            .map(|c| {
                (
                    c.connection.id,
                    JumpHop {
                        protocol: c.connection.protocol(),
                        jump: c.connection.jump.named().copied(),
                    },
                )
            })
            .collect();
        if hops.len() != self.connections.len() {
            return Err(ImportCheckError::Id);
        }
        for (at, imported) in self.connections.iter().enumerate() {
            let connection = &imported.connection;
            if imported.folder.is_some_and(|f| f >= self.folders.len()) {
                return Err(ImportCheckError::ConnectionFolder(at));
            }
            if !self.credentials_fit(imported) {
                return Err(ImportCheckError::Secret(at));
            }
            if connection.check().is_err() {
                return Err(ImportCheckError::Connection(at));
            }
            let jump = connection.jump.named().copied();
            match jump_chain(connection.id, jump, |id| hops.get(&id).copied()) {
                Ok(_) => {}
                Err(JumpError::Missing(id)) if outside(id) => {}
                Err(_) => return Err(ImportCheckError::Jump(at)),
            }
            if !names
                .entry(imported.folder)
                .or_default()
                .insert(connection.name.as_str())
            {
                return Err(ImportCheckError::Name);
            }
        }
        Ok(())
    }

    /// The bounds of what an import carries beside its items.
    fn check_report(&self) -> Result<(), ImportCheckError> {
        let notes = |notes: &[Note]| notes.len() <= limits::MAX_NOTES_PER_ITEM;
        let mut bytes = 0usize;
        for (at, secret) in self.secrets.iter().enumerate() {
            let len = secret.value.expose_secret().len();
            if !(1..=limits::MAX_SECRET_BYTES).contains(&len) {
                return Err(ImportCheckError::SecretSize(at));
            }
            bytes = bytes.saturating_add(len);
        }
        let fits = self.secrets.len() <= limits::MAX_SECRETS
            && bytes <= limits::MAX_SECRETS_BYTES
            && self.skipped.len() <= limits::MAX_SKIPPED_LISTED
            && self.file_notes.len() <= limits::MAX_FILE_NOTES
            && self.folders.iter().all(|folder| notes(&folder.notes))
            && self.connections.iter().all(|c| notes(&c.notes));
        if fits {
            Ok(())
        } else {
            Err(ImportCheckError::TooMuch)
        }
    }

    /// Whether the found credentials `imported` uses are there, and are for what it uses them
    /// for, each use once.
    fn credentials_fit(&self, imported: &ImportedConnection) -> bool {
        let uses = &imported.credentials;
        uses.iter().enumerate().all(|(nth, credential_use)| {
            let Some(secret) = self.secrets.get(credential_use.secret) else {
                return false;
            };
            let fits = match (
                &secret.kind,
                credential_use.role,
                &imported.connection.settings,
            ) {
                (SecretKind::Password { .. }, CredentialRole::SignIn, _) => true,
                (SecretKind::Password { .. }, CredentialRole::Gateway, Settings::Rdp(rdp)) => {
                    rdp.gateway.is_some()
                }
                (
                    SecretKind::KeyPassphrase { key_file },
                    CredentialRole::KeyPassphrase,
                    Settings::Ssh(ssh),
                ) => {
                    matches!(&ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(path)) if path == key_file)
                }
                _ => false,
            };
            fits && uses
                .iter()
                .take(nth)
                .all(|earlier| earlier.role != credential_use.role)
        })
    }

    /// Writes `name` into every connection that uses found credential `secret`, once the user
    /// kept the secret in their vault under that name: as the SSH sign-in, the RDP or VNC
    /// credential, or the gateway's credential, as each use says. Returns how many
    /// connections now name it. Called again for the same secret, it changes the name.
    ///
    /// A connection whose file says another way to sign in (a credential by name, a key file)
    /// keeps that.
    ///
    /// A key passphrase ([`SecretKind::KeyPassphrase`]) is kept with its key file and found by
    /// it when the key is used; its connections keep signing in with the key file, so it is
    /// refused here.
    ///
    /// # Errors
    /// [`AssignError`] for an index out of range or a key passphrase.
    pub fn assign_credential(
        &mut self,
        secret: usize,
        name: &CredentialName,
    ) -> Result<usize, AssignError> {
        let found = self.secrets.get(secret).ok_or(AssignError::NoSuchSecret)?;
        if matches!(found.kind, SecretKind::KeyPassphrase { .. }) {
            return Err(AssignError::KeyPassphrase);
        }
        let mut count = 0;
        for imported in &mut self.connections {
            let mut named = false;
            for credential_use in imported.credentials.iter().filter(|u| u.secret == secret) {
                let role = credential_use.role;
                let again = imported.named_by_user.contains(&role);
                if set_credential(&mut imported.connection.settings, role, name, again) {
                    named = true;
                    if !again {
                        imported.named_by_user.push(role);
                    }
                }
            }
            count += usize::from(named);
        }
        Ok(count)
    }

    /// Makes the names at the top of the import unique in the folder it goes into: each
    /// folder and connection whose name `taken` holds (the names already in that folder,
    /// compared by the name rule of [`names`]) gets " (2)", " (3)" and on, with a
    /// [`RenameReason::Taken`] note. Names inside imported folders are unique already.
    pub fn place_into(&mut self, taken: &NameSet) {
        let mut taken = taken.clone();
        let mut ours: Vec<(bool, usize)> = Vec::new();
        for (at, folder) in self.folders.iter().enumerate() {
            if folder.parent.is_none() {
                ours.push((true, at));
            }
        }
        for (at, connection) in self.connections.iter().enumerate() {
            if connection.folder.is_none() {
                ours.push((false, at));
            }
        }
        // The import's own top-level names are unique among themselves; the ones that are free
        // in the target keep their names, and only the others move on to a free number.
        let mut clashing = Vec::new();
        for &(is_folder, at) in &ours {
            let name = match is_folder {
                true => self.folders.get(at).map(|f| f.folder.name.clone()),
                false => self.connections.get(at).map(|c| c.connection.name.clone()),
            };
            let Some(name) = name else { continue };
            if !taken.insert(name.as_str()) {
                clashing.push((is_folder, at, name));
            }
        }
        for (is_folder, at, name) in clashing {
            let Some((unique, _)) = names::unique_name(&name, &mut taken) else {
                continue;
            };
            let note = Note::Renamed {
                from: Label::new(name.as_str()),
                reason: RenameReason::Taken,
            };
            if is_folder {
                if let Some(folder) = self.folders.get_mut(at) {
                    folder.folder.name = unique;
                    note_list::add_note(&mut folder.notes, note);
                }
            } else if let Some(connection) = self.connections.get_mut(at) {
                connection.connection.name = unique;
                note_list::add_note(&mut connection.notes, note);
            }
        }
    }

    /// Leaves out the connections Asya Connect already has. `existing` is the index of all open
    /// sources; `target` is the source the import goes into, and `into` the folders above its
    /// items there, the nearest first (empty at the top of the source), which give the imported
    /// connections what the file leaves open, as they will once they are saved.
    ///
    /// A connection is the same only when it reaches the same server the same way: protocol,
    /// host (names compared without case), port and user, the gateway, the proxy command and
    /// the name its host key is looked up under, and all of that again for every jump host of
    /// its route. 192.0.2.5 behind one site's jump host is another machine than 192.0.2.5 behind
    /// another's. A connection whose jump hosts cannot be found is the same as none.
    ///
    /// Each one left out is listed in [`Import::skipped`] as [`SkipReason::AlreadyPresent`]. A
    /// connection of the import that went through one now goes through the existing connection;
    /// where that would not be found from `target` without doubt
    /// ([`ConnectionIndex::resolve`]), the imported jump host is kept instead. A found
    /// credential no connection uses any longer is dropped. Returns how many were left out.
    pub fn skip_present(
        &mut self,
        target: SourceId,
        into: &[FolderAbove<'_>],
        existing: &ConnectionIndex<'_>,
    ) -> usize {
        let usable = |at: ConnectionRef| {
            existing
                .resolve(target, at.id)
                .is_ok_and(|found| found.at == at)
        };
        let mut routes = Routes::default();
        let mut present: HashMap<usize, ConnectionRef> = HashMap::new();
        for entry in existing.connections() {
            let Ok(hops) = existing.route(entry.at.source, &entry.connection) else {
                continue;
            };
            let hops = hops.iter().chain([&entry]);
            let route = routes.id(hops.map(|hop| hop.connection));
            let at = entry.at;
            let known = present.entry(route).or_insert(at);
            // Of several that are the same, one that a jump host can name.
            if !usable(*known) && usable(at) {
                *known = at;
            }
        }
        let same = self.same_as(target, into, existing, &mut routes, &present);
        // A jump host that is left out must be found from the target source; otherwise the
        // imported one stays, and so do the jump hosts it goes through in turn.
        let mut left_out: HashMap<ConnectionId, ConnectionRef> = same.clone();
        let jumps: HashMap<ConnectionId, Option<ConnectionId>> = self
            .connections
            .iter()
            .map(|c| (c.connection.id, c.connection.jump.named().copied()))
            .collect();
        for imported in &self.connections {
            if same.contains_key(&imported.connection.id) {
                continue;
            }
            let mut next = imported.connection.jump.named().copied();
            while let Some(jump) = next
                && left_out.get(&jump).is_some_and(|at| !usable(*at))
            {
                left_out.remove(&jump);
                next = jumps.get(&jump).copied().flatten();
            }
        }
        let mut count = 0;
        for mut imported in std::mem::take(&mut self.connections) {
            if let Some(&existing) = left_out.get(&imported.connection.id) {
                count += 1;
                build::push_skipped(
                    &mut self.skipped,
                    &mut self.skipped_unlisted,
                    Skipped {
                        item: Label::new(imported.connection.name.as_str()),
                        reason: SkipReason::AlreadyPresent { existing },
                    },
                );
                continue;
            }
            let jump = imported.connection.jump.named();
            if let Some(existing) = jump.and_then(|jump| left_out.get(jump)) {
                imported.connection.jump = OrFolder::some(existing.id);
            }
            self.connections.push(imported);
        }
        self.drop_unused_secrets();
        count
    }

    /// The connections of the import that are the same as one of `present`, which are keyed by
    /// their routes.
    fn same_as(
        &self,
        target: SourceId,
        into: &[FolderAbove<'_>],
        existing: &ConnectionIndex<'_>,
        routes: &mut Routes,
        present: &HashMap<usize, ConnectionRef>,
    ) -> HashMap<ConnectionId, ConnectionRef> {
        let by_id: HashMap<ConnectionId, &Connection> = self
            .connections
            .iter()
            .map(|c| (c.connection.id, &c.connection))
            .collect();
        let mut same = HashMap::new();
        for imported in &self.connections {
            let connection = &imported.connection;
            let jump = |c: &Connection| c.jump.named().copied();
            let chain = jump_chain(connection.id, jump(connection), |id| {
                by_id.get(&id).map(|c| JumpHop {
                    protocol: c.protocol(),
                    jump: jump(c),
                })
            });
            let Ok(chain) = chain else { continue };
            let steps: Vec<Effective<'_>> = chain
                .iter()
                .filter_map(|id| by_id.get(id).copied())
                .chain([connection])
                .map(|c| c.effective(into))
                .collect();
            // The first of them names no jump host itself; the folder it goes into may.
            let before = steps.first().map(|first| existing.route(target, first));
            let Some(Ok(before)) = before else { continue };
            let before = before.iter().map(|hop| hop.connection);
            let route = routes.id(before.chain(steps));
            if let Some(&existing) = present.get(&route) {
                same.insert(connection.id, existing);
            }
        }
        same
    }

    /// Drops the found credentials no connection uses, and renumbers the uses.
    fn drop_unused_secrets(&mut self) {
        let used: HashSet<usize> = self
            .connections
            .iter()
            .flat_map(|c| c.credentials.iter().map(|u| u.secret))
            .collect();
        let mut renumber = HashMap::new();
        let mut kept = Vec::with_capacity(used.len());
        for (at, secret) in std::mem::take(&mut self.secrets).into_iter().enumerate() {
            if used.contains(&at) {
                renumber.insert(at, kept.len());
                kept.push(secret);
            }
        }
        self.secrets = kept;
        for imported in &mut self.connections {
            for credential_use in &mut imported.credentials {
                if let Some(&to) = renumber.get(&credential_use.secret) {
                    credential_use.secret = to;
                }
            }
        }
    }
}

/// Sets the credential `role` names in `settings`, where there is none yet or (`again`) the one
/// there was set the same way; whether it applied.
fn set_credential(
    settings: &mut Settings,
    role: CredentialRole,
    name: &CredentialName,
    again: bool,
) -> bool {
    let slot = match (settings, role) {
        (Settings::Ssh(ssh), CredentialRole::SignIn) => {
            let free = again
                || matches!(
                    ssh.sign_in,
                    OrFolder::Folder | OrFolder::Own(SshSignIn::Ask)
                );
            if free {
                ssh.sign_in = OrFolder::Own(SshSignIn::Credential(name.clone()));
            }
            return free;
        }
        (Settings::Rdp(rdp), CredentialRole::SignIn) => &mut rdp.credential,
        (Settings::Vnc(vnc), CredentialRole::SignIn) => &mut vnc.credential,
        (Settings::Rdp(rdp), CredentialRole::Gateway) => {
            let Some(gateway) = &mut rdp.gateway else {
                return false;
            };
            let free = again || gateway.credential.is_none();
            if free {
                gateway.credential = Some(name.clone());
            }
            return free;
        }
        _ => return false,
    };
    let free = again || slot.named().is_none();
    if free {
        *slot = OrFolder::some(name.clone());
    }
    free
}

/// What makes two connections the same for [`Import::skip_present`], their jump hosts apart.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PresenceKey {
    protocol: Protocol,
    host: String,
    port: u16,
    user: Option<String>,
    gateway: Option<(String, u16)>,
    proxy_command: Option<String>,
    host_key_alias: Option<String>,
}

impl PresenceKey {
    fn of(effective: &Effective<'_>) -> Self {
        let connection = effective.saved();
        let host = |host: &Host| match host {
            Host::Name(name) => name.trim_end_matches('.').to_ascii_lowercase(),
            other => other.to_string(),
        };
        let (gateway, proxy_command, host_key_alias) = match &connection.settings {
            Settings::Ssh(ssh) => (
                None,
                ssh.proxy_command.as_ref().map(|c| c.as_str().to_owned()),
                ssh.host_keys
                    .alias
                    .as_ref()
                    .map(|a| a.as_str().to_ascii_lowercase()),
            ),
            Settings::Rdp(rdp) => (
                rdp.gateway.as_ref().map(|gateway| {
                    let port = gateway.port.unwrap_or(asya_connect_model::Port::HTTPS);
                    (host(&gateway.host), port.get())
                }),
                None,
                None,
            ),
            Settings::Vnc(_) => (None, None, None),
        };
        Self {
            protocol: connection.protocol(),
            host: host(&connection.host),
            port: connection.effective_port().get(),
            user: effective.user().value.map(|u| u.as_str().to_owned()),
            gateway,
            proxy_command,
            host_key_alias,
        }
    }
}

/// Numbers for whole routes: two connections have the same number exactly when they and every
/// jump host on their way have equal keys. Each step is held once, however many go over it.
#[derive(Default)]
struct Routes(HashMap<(Option<usize>, PresenceKey), usize>);

impl Routes {
    /// The number of the route over `hops`, the outermost first and the connection itself last.
    fn id<'c>(&mut self, hops: impl IntoIterator<Item = Effective<'c>>) -> usize {
        let mut before = None;
        for hop in hops {
            let next = self.0.len();
            before = Some(
                *self
                    .0
                    .entry((before, PresenceKey::of(&hop)))
                    .or_insert(next),
            );
        }
        // Every route ends with the connection itself, so there was at least one step.
        before.unwrap_or(usize::MAX)
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{FolderDefaults, Name, SourceConnections, UserName};

    use super::*;

    /// The index of connections in no folder.
    fn index<'a>(
        connections: impl IntoIterator<Item = (SourceId, &'a Connection)>,
    ) -> ConnectionIndex<'a> {
        ConnectionIndex::new(
            connections
                .into_iter()
                .map(|(source, c)| (source, SourceConnections::from_iter([c.effective(&[])]))),
        )
    }

    fn csv_import(text: &str) -> Import {
        csv::import(text.as_bytes()).unwrap()
    }

    #[test]
    fn a_credential_is_written_into_every_connection_that_uses_it() {
        let mut import = csv_import(
            "name,protocol,host,user,password\n\
             web,ssh,web.example.com,alice,hunter2\n\
             db,rdp,192.0.2.10,alice,hunter2\n\
             vnc,vnc,192.0.2.11,,other\n",
        );
        assert_eq!(
            import.secrets.len(),
            2,
            "one password for alice, one for the VNC host"
        );
        assert_eq!(import.secrets[0].value.expose_secret(), "hunter2");
        let name = CredentialName::new("alice-imported").unwrap();
        assert_eq!(import.assign_credential(0, &name), Ok(2));
        let settings: Vec<&Settings> = import
            .connections
            .iter()
            .map(|c| &c.connection.settings)
            .collect();
        assert!(
            matches!(settings[0], Settings::Ssh(s) if s.sign_in == OrFolder::Own(SshSignIn::Credential(name.clone())))
        );
        assert!(matches!(settings[1], Settings::Rdp(r) if r.credential.named() == Some(&name)));
        assert!(matches!(settings[2], Settings::Vnc(v) if v.credential == OrFolder::Folder));
        assert_eq!(
            import.assign_credential(9, &name),
            Err(AssignError::NoSuchSecret)
        );
    }

    #[test]
    fn top_level_names_move_on_when_the_target_has_them() {
        let mut import = csv_import(
            "name,host,folder\nweb,web.example.com,\nWeb-2,192.0.2.2,\ndb,192.0.2.3,Prod\n",
        );
        let taken = NameSet::from_names(["WEB", "prod", "other"]);
        import.place_into(&taken);
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["web (2)", "Web-2", "db"]);
        assert_eq!(import.folders[0].folder.name.as_str(), "Prod (2)");
        assert!(import.connections[0].notes.contains(&Note::Renamed {
            from: Label::new("web"),
            reason: RenameReason::Taken
        }));
        assert!(import.connections[1].notes.is_empty());
    }

    fn existing(name: &str, host: &str, user: Option<&str>) -> Connection {
        let mut existing = Connection::new(
            Name::new(name).unwrap(),
            Host::parse(host).unwrap(),
            Protocol::Ssh,
        );
        existing.user = OrFolder::from_option(user.map(|u| UserName::new(u).unwrap()));
        existing
    }

    fn names(import: &Import) -> Vec<&str> {
        import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect()
    }

    const TWO: &str = "name,host,user,jump,password\n\
                       bastion,bastion.example.com,alice,,s3cret\n\
                       web,web.example.com,alice,bastion,\n";

    #[test]
    fn connections_already_present_are_left_out_and_jumps_follow_them() {
        let mut import = csv_import(TWO);
        let source = SourceId::generate();
        let bastion = existing("Bastion", "BASTION.example.com", Some("alice"));
        assert_eq!(
            import.skip_present(source, &[], &index([(source, &bastion)])),
            1
        );
        assert_eq!(import.connections.len(), 1);
        assert_eq!(
            import.connections[0].connection.jump,
            OrFolder::some(bastion.id)
        );
        assert!(
            import.secrets.is_empty(),
            "bastion's password has no user left"
        );
        assert_eq!(
            import.skipped,
            [Skipped {
                item: Label::new("bastion"),
                reason: SkipReason::AlreadyPresent {
                    existing: ConnectionRef {
                        source,
                        id: bastion.id
                    }
                }
            }]
        );
        assert_eq!(import.check(), Err(ImportCheckError::Jump(0)));
        assert_eq!(import.check_with(|id| id == bastion.id), Ok(()));
    }

    #[test]
    fn another_port_or_user_is_another_connection() {
        let mut import =
            csv_import("name,host,port,user\na,192.0.2.1,2222,alice\nb,192.0.2.1,22,bob\n");
        let source = SourceId::generate();
        let known = existing("x", "192.0.2.1", Some("alice"));
        assert_eq!(
            import.skip_present(source, &[], &index([(source, &known)])),
            0
        );
        assert_eq!(import.connections.len(), 2);
    }

    #[test]
    fn the_same_address_behind_another_jump_host_is_another_machine() {
        let source = SourceId::generate();
        let site_a = existing("site a", "a.example.com", None);
        let mut inner = existing("inner", "192.0.2.5", None);
        inner.jump = OrFolder::some(site_a.id);
        let text = "name,host,jump\nsite b,b.example.com,\ninner,192.0.2.5,site b\n\
                    deep,192.0.2.9,inner\n";
        let mut import = csv_import(text);
        let all = [(source, &site_a), (source, &inner)];
        assert_eq!(import.skip_present(source, &[], &index(all)), 0);
        assert_eq!(names(&import), ["site b", "inner", "deep"]);
        let jump = import.connections[1].connection.id;
        assert_eq!(import.connections[2].connection.jump, OrFolder::some(jump));
        // Behind the same one, it is the same.
        let mut import = csv_import(&text.replace("b.example.com", "a.example.com"));
        assert_eq!(import.skip_present(source, &[], &index(all)), 2);
        assert_eq!(names(&import), ["deep"]);
        assert_eq!(
            import.connections[0].connection.jump,
            OrFolder::some(inner.id)
        );
        // Directly, it is not.
        let mut import = csv_import("name,host\ninner,192.0.2.5\n");
        assert_eq!(import.skip_present(source, &[], &index(all)), 0);
    }

    #[test]
    fn a_gateway_a_proxy_command_and_an_alias_are_part_of_the_way() {
        let source = SourceId::generate();
        let file = |gateway: &str| {
            let text = format!("full address:s:192.0.2.7\n{gateway}");
            rdp::import(&[InputFile {
                name: "desk.rdp",
                bytes: text.as_bytes(),
            }])
            .unwrap()
        };
        let through = |host: &str| format!("gatewayusagemethod:i:1\ngatewayhostname:s:{host}\n");
        let known = file(&through("gw.example.com")).connections[0]
            .connection
            .clone();
        for (gateway, left_out) in [
            (through("GW.example.com:443"), 1),
            (through("gw.example.com:444"), 0),
            (through("gw2.example.com"), 0),
            (String::new(), 0),
        ] {
            let mut import = file(&gateway);
            assert_eq!(
                import.skip_present(source, &[], &index([(source, &known)])),
                left_out
            );
        }
        let plain = existing("x", "192.0.2.8", None);
        let change = |change: fn(&mut asya_connect_model::SshSettings)| {
            let mut import = csv_import("host\n192.0.2.8\n");
            if let Settings::Ssh(ssh) = &mut import.connections[0].connection.settings {
                change(ssh);
            }
            import.skip_present(source, &[], &index([(source, &plain)]))
        };
        assert_eq!(change(|_| {}), 1);
        assert_eq!(
            change(|ssh| {
                ssh.proxy_command =
                    Some(asya_connect_model::ProxyCommand::new("nc %h %p").unwrap());
            }),
            0
        );
        assert_eq!(
            change(|ssh| {
                ssh.host_keys.alias = Some(asya_connect_model::HostKeyAlias::new("other").unwrap());
            }),
            0
        );
    }

    #[test]
    fn a_jump_host_is_replaced_only_by_one_that_is_found_without_doubt() {
        let (mine, team, copy) = (
            SourceId::generate(),
            SourceId::generate(),
            SourceId::generate(),
        );
        let bastion = existing("bastion", "bastion.example.com", Some("alice"));
        // Two copies of a source hold it under one id: from `mine`, neither can be named.
        let twice = [(team, &bastion), (copy, &bastion)];
        let mut import = csv_import(TWO);
        assert_eq!(import.skip_present(mine, &[], &index(twice)), 0);
        assert_eq!(import.check(), Ok(()), "the imported jump host stays");
        // From one of the copies it can.
        let mut import = csv_import(TWO);
        assert_eq!(import.skip_present(copy, &[], &index(twice)), 1);
        assert_eq!(
            import.connections[0].connection.jump,
            OrFolder::some(bastion.id)
        );
        // A third one, in the target itself, is taken before the two.
        let own = existing("own", "bastion.example.com", Some("alice"));
        let mut import = csv_import(TWO);
        assert_eq!(
            import.skip_present(mine, &[], &index([twice[0], twice[1], (mine, &own)])),
            1
        );
        assert_eq!(
            import.connections[0].connection.jump,
            OrFolder::some(own.id)
        );
        // When nothing that stays goes through it, it is left out all the same.
        let mut import = csv_import("name,host,user\nbastion,bastion.example.com,alice\n");
        assert_eq!(import.skip_present(mine, &[], &index(twice)), 1);
    }

    #[test]
    fn what_the_folder_gives_counts_on_both_sides() {
        let source = SourceId::generate();
        let bastion = existing("bastion", "bastion.example.com", None);
        let folder = Folder {
            defaults: FolderDefaults {
                user: OrFolder::some(UserName::new("deploy").unwrap()),
                jump: OrFolder::some(bastion.id),
                ..FolderDefaults::default()
            },
            ..Folder::new(Name::new("Production").unwrap())
        };
        let above = [FolderAbove::Read(&folder)];
        let text = "name,host,jump\nweb,192.0.2.5,\ninner,192.0.2.6,web\n";
        // Imported into the folder before: the same file adds nothing there.
        let first: Vec<Connection> = csv_import(text)
            .connections
            .into_iter()
            .map(|c| c.connection)
            .collect();
        let held: SourceConnections<'_> = first
            .iter()
            .map(|c| c.effective(&above))
            .chain([bastion.effective(&[])])
            .collect();
        let known = ConnectionIndex::new([(source, held)]);
        assert_eq!(csv_import(text).skip_present(source, &above, &known), 2);
        // At the top they are others: another user, and no jump host.
        assert_eq!(csv_import(text).skip_present(source, &[], &known), 0);
        // And in a folder that cannot be read nobody knows what they are.
        assert_eq!(
            csv_import(text).skip_present(source, &[FolderAbove::NotRead], &known),
            0
        );
    }

    #[test]
    fn an_existing_connection_without_a_usable_route_is_never_the_same() {
        let source = SourceId::generate();
        let mut lost = existing("web", "192.0.2.5", None);
        lost.jump = OrFolder::some(ConnectionId::generate());
        let mut import = csv_import("host\n192.0.2.5\n");
        assert_eq!(
            import.skip_present(source, &[], &index([(source, &lost)])),
            0
        );
    }

    #[test]
    fn the_sign_in_a_file_names_is_not_replaced() {
        let mut import = csv_import(
            "name,host,credential,key_file,password\n\
             named,192.0.2.1,office,,hunter2\nkey,192.0.2.2,,~/.ssh/id,hunter2\n\
             plain,192.0.2.3,,,hunter2\n",
        );
        assert_eq!(import.secrets.len(), 1);
        for at in [0, 1] {
            assert!(
                import.connections[at]
                    .notes
                    .contains(&Note::CredentialNotImported {
                        role: CredentialRole::SignIn,
                        problem: CredentialProblem::OtherSignIn
                    })
            );
        }
        let first = CredentialName::new("first").unwrap();
        let second = CredentialName::new("second").unwrap();
        assert_eq!(import.assign_credential(0, &first), Ok(1));
        assert_eq!(import.assign_credential(0, &second), Ok(1), "renamed");
        let sign_in = |at: usize| match &import.connections[at].connection.settings {
            Settings::Ssh(ssh) => ssh.sign_in.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            sign_in(0),
            OrFolder::Own(SshSignIn::Credential(
                CredentialName::new("office").unwrap()
            ))
        );
        assert!(matches!(sign_in(1), OrFolder::Own(SshSignIn::KeyFile(_))));
        assert_eq!(sign_in(2), OrFolder::Own(SshSignIn::Credential(second)));
        // And only the name the file gave is asked about.
        let asked = |at: usize| import.connections[at].approvals();
        assert_eq!(
            asked(0).credentials,
            [(
                CredentialRole::SignIn,
                CredentialName::new("office").unwrap()
            )]
        );
        assert_eq!(asked(1).powers, [ImportedPower::KeyFile]);
        assert!(asked(2).is_empty());
    }

    #[test]
    fn a_credential_slipped_in_is_asked_about_even_where_a_secret_was_found() {
        // The helper's answer: a connection with a found password that also names a
        // credential of the user's. Assigning does not replace it, and it stays asked about.
        let mut import = csv_import("host,protocol,password\n192.0.2.1,rdp,hunter2\n");
        let theirs = CredentialName::new("office").unwrap();
        if let Settings::Rdp(rdp) = &mut import.connections[0].connection.settings {
            rdp.credential = OrFolder::some(theirs.clone());
        }
        let mine = CredentialName::new("mine").unwrap();
        assert_eq!(import.assign_credential(0, &mine), Ok(0));
        assert_eq!(
            import.connections[0].approvals().credentials,
            [(CredentialRole::SignIn, theirs)]
        );
    }

    #[test]
    fn a_full_list_of_notes_stays_full_when_a_name_is_taken() {
        let many: String = (0..100).map(|n| format!("made up {n}:i:1\n")).collect();
        let text = format!("full address:s:192.0.2.1\n{many}");
        let mut import = rdp::import(&[InputFile {
            name: "x.rdp",
            bytes: text.as_bytes(),
        }])
        .unwrap();
        import.place_into(&NameSet::from_names(["x"]));
        assert_eq!(import.check(), Ok(()));
        assert!(matches!(
            import.connections[0].notes[0],
            Note::Renamed { .. }
        ));
    }

    #[test]
    fn a_hostile_helper_cannot_say_more_than_a_reader() {
        let broken = |change: &dyn Fn(&mut Import)| {
            let mut import = csv_import("name,host,password\na,192.0.2.1,hunter2\n");
            change(&mut import);
            import.check()
        };
        assert_eq!(broken(&|_| {}), Ok(()));
        let secret = |text: String| FoundSecret {
            kind: SecretKind::Password { user: None },
            value: text.into(),
            suggested_name: CredentialName::new("x").unwrap(),
        };
        assert_eq!(
            broken(&|i| i.secrets.push(secret(String::new()))),
            Err(ImportCheckError::SecretSize(1))
        );
        assert_eq!(
            broken(&|i| i
                .secrets
                .push(secret("x".repeat(limits::MAX_SECRET_BYTES + 1)))),
            Err(ImportCheckError::SecretSize(1))
        );
        assert_eq!(
            broken(&|i| i
                .secrets
                .extend((0..limits::MAX_SECRETS).map(|_| secret("x".to_owned())))),
            Err(ImportCheckError::TooMuch)
        );
        assert_eq!(
            broken(&|i| i.secrets.extend(
                (0..=limits::MAX_SECRETS_BYTES / limits::MAX_SECRET_BYTES)
                    .map(|_| secret("x".repeat(limits::MAX_SECRET_BYTES)))
            )),
            Err(ImportCheckError::TooMuch)
        );
        assert_eq!(
            broken(&|i| i.connections[0].notes =
                vec![Note::ProxyCommandOff; limits::MAX_NOTES_PER_ITEM + 1]),
            Err(ImportCheckError::TooMuch)
        );
        assert_eq!(
            broken(&|i| i.file_notes =
                vec![FileNote::PasswordsInClearText; limits::MAX_FILE_NOTES + 1]),
            Err(ImportCheckError::TooMuch)
        );
        assert_eq!(
            broken(&|i| {
                i.skipped = vec![
                    Skipped {
                        item: Label::new("x"),
                        reason: SkipReason::NoHost
                    };
                    limits::MAX_SKIPPED_LISTED + 1
                ];
            }),
            Err(ImportCheckError::TooMuch)
        );
        // A credential used for what it is not for, or twice for one thing.
        for role in [CredentialRole::Gateway, CredentialRole::KeyPassphrase] {
            assert_eq!(
                broken(&|i| i.connections[0].credentials[0].role = role),
                Err(ImportCheckError::Secret(0))
            );
        }
        assert_eq!(
            broken(&|i| {
                let again = i.connections[0].credentials[0];
                i.connections[0].credentials.push(again);
            }),
            Err(ImportCheckError::Secret(0))
        );
    }

    #[test]
    fn a_broken_import_does_not_pass_the_check() {
        let good = csv_import("name,host,folder,jump\nb,192.0.2.1,F,\nw,192.0.2.2,F,b\n");
        assert_eq!(good.check(), Ok(()));
        let broken = |change: &dyn Fn(&mut Import)| {
            let mut import = csv_import("name,host,folder,jump\nb,192.0.2.1,F,\nw,192.0.2.2,F,b\n");
            change(&mut import);
            import.check()
        };
        assert_eq!(
            broken(&|i| i.folders[0].parent = Some(0)),
            Err(ImportCheckError::FolderParent(0))
        );
        assert_eq!(
            broken(&|i| i.connections[0].folder = Some(5)),
            Err(ImportCheckError::ConnectionFolder(0))
        );
        assert_eq!(
            broken(&|i| i.connections[0].credentials.push(CredentialUse {
                secret: 0,
                role: CredentialRole::SignIn
            })),
            Err(ImportCheckError::Secret(0))
        );
        assert_eq!(
            broken(&|i| i.connections[1].connection.name = i.connections[0].connection.name.clone()),
            Err(ImportCheckError::Name)
        );
        assert_eq!(
            broken(&|i| i.connections[1].connection.id = i.connections[0].connection.id),
            Err(ImportCheckError::Id)
        );
        assert_eq!(
            broken(&|i| {
                let w = i.connections[1].connection.id;
                i.connections[0].connection.jump = OrFolder::some(w);
            }),
            Err(ImportCheckError::Jump(0))
        );
        assert_eq!(
            broken(&|i| {
                let own = i.connections[0].connection.id;
                i.connections[0].connection.jump = OrFolder::some(own);
            }),
            Err(ImportCheckError::Connection(0))
        );
        assert_eq!(
            broken(&|i| i.connections[0].connection.jump = OrFolder::some(ConnectionId::generate())),
            Err(ImportCheckError::Jump(0)),
            "a jump host that is nowhere"
        );
    }

    #[test]
    fn input_files_do_not_print_their_contents() {
        let file = InputFile {
            name: "a.rdp",
            bytes: b"password:s:hunter2",
        };
        let shown = format!("{file:?}");
        assert!(!shown.contains("hunter2"));
    }
}
