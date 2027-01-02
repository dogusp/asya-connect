//! What every reader shares: turning a file's values into the model's checked types, the
//! folder tree, the bounds on items, depth and text, unique names, the found secrets, the jump
//! hosts resolved and checked once every connection is known, and the report. A reader describes
//! each connection as a [`Draft`] and the [`Builder`] makes the [`Import`].
//!
//! A route is never lost: a gateway, a proxy command or a jump host that a connection cannot
//! hold skips the connection ([`gateway`], [`Draft::set_proxy_command`], [`JumpRef`]), since
//! without it the user would sign in to whatever answers at that address from where they are.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use asya_connect_model::{
    Connection, ConnectionId, CredentialName, Field, FieldProblem, Folder, Host, HostKeyFile,
    HostKeySettings, LoadBalanceInfo, MAX_JUMP_HOPS, Name, NameSet, Notes, OrFolder, Port,
    Protocol, ProxyCommand, RdpGateway, Settings, SshSignIn, UserName, looks_like_secret, name_key,
    sanitize_line, unique_name,
};
use unicode_normalization::UnicodeNormalization;

use crate::approval;
use crate::limits::{
    MAX_FILE_NOTES, MAX_FOLDER_DEPTH, MAX_ITEMS, MAX_KEPT_BYTES, MAX_RAW_NAME_BYTES,
    MAX_RAW_NAME_CHARS, MAX_SKIPPED_LISTED,
};
use crate::note_list::NoteList;
use crate::report::{
    CredentialProblem, CredentialRole, FileNote, ImportedPower, Label, NotCarriedReason, Note,
    RenameReason, SkipReason, Skipped, TokenProblem, Weight,
};
use crate::secret::{FoundSecret, RawSecret, SecretKind, SecretPool};
use crate::text::{CleanNotes, cut, split_host_port};
use crate::{CredentialUse, Import, ImportedConnection, ImportedFolder};

/// The name used when neither the file's name nor the host gives one.
const LAST_RESORT_NAME: &str = "Imported";

/// The longest text handed to a one-line field's check, in bytes: more than any field holds
/// (2,048 characters of 4 bytes), so what is cut is refused as too long all the same. A value of
/// 64 KiB that many connections inherit is not copied for each.
const MAX_TYPED_BYTES: usize = 8 * 1024 + 4;

/// Adds `skip` to a report's list, or counts it once the list is full.
pub(crate) fn push_skipped(list: &mut Vec<Skipped>, unlisted: &mut usize, skip: Skipped) {
    if list.len() < MAX_SKIPPED_LISTED {
        list.push(skip);
    } else {
        *unlisted = unlisted.saturating_add(1);
    }
}

/// `raw` as a name is looked at: as it is, or cut when it is far longer than a name can be
/// ([`MAX_RAW_NAME_BYTES`]); and whether all of it is there.
fn raw_name(raw: &str) -> (String, bool) {
    if raw.len() <= MAX_RAW_NAME_BYTES {
        return (raw.to_owned(), true);
    }
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_RAW_NAME_BYTES {
        return (trimmed.to_owned(), true);
    }
    (trimmed.chars().take(MAX_RAW_NAME_CHARS).collect(), false)
}

/// A Remote Desktop Gateway from its address (`host`, `host:port`, `[v6]:port`), or why the
/// connection through it is skipped.
pub(crate) fn gateway(raw: &str) -> Result<RdpGateway, SkipReason> {
    let refused = |problem| SkipReason::Gateway {
        problem,
        value: Label::address(raw),
    };
    let (host, port) = split_host_port(raw);
    let host = host.trim();
    if host.is_empty() {
        return Err(SkipReason::GatewayMissing);
    }
    let host = Host::parse(host).map_err(refused)?;
    let port = match port {
        Some(port) => Some(Port::parse(port.trim()).map_err(refused)?),
        None => None,
    };
    Ok(RdpGateway {
        host,
        port: port.filter(|port| *port != Port::HTTPS),
        credential: None,
    })
}

/// `raw` made a name: characters a name refuses replaced with U+FFFD, NFC, trimmed and cut at
/// [`Name::MAX_CHARS`]; `fallback` (the host) when nothing is left. The notes say what changed.
pub(crate) fn clean_name(raw: &str, fallback: &str) -> (Name, Vec<Note>) {
    let mut notes = Vec::new();
    let from = Label::new(raw);
    let mut candidate = make_name(raw);
    if candidate
        .as_ref()
        .is_some_and(|(_, changes)| !changes.is_empty())
    {
        for reason in candidate
            .iter()
            .flat_map(|(_, changes)| changes.iter().copied())
        {
            notes.push(Note::Renamed {
                from: from.clone(),
                reason,
            });
        }
    }
    if candidate.is_none() {
        if !raw.is_empty() || !fallback.is_empty() {
            notes.push(Note::Renamed {
                from: from.clone(),
                reason: RenameReason::Empty,
            });
        }
        candidate = make_name(fallback);
    }
    match candidate {
        Some((name, _)) => (name, notes),
        None => (fallback_name(), notes),
    }
}

/// The last-resort name.
fn fallback_name() -> Name {
    // Eight ASCII letters: one line, no surrounding spaces, no refused character, within 128
    // characters; every rule a name has holds.
    Name::new(LAST_RESORT_NAME).unwrap_or_else(|_| unreachable!("a plain ASCII word is a name"))
}

/// `raw` as a name and what had to change, or `None` when nothing is left of it.
fn make_name(raw: &str) -> Option<(Name, Vec<RenameReason>)> {
    let mut changes = Vec::new();
    let sanitized = sanitize_line(raw);
    if sanitized != raw {
        changes.push(RenameReason::Characters);
    }
    let normalised: String = sanitized.nfc().collect();
    let trimmed = normalised.trim();
    if trimmed.len() != normalised.len() {
        changes.push(RenameReason::Spaces);
    }
    let mut cut: String = trimmed.chars().take(Name::MAX_CHARS).collect();
    if cut.len() != trimmed.len() {
        changes.push(RenameReason::TooLong);
    }
    // Cutting can leave a joiner without the character it joins: check once more.
    let again = sanitize_line(&cut);
    if again != cut {
        cut = again;
        if !changes.contains(&RenameReason::Characters) {
            changes.push(RenameReason::Characters);
        }
    }
    let cut = cut.trim();
    if cut.is_empty() {
        return None;
    }
    Name::new(cut).ok().map(|name| (name, changes))
}

/// A connection's jump host, as a reader knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JumpRef {
    /// Another draft, by its index.
    Draft(usize),
    /// A connection of the file by its name, resolved once all are known (by the name rule).
    Name(String),
    /// A name no connection can be found by: it is longer than any name looked at.
    NotFound(Label),
    /// A jump host the reader could not make a connection of.
    NotImported(Label),
}

impl JumpRef {
    /// The connection of the file named `raw`.
    pub(crate) fn named(raw: &str) -> Self {
        match raw_name(raw) {
            (name, true) => Self::Name(name),
            (_, false) => Self::NotFound(Label::jump(raw)),
        }
    }
}

/// A found secret on its way into the import.
struct DraftSecret {
    kind: SecretKind,
    value: Rc<RawSecret>,
    role: CredentialRole,
    suggested: Option<String>,
}

/// One connection as a reader describes it. Every setter checks its value with the model's
/// types; a value refused is left out with a note, never carried unchecked, and one that says how
/// the server is reached skips the connection.
pub(crate) struct Draft {
    id: ConnectionId,
    label: String,
    /// Whether the label is the whole name: only then is it found by it.
    whole_label: bool,
    fallback_name: String,
    folder: Option<usize>,
    host: Host,
    /// The port.
    pub(crate) port: Option<Port>,
    /// The user.
    pub(crate) user: Option<UserName>,
    notes_text: Option<Notes>,
    /// The protocol's settings, which the reader fills.
    pub(crate) settings: Settings,
    notes: NoteList,
    secrets: Vec<DraftSecret>,
    /// Its secrets in the builder's pool, once it is added.
    credentials: Vec<CredentialUse>,
    /// The jump host.
    pub(crate) jump: Option<JumpRef>,
    /// The file may say it goes through something the import did not see
    /// ([`ImportedConnection::route_may_be_missing`]).
    pub(crate) route_may_be_missing: bool,
}

impl Draft {
    /// The label of the item in reports.
    pub(crate) fn label(&self) -> Label {
        Label::new(&self.label)
    }

    /// The name it has in the file.
    pub(crate) fn raw_name(&self) -> &str {
        &self.label
    }

    /// Gives it another name to start from.
    pub(crate) fn set_raw_name(&mut self, name: &str) {
        (self.label, self.whole_label) = raw_name(name);
    }

    /// The host.
    pub(crate) fn host(&self) -> &Host {
        &self.host
    }

    /// Replaces the host.
    pub(crate) fn set_host(&mut self, host: Host) {
        self.host = host;
    }

    /// The folder.
    pub(crate) fn folder(&self) -> Option<usize> {
        self.folder
    }

    /// The protocol.
    pub(crate) fn protocol(&self) -> Protocol {
        self.settings.protocol()
    }

    /// Adds a note.
    pub(crate) fn note(&mut self, note: Note) {
        self.notes.push(note);
    }

    /// Notes a setting that is not carried. One that only names a place where more is kept may have
    /// kept the way to the server there.
    pub(crate) fn not_carried(&mut self, setting: &str, reason: NotCarriedReason) {
        self.route_may_be_missing |= reason == NotCarriedReason::KeptElsewhere;
        self.note(Note::NotCarried {
            setting: Label::new(setting),
            reason,
        });
    }

    /// Adds the notes of a list that may be long: once no more are kept, the rest is counted
    /// without being looked at. All of them have `weight`.
    pub(crate) fn note_all<T>(&mut self, weight: Weight, items: &[T], make: impl Fn(&T) -> Note) {
        for (at, item) in items.iter().enumerate() {
            if !self.notes.has_room(weight) {
                self.notes.leave_out(items.len() - at);
                return;
            }
            self.note(make(item));
        }
    }

    /// Notes a credential the file has that is not imported.
    pub(crate) fn credential_not_imported(
        &mut self,
        role: CredentialRole,
        problem: CredentialProblem,
    ) {
        self.note(Note::CredentialNotImported { role, problem });
    }

    /// Sets the port from text: refused ports skip the connection (it would reach another
    /// service).
    pub(crate) fn set_port_text(&mut self, raw: &str) -> Result<(), SkipReason> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(());
        }
        match raw.parse::<u32>().ok().and_then(|n| u16::try_from(n).ok()) {
            Some(n) => self.set_port(n, raw),
            None => Err(SkipReason::Port {
                value: Label::address(raw),
            }),
        }
    }

    /// Sets the port from a number; the protocol's default is kept as no port.
    pub(crate) fn set_port(&mut self, port: u16, raw: &str) -> Result<(), SkipReason> {
        let port = Port::new(port).map_err(|_| SkipReason::Port {
            value: Label::address(raw),
        })?;
        self.port = (port != self.protocol().default_port()).then_some(port);
        Ok(())
    }

    /// Sets the user, or leaves it out with a note when Asya Connect refuses it (the connection
    /// then asks).
    pub(crate) fn set_user(&mut self, raw: &str) {
        let raw = raw.trim();
        if raw.is_empty() {
            return;
        }
        self.user = self.typed(Field::User, raw, UserName::new);
    }

    /// Sets the notes.
    pub(crate) fn set_notes(&mut self, notes: &CleanNotes) {
        for note in notes_notes(notes) {
            self.note(note);
        }
        self.notes_text.clone_from(&notes.notes);
    }

    /// Sets the command it connects through, switched off until the user allows it. One that a
    /// connection cannot hold skips it: without the command it would connect directly.
    pub(crate) fn set_proxy_command(&mut self, raw: &str) -> Result<(), SkipReason> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(());
        }
        let command = ProxyCommand::new(cut(raw, MAX_TYPED_BYTES))
            .map_err(|problem| SkipReason::ProxyCommand { problem })?;
        if looks_like_secret(command.as_str()) {
            self.note(Note::MayHoldSecret {
                field: Field::ProxyCommand,
            });
        }
        if let Some(token) = command.unknown_token() {
            self.note(Note::CommandToken {
                token: Label::new(&token),
                problem: TokenProblem::Unknown,
            });
        }
        self.note(Note::ProxyCommandOff);
        if let Settings::Ssh(ssh) = &mut self.settings {
            ssh.proxy_command = Some(command);
        }
        Ok(())
    }

    /// A value checked by the model's `make`, or `None` with a note saying why it was left
    /// out. Empty text is no value, without a note.
    pub(crate) fn typed<T>(
        &mut self,
        field: Field,
        raw: &str,
        make: impl FnOnce(String) -> Result<T, FieldProblem>,
    ) -> Option<T> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        match make(cut(raw, MAX_TYPED_BYTES).to_owned()) {
            Ok(value) => Some(value),
            Err(problem) => {
                self.note(Note::Dropped {
                    field,
                    problem,
                    value: Label::new(raw),
                });
                None
            }
        }
    }

    /// Attaches a found secret. One that the vault cannot keep (empty or too long) is left out
    /// with a note; an empty one is no secret at all. `suggested` is the name the file has for
    /// it, when that is not the connection's.
    pub(crate) fn secret(
        &mut self,
        kind: SecretKind,
        value: Rc<RawSecret>,
        role: CredentialRole,
        suggested: Option<&str>,
    ) {
        if value.as_str().is_empty() {
            return;
        }
        if !value.is_usable() {
            self.credential_not_imported(role, CredentialProblem::Unusable);
            return;
        }
        self.secrets.push(DraftSecret {
            kind,
            value,
            role,
            suggested: suggested.map(|name| raw_name(name).0),
        });
    }

    /// How many bytes it takes: itself, its notes and its text, its secrets apart.
    pub(crate) fn kept_len(&self) -> usize {
        let text = |value: Option<&str>| value.map_or(0, str::len);
        let host = |host: &Host| match host {
            Host::Name(name) => name.len(),
            Host::Ipv4(_) | Host::Ipv6 { .. } => 0,
        };
        let settings = match &self.settings {
            Settings::Ssh(ssh) => {
                let sign_in = match ssh.sign_in.own() {
                    Some(SshSignIn::KeyFile(path)) => path.as_str().len(),
                    Some(SshSignIn::Credential(name)) => name.as_str().len(),
                    Some(SshSignIn::VaultCertificate { role }) => role.as_str().len(),
                    Some(SshSignIn::Agent | SshSignIn::Ask) | None => 0,
                };
                sign_in
                    + text(ssh.proxy_command.as_ref().map(ProxyCommand::as_str))
                    + host_keys_len(&ssh.host_keys)
            }
            Settings::Rdp(rdp) => {
                text(rdp.domain.as_ref().map(|d| d.as_str()))
                    + text(rdp.credential.named().map(CredentialName::as_str))
                    + text(rdp.load_balance_info.as_ref().map(LoadBalanceInfo::as_str))
                    + rdp.gateway.as_ref().map_or(0, |g| host(&g.host))
            }
            Settings::Vnc(vnc) => text(vnc.credential.named().map(CredentialName::as_str)),
        };
        let jump = match &self.jump {
            Some(JumpRef::Name(name)) => name.len(),
            Some(JumpRef::NotFound(label) | JumpRef::NotImported(label)) => label.len(),
            Some(JumpRef::Draft(_)) | None => 0,
        };
        size_of::<Self>()
            + self.label.len()
            + self.fallback_name.len()
            + host(&self.host)
            + text(self.user.as_ref().map(UserName::as_str))
            + text(self.notes_text.as_ref().map(Notes::as_str))
            + settings
            + jump
            + self.notes.kept_len()
    }
}

/// How many bytes of text host-key settings hold.
fn host_keys_len(settings: &HostKeySettings) -> usize {
    let files = |files: &[HostKeyFile]| -> usize { files.iter().map(|f| f.as_str().len()).sum() };
    settings.alias.as_ref().map_or(0, |a| a.as_str().len())
        + settings.user_known_hosts.as_deref().map_or(0, files)
        + settings.global_known_hosts.as_deref().map_or(0, files)
        + files(&settings.revoked)
}

/// What the report says about free text kept as notes.
fn notes_notes(notes: &CleanNotes) -> Vec<Note> {
    let mut said = Vec::new();
    if notes.changed {
        said.push(Note::Dropped {
            field: Field::Notes,
            problem: FieldProblem::ControlCharacter,
            value: Label::new(""),
        });
    }
    if notes.may_hold_secret {
        said.push(Note::MayHoldSecret {
            field: Field::Notes,
        });
    }
    said
}

/// Builds an [`Import`] from what a reader finds.
#[derive(Default)]
pub(crate) struct Builder {
    folders: Vec<ImportedFolder>,
    depth: Vec<usize>,
    taken: HashMap<Option<usize>, NameSet>,
    by_path: HashMap<(Option<usize>, String), usize>,
    drafts: Vec<Draft>,
    secrets: SecretPool,
    /// How many bytes the folders and drafts take ([`MAX_KEPT_BYTES`]).
    kept_bytes: usize,
    skipped: Vec<Skipped>,
    skipped_unlisted: usize,
    /// The keys of the names of connections that were skipped: a jump host of that name is not
    /// another connection of the same name.
    skipped_names: HashSet<String>,
    file_notes: Vec<FileNote>,
    unreadable_lines: usize,
}

impl Builder {
    /// An empty import.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// How many folders and connections there are.
    fn items(&self) -> usize {
        self.folders.len() + self.drafts.len()
    }

    /// Notes something about the whole file, once.
    pub(crate) fn file_note(&mut self, note: FileNote) {
        // One is kept free for the unreadable lines, counted at the end.
        if self.file_notes.len() + 1 < MAX_FILE_NOTES && !self.file_notes.contains(&note) {
            self.file_notes.push(note);
        }
    }

    /// Counts lines of a file that are not settings of its format.
    pub(crate) fn unreadable_lines(&mut self, count: usize) {
        self.unreadable_lines = self.unreadable_lines.saturating_add(count);
    }

    /// Lists an item that is not a connection as skipped (a file, a folder).
    pub(crate) fn skip(&mut self, item: &str, reason: SkipReason) {
        self.list_skipped(Label::new(item), reason);
    }

    /// Lists a connection as skipped, by its name or, without one, by its host, and remembers
    /// the name: who goes through it is not sent through another connection of that name.
    pub(crate) fn skip_connection(&mut self, name: &str, host: &str, reason: SkipReason) {
        let (item, key) = if name.trim().is_empty() {
            (Label::address(host), host)
        } else {
            (Label::new(name), name)
        };
        // A name longer than any that is looked at is no jump host's either ([`JumpRef::named`]);
        // one that is only padded with spaces is.
        let (key, whole) = raw_name(key);
        if whole && !key.trim().is_empty() {
            self.skipped_names.insert(name_key(key.trim()));
        }
        self.list_skipped(item, reason);
    }

    fn list_skipped(&mut self, item: Label, reason: SkipReason) {
        push_skipped(
            &mut self.skipped,
            &mut self.skipped_unlisted,
            Skipped { item, reason },
        );
    }

    /// Takes `bytes` from what the import may hold.
    fn keep(&mut self, bytes: usize) -> Result<(), SkipReason> {
        let kept = self.kept_bytes.saturating_add(bytes);
        if kept > MAX_KEPT_BYTES {
            return Err(SkipReason::TooMuchText);
        }
        self.kept_bytes = kept;
        Ok(())
    }

    /// A new folder in `parent`, named uniquely there (a tree format: two folders of one name
    /// stay two folders).
    pub(crate) fn new_folder(
        &mut self,
        parent: Option<usize>,
        name: &str,
        notes: &CleanNotes,
    ) -> Result<usize, SkipReason> {
        let depth = match parent {
            Some(parent) => self.depth.get(parent).copied().unwrap_or(0) + 1,
            None => 1,
        };
        if depth > MAX_FOLDER_DEPTH {
            return Err(SkipReason::TooDeep);
        }
        if self.items() >= MAX_ITEMS {
            return Err(SkipReason::TooMany);
        }
        let (raw, _) = raw_name(name);
        let (name, name_notes) = clean_name(&raw, "");
        let text = notes.notes.as_ref().map_or(0, |n| n.as_str().len());
        self.keep(size_of::<ImportedFolder>() + name.as_str().len() + text)?;
        let taken = self.taken.entry(parent).or_default();
        let Some((name, renamed)) = unique_name(&name, taken) else {
            return Err(SkipReason::TooMany);
        };
        let mut said = NoteList::default();
        for note in name_notes {
            said.push(note);
        }
        if renamed {
            said.push(Note::Renamed {
                from: Label::new(&raw),
                reason: RenameReason::Taken,
            });
        }
        for note in notes_notes(notes) {
            said.push(note);
        }
        let mut folder = Folder::new(name);
        folder.notes.clone_from(&notes.notes);
        let at = self.folders.len();
        self.folders.push(ImportedFolder {
            folder,
            parent,
            notes: said.into_notes(),
        });
        self.depth.push(depth);
        Ok(at)
    }

    /// The folder at a path of names, made where missing (a path format: the same path is the
    /// same folder, by the name rule). An empty path is the top.
    pub(crate) fn folder_path<'p>(
        &mut self,
        path: impl IntoIterator<Item = &'p str>,
    ) -> Result<Option<usize>, SkipReason> {
        let mut parent = None;
        for segment in path {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let (name, _) = clean_name(&raw_name(segment).0, "");
            let key = (parent, name_key(name.as_str()));
            parent = Some(match self.by_path.get(&key) {
                Some(&at) => at,
                None => {
                    let at = self.new_folder(parent, segment, &CleanNotes::default())?;
                    self.by_path.insert(key, at);
                    at
                }
            });
        }
        Ok(parent)
    }

    /// Sets the notes of a folder already made; the first one that has any is kept, as a folder
    /// named twice in a file is one folder.
    pub(crate) fn set_folder_notes(&mut self, at: usize, notes: &CleanNotes) {
        let text = notes.notes.as_ref().map_or(0, |n| n.as_str().len());
        if text == 0
            || self
                .folders
                .get(at)
                .is_none_or(|folder| folder.folder.notes.is_some())
            || self.keep(text).is_err()
        {
            return;
        }
        if let Some(folder) = self.folders.get_mut(at) {
            folder.folder.notes.clone_from(&notes.notes);
            for note in notes_notes(notes) {
                crate::note_list::add_note(&mut folder.notes, note);
            }
        }
    }

    /// Starts a connection: `name` as the file names it, `raw_host` its host. A host Asya
    /// Connect refuses skips it.
    pub(crate) fn draft(
        &self,
        protocol: Protocol,
        folder: Option<usize>,
        name: &str,
        raw_host: &str,
    ) -> Result<Draft, SkipReason> {
        let host_text = raw_host.trim();
        if host_text.is_empty() {
            return Err(SkipReason::NoHost);
        }
        let host = Host::parse(host_text).map_err(|problem| SkipReason::Host {
            problem,
            value: Label::address(host_text),
        })?;
        let (label, whole_label) = if name.trim().is_empty() {
            (host_text.to_owned(), true)
        } else {
            raw_name(name)
        };
        Ok(Draft {
            id: ConnectionId::generate(),
            label,
            whole_label,
            fallback_name: host_text.to_owned(),
            folder,
            host,
            port: None,
            user: None,
            notes_text: None,
            settings: protocol.default_settings(),
            notes: NoteList::default(),
            secrets: Vec::new(),
            credentials: Vec::new(),
            jump: None,
            route_may_be_missing: false,
        })
    }

    /// Adds a connection; its index for [`JumpRef::Draft`], or `None` when the import is full
    /// (it is then listed as skipped). Its secrets go into the pool, and the report says which
    /// powers and credentials the file gave it.
    pub(crate) fn add(&mut self, mut draft: Draft) -> Option<usize> {
        if self.items() >= MAX_ITEMS {
            self.skip_connection(&draft.label, "", SkipReason::TooMany);
            return None;
        }
        for power in approval::settings_powers(&draft.settings) {
            // These two have notes that say more.
            if !matches!(
                power,
                ImportedPower::ProxyCommand | ImportedPower::ShareFolder
            ) {
                draft.note(Note::PowerOn(power));
            }
        }
        for (role, name) in approval::credentials(&draft.settings) {
            draft.note(Note::NamesCredential { role, name });
        }
        for secret in std::mem::take(&mut draft.secrets) {
            let role = secret.role;
            if draft.credentials.iter().any(|known| known.role == role) {
                continue;
            }
            match self
                .secrets
                .add(secret.kind, &secret.value, secret.suggested.as_deref())
            {
                Ok(secret) => draft.credentials.push(CredentialUse { secret, role }),
                Err(problem) => draft.credential_not_imported(role, problem),
            }
        }
        if let Err(reason) = self.keep(draft.kept_len()) {
            self.skip_connection(&draft.label, "", reason);
            return None;
        }
        self.drafts.push(draft);
        Some(self.drafts.len() - 1)
    }

    /// A draft already added.
    pub(crate) fn draft_mut(&mut self, at: usize) -> Option<&mut Draft> {
        self.drafts.get_mut(at)
    }

    /// Resolves the jump hosts, names the connections, gathers the secrets and makes the
    /// [`Import`].
    pub(crate) fn finish(mut self) -> Import {
        let dropped = self.check_jumps();
        if self.unreadable_lines > 0 {
            self.file_notes.push(FileNote::UnreadableLines {
                count: self.unreadable_lines,
            });
        }
        let mut import = Import {
            folders: self.folders,
            connections: Vec::with_capacity(self.drafts.len()),
            secrets: Vec::new(),
            skipped: self.skipped,
            skipped_unlisted: self.skipped_unlisted,
            file_notes: self.file_notes,
        };
        let ids: Vec<ConnectionId> = self.drafts.iter().map(|d| d.id).collect();
        let missing_routes = missing_routes(&self.drafts);
        let mut secrets = Secrets {
            pool: self.secrets.into_secrets(),
            placed: HashMap::new(),
            names: NameSet::new(),
        };
        for ((mut draft, dropped), route_may_be_missing) in
            self.drafts.into_iter().zip(dropped).zip(missing_routes)
        {
            let (name, name_notes) = clean_name(&draft.label, &draft.fallback_name);
            let taken = self.taken.entry(draft.folder).or_default();
            let placed = match dropped {
                Some(reason) => Err(reason),
                None => unique_name(&name, taken).ok_or(SkipReason::TooMany),
            };
            let (name, renamed) = match placed {
                Ok(placed) => placed,
                Err(reason) => {
                    push_skipped(
                        &mut import.skipped,
                        &mut import.skipped_unlisted,
                        Skipped {
                            item: draft.label(),
                            reason,
                        },
                    );
                    continue;
                }
            };
            for note in name_notes {
                draft.note(note);
            }
            if renamed {
                draft.note(Note::Renamed {
                    from: draft.label(),
                    reason: RenameReason::Taken,
                });
            }
            let jump = match &draft.jump {
                Some(JumpRef::Draft(target)) => ids.get(*target).copied(),
                _ => None,
            };
            let credentials = draft
                .credentials
                .iter()
                .filter_map(|found| {
                    secrets
                        .place(&mut import.secrets, found.secret, &name)
                        .map(|secret| CredentialUse {
                            secret,
                            role: found.role,
                        })
                })
                .collect();
            import.connections.push(ImportedConnection::new(
                Connection {
                    id: draft.id,
                    name,
                    host: draft.host,
                    port: draft.port,
                    // What the file does not say is left to the folder it goes into.
                    user: OrFolder::from_option(draft.user),
                    jump: OrFolder::from_option(jump),
                    notes: draft.notes_text,
                    settings: draft.settings,
                },
                draft.folder,
                credentials,
                draft.notes.into_notes(),
                route_may_be_missing,
            ));
        }
        import
    }

    /// Resolves each draft's jump host and finds the drafts that cannot be imported because of
    /// it, by index: a jump host missing or named twice (also by a connection that was skipped),
    /// not SSH, not imported itself, or a chain that loops or is too long.
    fn check_jumps(&mut self) -> Vec<Option<SkipReason>> {
        let count = self.drafts.len();
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (at, draft) in self.drafts.iter().enumerate() {
            if draft.whole_label {
                by_name
                    .entry(name_key(draft.label.trim()))
                    .or_default()
                    .push(at);
            }
        }
        let mut dropped: Vec<Option<SkipReason>> = vec![None; count];
        for (at, draft) in self.drafts.iter_mut().enumerate() {
            let result = match &draft.jump {
                None | Some(JumpRef::Draft(_)) => continue,
                Some(JumpRef::NotFound(jump)) => {
                    Err(SkipReason::JumpNotFound { jump: jump.clone() })
                }
                Some(JumpRef::NotImported(jump)) => {
                    Err(SkipReason::JumpNotImported { jump: jump.clone() })
                }
                Some(JumpRef::Name(name)) => {
                    let key = name_key(name.trim());
                    let skipped = self.skipped_names.contains(&key);
                    let found = by_name.get(&key).map_or(&[][..], Vec::as_slice);
                    let jump = || Label::jump(name);
                    match (found, skipped) {
                        ([one], false) if *one != at => Ok(*one),
                        ([], true) => Err(SkipReason::JumpNotImported { jump: jump() }),
                        ([] | [_], false) => Err(SkipReason::JumpNotFound { jump: jump() }),
                        // Another one of that name was skipped: which was meant cannot be told.
                        _ => Err(SkipReason::JumpAmbiguous { jump: jump() }),
                    }
                }
            };
            draft.jump = match result {
                Ok(one) => Some(JumpRef::Draft(one)),
                Err(reason) => {
                    dropped[at] = Some(reason);
                    None
                }
            };
        }
        let target = |draft: &Draft| match draft.jump {
            Some(JumpRef::Draft(t)) => Some(t),
            _ => None,
        };
        for (at, draft) in self.drafts.iter().enumerate() {
            if let Some(t) = target(draft)
                && let Some(jump) = self.drafts.get(t)
                && jump.protocol() != Protocol::Ssh
            {
                dropped[at] = Some(SkipReason::JumpNotSsh { jump: jump.label() });
            }
        }
        for (at, draft) in self.drafts.iter().enumerate() {
            if dropped[at].is_some() {
                continue;
            }
            let mut seen = vec![at];
            let mut next = target(draft);
            while let Some(t) = next {
                if seen.contains(&t) || seen.len() > MAX_JUMP_HOPS {
                    dropped[at] = Some(SkipReason::JumpChain);
                    break;
                }
                seen.push(t);
                next = self.drafts.get(t).and_then(target);
            }
        }
        // A connection whose jump host is not imported is not imported either; repeat until
        // nothing changes (each round drops at least one, so this ends).
        loop {
            let mut changed = false;
            for at in 0..count {
                if dropped[at].is_some() {
                    continue;
                }
                let Some(t) = self.drafts.get(at).and_then(target) else {
                    continue;
                };
                if dropped.get(t).is_some_and(Option::is_some) {
                    let jump = self
                        .drafts
                        .get(t)
                        .map(Draft::label)
                        .unwrap_or_else(|| Label::new(""));
                    dropped[at] = Some(SkipReason::JumpNotImported { jump });
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        dropped
    }
}

/// For each draft, whether a part of its way may be missing: its own, or that of a jump host it
/// goes through, which is taken along without being ticked.
fn missing_routes(drafts: &[Draft]) -> Vec<bool> {
    let jump_of = |draft: &Draft| match &draft.jump {
        Some(JumpRef::Draft(target)) => drafts.get(*target),
        _ => None,
    };
    drafts
        .iter()
        .map(|draft| {
            // The bound ends a loop of jump hosts; none of them is imported.
            std::iter::successors(Some(draft), |draft| jump_of(draft))
                .take(MAX_JUMP_HOPS + 1)
                .any(|draft| draft.route_may_be_missing)
        })
        .collect()
}

/// The pool's secrets on their way into the import: each is placed when the first connection that
/// is imported uses it, and the ones none uses are left behind and wiped.
struct Secrets {
    pool: Vec<Option<crate::secret::Pooled>>,
    /// Where each was placed, by its index in the pool.
    placed: HashMap<usize, usize>,
    names: NameSet,
}

impl Secrets {
    /// The index in `secrets` of the pool's secret `at`, which `connection` uses.
    fn place(
        &mut self,
        secrets: &mut Vec<FoundSecret>,
        at: usize,
        connection: &Name,
    ) -> Option<usize> {
        if let Some(&placed) = self.placed.get(&at) {
            return Some(placed);
        }
        let secret = self.pool.get_mut(at)?.take()?;
        let base = secret.suggested.as_deref().unwrap_or(connection.as_str());
        let (base, _) = clean_name(base, connection.as_str());
        let suggested = unique_name(&base, &mut self.names)
            .map(|(name, _)| name)
            .unwrap_or(base);
        // A credential name has exactly a name's rule (one line, 1 to 128 characters, no
        // surrounding spaces, the same characters refused), so every name is one.
        let suggested_name = CredentialName::new(suggested.as_str())
            .unwrap_or_else(|_| unreachable!("a name is a valid credential name (same rule)"));
        secrets.push(FoundSecret {
            kind: secret.kind,
            value: secret.value,
            suggested_name,
        });
        self.placed.insert(at, secrets.len() - 1);
        Some(secrets.len() - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(builder: &Builder, name: &str) -> Draft {
        builder
            .draft(Protocol::Ssh, None, name, "192.0.2.1")
            .unwrap()
    }

    #[test]
    fn a_gateway_that_cannot_be_read_is_an_error() {
        let read = gateway("gw.example.com:8443").unwrap();
        assert_eq!(read.port, Some(Port::new(8443).unwrap()));
        assert_eq!(gateway("gw.example.com:443").unwrap().port, None);
        assert_eq!(
            gateway("[2001:db8::1]:444").unwrap().host,
            Host::parse("2001:db8::1").unwrap()
        );
        for empty in ["", "  ", ":443"] {
            assert_eq!(gateway(empty), Err(SkipReason::GatewayMissing));
        }
        for bad in [
            "gw_.example.com:x",
            "gw.example.com:0",
            "-gw.example.com",
            "[2001:db8::1]444",
        ] {
            assert!(
                matches!(gateway(bad), Err(SkipReason::Gateway { .. })),
                "{bad}"
            );
        }
        let Err(SkipReason::Gateway { value, .. }) = gateway("alice:hunter2@gw example") else {
            panic!("refused");
        };
        assert_eq!(value.as_str(), "gw example");
    }

    #[test]
    fn a_name_far_too_long_is_cut_and_finds_nothing() {
        let long = "x".repeat(crate::limits::MAX_VALUE_BYTES);
        let mut builder = Builder::new();
        let jump = connection(&builder, &long);
        assert_eq!(jump.raw_name().len(), MAX_RAW_NAME_CHARS);
        builder.add(jump);
        for name in [&long[..], &long[..MAX_RAW_NAME_CHARS]] {
            let mut web = connection(&builder, "web");
            web.jump = Some(JumpRef::named(name));
            builder.add(web);
        }
        let import = builder.finish();
        assert_eq!(import.connections.len(), 1);
        assert_eq!(import.skipped.len(), 2);
        for skipped in &import.skipped {
            assert!(matches!(skipped.reason, SkipReason::JumpNotFound { .. }));
        }
    }

    #[test]
    fn the_text_of_an_import_is_bounded() {
        let mut builder = Builder::new();
        let small = connection(&builder, "small");
        builder.kept_bytes = MAX_KEPT_BYTES - small.kept_len() - 100;
        let mut big = connection(&builder, "big");
        big.set_notes(&CleanNotes::new(&"x".repeat(200)));
        assert_eq!(builder.add(big), None);
        assert_eq!(builder.add(small), Some(0));
        let import = builder.finish();
        assert_eq!(import.skipped[0].reason, SkipReason::TooMuchText);
        assert_eq!(import.connections.len(), 1);
    }

    #[test]
    fn what_has_no_text_takes_room_too() {
        let mut builder = Builder::new();
        let mut draft = connection(&builder, "x");
        let empty = draft.kept_len();
        assert!(empty > size_of::<Draft>());
        for field in [Field::Notes, Field::ProxyCommand] {
            draft.note(Note::MayHoldSecret { field });
        }
        assert!(draft.kept_len() >= empty + 2 * size_of::<Note>());
        let kept = draft.kept_len();
        builder.add(draft);
        assert!(builder.kept_bytes >= kept);
        let before = builder.kept_bytes;
        builder
            .new_folder(None, "f", &CleanNotes::default())
            .unwrap();
        assert!(builder.kept_bytes > before + size_of::<ImportedFolder>());
    }

    #[test]
    fn a_skipped_jump_host_is_known_by_a_padded_name_too() {
        // Two connections of one name, one of them skipped: which was meant cannot be told,
        // however many spaces are around the skipped one's.
        let mut builder = Builder::new();
        let padded = format!("{}bastion", " ".repeat(2 * MAX_RAW_NAME_BYTES));
        builder.skip_connection(&padded, "", SkipReason::NoHost);
        builder.add(connection(&builder, "bastion"));
        for name in ["bastion", &padded] {
            let mut web = connection(&builder, "web");
            web.jump = Some(JumpRef::named(name));
            builder.add(web);
        }
        let import = builder.finish();
        assert_eq!(import.connections.len(), 1);
        assert_eq!(import.skipped.len(), 3);
        for skipped in &import.skipped[1..] {
            assert!(matches!(skipped.reason, SkipReason::JumpAmbiguous { .. }));
        }
    }

    #[test]
    fn a_long_list_of_notes_is_counted_not_made() {
        let builder = Builder::new();
        let mut draft = connection(&builder, "x");
        let made = std::cell::Cell::new(0);
        let items: Vec<usize> = (0..100_000).collect();
        draft.note_all(Weight::Rest, &items, |n| {
            made.set(made.get() + 1);
            Note::Repeated {
                setting: Label::new(&n.to_string()),
            }
        });
        assert_eq!(made.get(), crate::limits::MAX_NOTES_PER_ITEM);
        let notes = draft.notes.into_notes();
        let counted: usize = notes
            .iter()
            .map(|n| match n {
                Note::More { count } => *count,
                _ => 1,
            })
            .sum();
        assert_eq!(counted, items.len());
    }
}
