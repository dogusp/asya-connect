//! The whole of `settings.toml`: its sections, reading them, and writing what is different
//! (`docs/SETTINGS-FORMAT.md`).
//!
//! Reading never fails for one value: what cannot be used is a [`Problem`] and its default holds.
//! Writing touches only the keys whose value is different, and a value that is its default has no key,
//! so that a comment, an unknown key and another program's change stay where they are.

use std::collections::BTreeMap;

use asya_connect_model::{
    CredentialName, SourceId, UserName, VaultAddress, VaultMount, VaultNamespace, VaultRole,
    sanitize_line,
};
use toml_edit::{Document, DocumentMut, Item, Table, TableLike, Value};

use crate::error::{Problem, ProblemKind, SettingsError, Unusable};
use crate::keys::ReleaseKey;
use crate::places::{
    CredentialPlace, SourceEntry, missing, read_credentials, read_sources, write_credentials,
    write_sources,
};
use crate::values::{
    Bell, CertificateLife, ConnectTimeout, Contrast, CursorShape, DownloadFolder, FontSize,
    LockAfter, Movement, NameClash, Picture, SchemeName, Scrollback, ServerCertificate, Setting,
    Theme, UiSize, VaultSignIn,
};

/// The format this version reads and writes. It changes only when a key that is there gets another
/// meaning; a new key does not need it.
pub const FORMAT: i64 = 1;
/// The largest settings file, in bytes.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// The longest parser message kept, in characters.
const MAX_MESSAGE_CHARS: usize = 200;

/// A table of the file with one key per field, named as the field.
macro_rules! sections {
    ($(
        $(#[$doc:meta])*
        $name:ident in $table:literal {
            $($(#[$field_doc:meta])* $field:ident: $type:ty = $default:expr,)*
        }
    )*) => {$(
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $($(#[$field_doc])* pub $field: $type,)*
        }

        impl Default for $name {
            fn default() -> Self {
                Self { $($field: $default,)* }
            }
        }

        impl $name {
            fn read(reader: &mut Reader<'_>) -> Self {
                let mut section = Self::default();
                if let Some(table) = reader.table($table) {
                    $(if let Some(item) = table.get(stringify!($field)) {
                        let name = concat!($table, ".", stringify!($field));
                        if let Some(value) =
                            reader.read::<$type>(name, item).or_else(<$type as Setting>::unreadable)
                        {
                            section.$field = value;
                        }
                    })*
                }
                section
            }

            /// Adds what is different from `was`.
            fn edits(&self, was: &Self, edits: &mut Vec<Edit>) -> Result<(), SettingsError> {
                let default = Self::default();
                $(if self.$field != was.$field {
                    let key = stringify!($field);
                    let value = if self.$field == default.$field {
                        None
                    } else {
                        Some(self.$field.write().ok_or(SettingsError::NotWritable {
                            table: $table,
                            key,
                        })?)
                    };
                    edits.push(Edit { table: $table, key, value });
                })*
                Ok(())
            }
        }
    )*};
}

/// One key to set, or to take out.
struct Edit {
    table: &'static str,
    key: &'static str,
    value: Option<Value>,
}

sections! {
    /// How every connection connects, and remote screens (Settings, "Sessions").
    Sessions in "sessions" {
        /// How long to wait for an answer: for the name, the connection and each step after.
        connect_timeout: ConnectTimeout = ConnectTimeout::default(),
        /// Whether a connection that was lost is made again, five times at most.
        reconnect: bool = true,
        /// Whether tabs whose way goes over the same jump hosts share the connections to them. A
        /// change counts for connections made after it.
        share_jump_hosts: bool = true,
        /// Whether to ask before a window with open sessions closes.
        ask_before_closing: bool = true,
        /// How good the picture of remote screens is, where a connection has no choice of its own.
        picture: Picture = Picture::default(),
        /// Whether Alt+Tab and the system's other shortcuts go to a remote screen that has the
        /// keyboard.
        send_system_shortcuts: bool = true,
        /// Whether the bar is shown for two seconds when a remote screen fills the screen.
        full_screen_bar: bool = true,
    }

    /// Downloads and the Files pane (Settings, "Sessions").
    Files in "files" {
        /// Where downloads go.
        downloads: DownloadFolder = DownloadFolder::default(),
        /// Whether names that start with a dot are shown.
        show_hidden: bool = false,
        /// What a download does when its name is taken.
        name_clash: NameClash = NameClash::default(),
    }

    /// The terminal, where a connection has no choice of its own (Settings, "Terminal").
    Terminal in "terminal" {
        /// The size of the text.
        font_size: FontSize = FontSize::default(),
        /// The colours in a light window.
        light_colors: SchemeName = SchemeName::light(),
        /// The colours in a dark window.
        dark_colors: SchemeName = SchemeName::dark(),
        /// The cursor's shape.
        cursor: CursorShape = CursorShape::default(),
        /// Whether the cursor blinks.
        cursor_blink: bool = false,
        /// The lines kept above the screen.
        scrollback: Scrollback = Scrollback::default(),
        /// What the bell does.
        bell: Bell = Bell::default(),
        /// Whether selecting copies.
        copy_on_select: bool = false,
    }

    /// How the window looks (Settings, "Appearance").
    Appearance in "appearance" {
        /// Light or dark.
        theme: Theme = Theme::default(),
        /// How strong text and edges are.
        contrast: Contrast = Contrast::default(),
        /// The size of everything but the terminal's text.
        size: UiSize = UiSize::default(),
        /// How much moves.
        movement: Movement = Movement::default(),
        /// Whether the protocol stands before each name in the list.
        show_protocol: bool = true,
    }

    /// Keys (Settings, "Keyboard").
    Keyboard in "keyboard" {
        /// The key that lets go of the keyboard in a remote screen.
        release_key: ReleaseKey = ReleaseKey::default(),
        /// macOS: whether ⌘C, V, X, A and Z act as Ctrl in a remote screen.
        command_as_ctrl: bool = true,
        /// macOS: whether ⌥ is Alt in a terminal, in place of typing its characters.
        option_is_alt: bool = false,
    }

    /// When the vault locks (Settings, "Security"). What was allowed is not here but in local state.
    Security in "security" {
        /// After how long without use.
        lock_after: LockAfter = LockAfter::default(),
        /// Whether also when the screen locks or the computer sleeps.
        lock_with_screen: bool = true,
    }

    /// The HashiCorp Vault or OpenBao server. Each text is checked again by its client when it is used;
    /// an address with `http://` is good for this computer alone.
    HashiCorpVault in "hashicorp_vault" {
        /// Its address; `None` when there is none.
        address: Option<VaultAddress> = None,
        /// The namespace there.
        namespace: Option<VaultNamespace> = None,
        /// Who vouches for its certificate.
        server_certificate: ServerCertificate = ServerCertificate::default(),
        /// How the user signs in. The password or token has no key: it is asked for.
        sign_in: VaultSignIn = VaultSignIn::default(),
        /// Where that way is mounted there; `None` for its usual place.
        sign_in_mount: Option<VaultMount> = None,
        /// The role of an OIDC sign-in; `None` for the server's own.
        oidc_role: Option<VaultRole> = None,
        /// The user name of an LDAP or user name sign-in.
        user: Option<UserName> = None,
        /// The mount of the secrets; `None` for `kv`.
        kv_mount: Option<VaultMount> = None,
        /// The mount that signs SSH certificates; `None` for `ssh-client-signer`.
        ssh_mount: Option<VaultMount> = None,
        /// The role a new connection is offered for its certificate.
        ssh_role: Option<VaultRole> = None,
        /// How long a certificate is asked to live.
        certificate_minutes: CertificateLife = CertificateLife::default(),
    }

    /// The list of connections (Settings, "Connections").
    Connections in "connections" {
        /// The source new connections go into; `None`, or one that is not there, for the first.
        new_in: Option<SourceId> = None,
    }
}

impl HashiCorpVault {
    /// The mount of the secrets when none is set.
    pub const KV_MOUNT: &'static str = "kv";
    /// The mount that signs when none is set.
    pub const SSH_MOUNT: &'static str = "ssh-client-signer";

    /// The mount of the secrets.
    pub fn kv_mount(&self) -> &str {
        self.kv_mount
            .as_ref()
            .map_or(Self::KV_MOUNT, VaultMount::as_str)
    }

    /// The mount that signs SSH certificates.
    pub fn ssh_mount(&self) -> &str {
        self.ssh_mount
            .as_ref()
            .map_or(Self::SSH_MOUNT, VaultMount::as_str)
    }
}

/// Everything the user prefers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// How every connection connects, and remote screens.
    pub sessions: Sessions,
    /// Downloads and the Files pane.
    pub files: Files,
    /// The terminal.
    pub terminal: Terminal,
    /// How the window looks.
    pub appearance: Appearance,
    /// Keys.
    pub keyboard: Keyboard,
    /// When the vault locks.
    pub security: Security,
    /// The HashiCorp Vault or OpenBao server.
    pub hashicorp_vault: HashiCorpVault,
    /// The list of connections.
    pub connections: Connections,
    /// The sources, each id once. Changing their order changes nothing in the file.
    pub sources: Vec<SourceEntry>,
    /// Where the names of credentials lead that are not simply in the own vault.
    pub credentials: BTreeMap<CredentialName, CredentialPlace>,
}

impl Settings {
    /// The source new connections go into.
    pub fn source_for_new(&self) -> Option<&SourceEntry> {
        let chosen = self.connections.new_in;
        self.sources
            .iter()
            .find(|source| Some(source.id) == chosen)
            .or_else(|| self.sources.first())
    }

    /// The same without what was in a file and could not be read, which cannot be written either. A
    /// Vault server whose certificate setting is such goes with it: it is set up again rather than
    /// believed by another authority.
    pub(crate) fn writable(&self) -> Self {
        let mut settings = self.clone();
        settings
            .credentials
            .retain(|_, place| *place != CredentialPlace::NotUnderstood);
        if settings.hashicorp_vault.server_certificate == ServerCertificate::NotUnderstood {
            settings.hashicorp_vault.server_certificate = ServerCertificate::default();
            settings.hashicorp_vault.address = None;
        }
        settings
    }

    fn edits(&self, was: &Self) -> Result<Vec<Edit>, SettingsError> {
        let mut edits = Vec::new();
        self.sessions.edits(&was.sessions, &mut edits)?;
        self.files.edits(&was.files, &mut edits)?;
        self.terminal.edits(&was.terminal, &mut edits)?;
        self.appearance.edits(&was.appearance, &mut edits)?;
        self.keyboard.edits(&was.keyboard, &mut edits)?;
        self.security.edits(&was.security, &mut edits)?;
        self.hashicorp_vault
            .edits(&was.hashicorp_vault, &mut edits)?;
        self.connections.edits(&was.connections, &mut edits)?;
        Ok(edits)
    }
}

/// Reads the file's bytes; none at all are the defaults.
pub(crate) fn parse(bytes: &[u8]) -> Result<(Settings, Vec<Problem>), Unusable> {
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_FILE_BYTES) {
        return Err(Unusable::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Unusable::NotText)?;
    let document = Document::parse(text).map_err(|error| Unusable::Syntax {
        line: error.span().map_or(1, |span| line_of(text, span.start)),
        message: sanitize_line(
            &error
                .message()
                .trim()
                .chars()
                .take(MAX_MESSAGE_CHARS)
                .collect::<String>(),
        ),
    })?;
    // Without one it is a file somebody wrote by hand, for the first format.
    match document.get("format").map(Item::as_integer) {
        None | Some(Some(FORMAT)) => {}
        Some(Some(newer)) if newer > FORMAT => return Err(Unusable::Newer),
        Some(_) => return Err(Unusable::Format),
    }
    let mut reader = Reader {
        text,
        root: document.as_table(),
        problems: Vec::new(),
    };
    let settings = Settings {
        sessions: Sessions::read(&mut reader),
        files: Files::read(&mut reader),
        terminal: Terminal::read(&mut reader),
        appearance: Appearance::read(&mut reader),
        keyboard: Keyboard::read(&mut reader),
        security: Security::read(&mut reader),
        hashicorp_vault: HashiCorpVault::read(&mut reader),
        connections: Connections::read(&mut reader),
        sources: read_sources(&mut reader),
        credentials: read_credentials(&mut reader),
    };
    Ok((settings, reader.problems))
}

/// The file's text with `now` in place of `was`, which is what `text` says. `None` when nothing is
/// different.
pub(crate) fn render(
    text: &str,
    was: &Settings,
    now: &Settings,
) -> Result<Option<String>, SettingsError> {
    if now == was {
        return Ok(None);
    }
    let edits = now.edits(was)?;
    let mut document: DocumentMut = Document::parse(text)
        .map_err(|_| SettingsError::Unusable(Unusable::NotText))?
        .into_mut();
    let root = document.as_table_mut();
    if !root.contains_key("format") {
        root.insert("format", toml_edit::value(FORMAT));
    }
    for Edit { table, key, value } in edits {
        // Nothing to take out of a table that is not there.
        if value.is_some() || root.contains_key(table) {
            let table = table_mut(root, table);
            set(table, key, value);
        }
    }
    write_sources(&mut document, &now.sources, &was.sources)?;
    write_credentials(&mut document, &now.credentials, &was.credentials)?;
    Ok(Some(document.to_string()))
}

/// What is read, and what was wrong with it.
pub(crate) struct Reader<'a> {
    text: &'a str,
    root: &'a Table,
    problems: Vec<Problem>,
}

impl<'a> Reader<'a> {
    pub(crate) fn root(&self) -> &'a Table {
        self.root
    }

    /// The table `name`, if there is one.
    pub(crate) fn table(&mut self, name: &str) -> Option<&'a dyn TableLike> {
        let item = self.root.get(name)?;
        let table = item.as_table_like();
        if table.is_none() {
            let expected = "a table";
            self.problem(name.to_owned(), item, ProblemKind::WrongType { expected });
        }
        table
    }

    /// Reads `item`; notes the problem if it cannot be.
    pub(crate) fn read<T: Setting>(&mut self, name: &str, item: &Item) -> Option<T> {
        T::read(item)
            .map_err(|kind| self.problem(name.to_owned(), item, kind))
            .ok()
    }

    /// The item `key` of `table`, which is called `name` and is `whole`; notes that it is missing.
    pub(crate) fn required<'t>(
        &mut self,
        name: &str,
        whole: &Item,
        table: &'t dyn TableLike,
        key: &'static str,
    ) -> Option<&'t Item> {
        let found = table.get(key);
        if found.is_none() {
            let line = self.line(whole);
            self.problems.push(missing(name, line, key));
        }
        found
    }

    pub(crate) fn problem(&mut self, key: String, item: &Item, kind: ProblemKind) {
        let line = self.line(item);
        self.problems.push(Problem { key, line, kind });
    }

    fn line(&self, item: &Item) -> Option<usize> {
        item.span().map(|span| line_of(self.text, span.start))
    }
}

/// The line, from 1, that the byte at `offset` is on.
fn line_of(text: &str, offset: usize) -> usize {
    let before = text.as_bytes().iter().take(offset);
    before.filter(|byte| **byte == b'\n').count() + 1
}

/// Sets `key`, keeping the comment beside it; `None` takes it out.
pub(crate) fn set(table: &mut Table, key: &str, value: Option<Value>) {
    let Some(mut value) = value else {
        table.remove(key);
        return;
    };
    match table.get_mut(key) {
        Some(item) => {
            if let Some(old) = item.as_value() {
                *value.decor_mut() = old.decor().clone();
            }
            *item = Item::Value(value);
        }
        None => {
            table.insert(key, Item::Value(value));
        }
    }
}

/// The table under `key`. An inline one is written out, and what is no table is replaced: it was told
/// as a problem, and the user is setting something in its place.
#[allow(
    clippy::expect_used,
    reason = "the item is a table: it was set to one just before"
)]
pub(crate) fn table_mut<'a>(parent: &'a mut Table, key: &str) -> &'a mut Table {
    let item = parent.entry(key).or_insert(Item::None);
    let table = std::mem::take(item)
        .into_table()
        .unwrap_or_else(|_| Table::new());
    *item = Item::Table(table);
    item.as_table_mut()
        .expect("the item was just set to a table")
}

#[cfg(test)]
#[path = "format/tests.rs"]
mod tests;
