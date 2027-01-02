//! The whole of `settings.toml`: its sections, reading them, and writing what is different
//! (`docs/SETTINGS-FORMAT.md`).
//!
//! Reading never fails for one value: what cannot be used is a [`Problem`] and its default holds.
//! Writing touches only the keys whose value is different and those the user touched, and a value that
//! is its default has no key, so that a comment, an unknown key and another program's change stay where they are.

use std::collections::BTreeMap;

use asya_connect_model::{
    CredentialName, SourceId, UserName, VaultAddress, VaultMount, VaultNamespace, VaultRole,
    sanitize_line,
};
use toml_edit::{Document, DocumentMut, Item, Table, TableLike, Value};

use crate::error::{Problem, ProblemKind, ServerNotUnderstood, SettingsError, Unusable};
use crate::keys::ReleaseKey;
use crate::places::{
    CredentialPlace, SourceEntry, read_credentials, read_sources, write_credentials, write_sources,
};
use crate::values::{
    Bell, CertificateLife, Choice, ConnectTimeout, Contrast, CursorShape, DownloadFolder, FontSize,
    FullPath, LockAfter, Movement, NameClash, Picture, SchemeName, Scrollback, ServerCertificate,
    Setting, Theme, UiSize, VaultSignIn,
};

/// The format this version reads and writes. It changes only when a key that is there gets another
/// meaning; a new key does not need it.
pub const FORMAT: i64 = 1;
/// The largest settings file, in bytes.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// The most problems told of one file. Who has more mends these first.
pub const MAX_PROBLEMS: usize = 64;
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

            /// Adds what is different from `was`, and what was `touched`.
            fn edits(
                &self,
                was: &Self,
                touched: &[&str],
                edits: &mut Vec<Edit>,
            ) -> Result<(), SettingsError> {
                let default = Self::default();
                $(if self.$field != was.$field
                    || touched.contains(&concat!($table, ".", stringify!($field)))
                {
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

    /// When the vault locks (Settings, "Security"). The two values here that make something less careful
    /// (the specification says why they may); what was allowed is not here but in local state.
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
        namespace: Choice<VaultNamespace> = Choice::Default,
        /// Who vouches for its certificate.
        server_certificate: ServerCertificate = ServerCertificate::default(),
        /// How the user signs in. The password or token has no key: it is asked for.
        sign_in: VaultSignIn = VaultSignIn::default(),
        /// Where that way is mounted there; its usual place when nothing is set.
        sign_in_mount: Choice<VaultMount> = Choice::Default,
        /// The role of an OIDC sign-in; `None` for the server's own.
        oidc_role: Option<VaultRole> = None,
        /// The user name of an LDAP or user name sign-in.
        user: Option<UserName> = None,
        /// The mount of the secrets; `kv` when nothing is set.
        kv_mount: Choice<VaultMount> = Choice::Default,
        /// The mount that signs SSH certificates; `ssh-client-signer` when nothing is set.
        ssh_mount: Choice<VaultMount> = Choice::Default,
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

    /// The server, as the user is asked about it before the first sign-in; `None` when none is set.
    ///
    /// # Errors
    /// Its namespace, its certificate setting or one of its mounts cannot be read. Nothing goes to it
    /// then: the default would be another place, or trust more, than the user wrote down.
    pub fn server(&self) -> Result<Option<VaultServer>, ServerNotUnderstood> {
        let Some(address) = self.address.clone() else {
            return Ok(None);
        };
        for mount in [&self.sign_in_mount, &self.kv_mount, &self.ssh_mount] {
            mount.get()?;
        }
        Ok(Some(VaultServer {
            address,
            namespace: self.namespace.get()?.cloned(),
            authority: match &self.server_certificate {
                ServerCertificate::System => None,
                ServerCertificate::File(file) => Some(file.clone()),
                ServerCertificate::NotUnderstood => return Err(ServerNotUnderstood),
            },
        }))
    }

    /// The mount of the secrets.
    ///
    /// # Errors
    /// The one that is set cannot be read.
    pub fn kv_mount(&self) -> Result<&str, ServerNotUnderstood> {
        let set = self.kv_mount.get()?;
        Ok(set.map_or(Self::KV_MOUNT, VaultMount::as_str))
    }

    /// The mount that signs SSH certificates.
    ///
    /// # Errors
    /// The one that is set cannot be read.
    pub fn ssh_mount(&self) -> Result<&str, ServerNotUnderstood> {
        let set = self.ssh_mount.get()?;
        Ok(set.map_or(Self::SSH_MOUNT, VaultMount::as_str))
    }
}

/// A server of HashiCorp Vault or OpenBao, with all that says who gets what the user signs in with. The
/// settings can be edited and copied, so before the first sign-in to one that is another in any of these
/// the user is asked once, with the address shown; the answer is in local state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultServer {
    /// Its address, as the settings write it.
    pub address: VaultAddress,
    /// The namespace there.
    pub namespace: Option<VaultNamespace>,
    /// The file with the authority that vouches for it; `None` for those this system trusts.
    pub authority: Option<FullPath>,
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
    /// Whether the file can say more about names than is in `credentials`: it cannot be used, or its
    /// `credentials` is no table. A name that is not there then leads nowhere, and never to the own
    /// vault, where another credential than the user chose may have it. Setting this to `false` gives up
    /// what the file says there.
    pub credentials_unknown: bool,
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
    /// Vault server with such a setting goes with it: it is set up again rather than another one used.
    pub(crate) fn writable(&self) -> Self {
        let mut settings = self.clone();
        settings
            .credentials
            .retain(|_, place| *place != CredentialPlace::NotUnderstood);
        settings.credentials_unknown = false;
        let vault = &mut settings.hashicorp_vault;
        if vault.server().is_err() {
            vault.address = None;
        }
        if vault.server_certificate == ServerCertificate::NotUnderstood {
            vault.server_certificate = ServerCertificate::default();
        }
        if vault.namespace == Choice::NotUnderstood {
            vault.namespace = Choice::Default;
        }
        for mount in [
            &mut vault.sign_in_mount,
            &mut vault.kv_mount,
            &mut vault.ssh_mount,
        ] {
            if *mount == Choice::NotUnderstood {
                *mount = Choice::Default;
            }
        }
        settings
    }

    fn edits(&self, was: &Self, touched: &[&str]) -> Result<Vec<Edit>, SettingsError> {
        let mut edits = Vec::new();
        self.sessions.edits(&was.sessions, touched, &mut edits)?;
        self.files.edits(&was.files, touched, &mut edits)?;
        self.terminal.edits(&was.terminal, touched, &mut edits)?;
        self.appearance
            .edits(&was.appearance, touched, &mut edits)?;
        self.keyboard.edits(&was.keyboard, touched, &mut edits)?;
        self.security.edits(&was.security, touched, &mut edits)?;
        self.hashicorp_vault
            .edits(&was.hashicorp_vault, touched, &mut edits)?;
        self.connections
            .edits(&was.connections, touched, &mut edits)?;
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
        line: error
            .span()
            .map_or(1, |span| Lines::of(text).at(span.start)),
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
        lines: Lines::of(text),
        root: document.as_table(),
        problems: Vec::new(),
    };
    let mut settings = Settings {
        sessions: Sessions::read(&mut reader),
        files: Files::read(&mut reader),
        terminal: Terminal::read(&mut reader),
        appearance: Appearance::read(&mut reader),
        keyboard: Keyboard::read(&mut reader),
        security: Security::read(&mut reader),
        hashicorp_vault: HashiCorpVault::read(&mut reader),
        connections: Connections::read(&mut reader),
        sources: read_sources(&mut reader),
        ..Settings::default()
    };
    match read_credentials(&mut reader) {
        Some(places) => settings.credentials = places,
        None => settings.credentials_unknown = true,
    }
    Ok((settings, reader.problems))
}

/// The file's text with `now` in place of `was`, which is what `text` says. `None` when nothing is
/// different. `touched` are keys (`terminal.font_size`) that are written, or taken out for their
/// default, also when they are as they were: the file can have something there that could not be
/// read.
pub(crate) fn render(
    text: &str,
    was: &Settings,
    now: &Settings,
    touched: &[&str],
) -> Result<Option<String>, SettingsError> {
    if now == was && touched.is_empty() {
        return Ok(None);
    }
    let edits = now.edits(was, touched)?;
    let mut document: DocumentMut = Document::parse(text)
        .map_err(|_| SettingsError::Unusable(Unusable::NotText))?
        .into_mut();
    let root = document.as_table_mut();
    if !root.contains_key("format") {
        root.insert("format", toml_edit::value(FORMAT));
    }
    let before = document.to_string();
    let root = document.as_table_mut();
    for Edit { table, key, value } in edits {
        match (value, root.get(table).map(Item::is_table_like)) {
            // Nothing to take out of a table that is not there.
            (None, None) => {}
            // It was told as a problem, and is given up with the setting.
            (None, Some(false)) => {
                root.remove(table);
            }
            (value, _) => set(table_mut(root, table), key, value),
        }
    }
    let sources_touched = touched.contains(&"source");
    write_sources(&mut document, &now.sources, &was.sources, sources_touched)?;
    write_credentials(&mut document, now, was)?;
    let after = document.to_string();
    Ok((after != before).then_some(after))
}

/// What is read, and what was wrong with it.
pub(crate) struct Reader<'a> {
    lines: Lines,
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
            self.problem(name.to_owned(), whole, ProblemKind::Missing { key });
        }
        found
    }

    pub(crate) fn problem(&mut self, key: String, item: &Item, kind: ProblemKind) {
        if self.problems.len() < MAX_PROBLEMS {
            let line = item.span().map(|span| self.lines.at(span.start));
            self.problems.push(Problem { key, line, kind });
        }
    }
}

/// Where the lines of a text begin, so that finding one does not count them all again.
struct Lines(Vec<usize>);

impl Lines {
    fn of(text: &str) -> Self {
        let ends = text.bytes().enumerate().filter(|(_, byte)| *byte == b'\n');
        Self(ends.map(|(at, _)| at + 1).collect())
    }

    /// The line, from 1, that the byte at `offset` is on.
    fn at(&self, offset: usize) -> usize {
        self.0.partition_point(|start| *start <= offset) + 1
    }
}

/// Sets `key`, keeping the comment beside it; `None` takes it out.
pub(crate) fn set(table: &mut dyn TableLike, key: &str, value: Option<Value>) {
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
        None => insert(table, key, Item::Value(value)),
    }
}

/// Puts a new `item` at the end. The space before the `}` of a table in one line stays there.
fn insert(table: &mut dyn TableLike, key: &str, item: Item) {
    let last = table.iter_mut().last();
    let space = last.and_then(|(_, last)| {
        let decor = last.as_value_mut()?.decor_mut();
        let space = decor.suffix()?.as_str()?.to_owned();
        if space.is_empty() || !space.trim().is_empty() {
            return None;
        }
        decor.set_suffix("");
        Some(space)
    });
    table.insert(key, item);
    let new = table.get_mut(key).and_then(Item::as_value_mut);
    if let (Some(space), Some(new)) = (space, new) {
        new.decor_mut().set_suffix(space);
    }
}

/// The table under `key`, in the form it has. What is no table is replaced: it was told as a
/// problem, and the user is setting something in its place.
#[allow(
    clippy::expect_used,
    reason = "the item is a table: if it was not, one was put there just before"
)]
pub(crate) fn table_mut<'a>(parent: &'a mut dyn TableLike, key: &str) -> &'a mut dyn TableLike {
    if !parent.get(key).is_some_and(Item::is_table_like) {
        let mut table = Table::new();
        // The comment above it stays.
        let comment = parent
            .key(key)
            .and_then(|key| key.leaf_decor().prefix()?.as_str())
            .filter(|text| !text.trim().is_empty());
        if let Some(comment) = comment {
            table.decor_mut().set_prefix(comment);
        }
        if parent.contains_key(key) {
            parent.insert(key, Item::Table(table));
        } else {
            insert(parent, key, Item::Table(table));
        }
    }
    parent
        .get_mut(key)
        .and_then(Item::as_table_like_mut)
        .expect("there is a table")
}

#[cfg(test)]
#[path = "format/tests.rs"]
mod tests;
