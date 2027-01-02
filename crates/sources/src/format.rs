//! The file format of a source, version 1 (`docs/source-format.md`): reading a connection file
//! or a folder's `folder.toml` into the model, and writing one back.
//!
//! Reading is bounded and strict about what it knows: a file over the size limit is refused
//! before it is parsed, every known key is checked by the model's types, and any error names the
//! key it is about. Keys it does not know are kept: they are listed (for the editor's Advanced
//! page), and a rewrite leaves them, and the comments around every key, where they were, so a
//! newer Asya Connect's fields survive an older one. TOML is parsed by `toml_edit`, which is memory
//! safe and limits nesting by default.

use std::str::FromStr;

use asya_connect_model::{
    CertificateFile, Connection, ConnectionId, CredentialName, Description, Domain, Endpoint,
    Field, FieldProblem, Folder, FolderDefaults, FolderId, Forward, Host, HostKeyAlias,
    HostKeyFile, HostKeySettings, KeepAlive, KeyPath as KeyFilePath, KeyboardLayout,
    LoadBalanceInfo, Name, Notes, OrFolder, Port, Protocol, ProxyCommand, RdpGateway, RdpScreen,
    RdpSettings, RdpShare, ScreenSize, ServerFolder, Settings, SshSettings, SshSignIn,
    TerminalType, Tunnel, TunnelId, TunnelStart, UserName, VaultRole, VncSettings,
};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, TableLike, Value};

use crate::error::{FileError, FileWarning, KeyPath};

/// The format this version reads and writes.
pub const FORMAT: i64 = 1;
/// The most unknown keys listed per file; the rest are still kept on rewrite.
const MAX_UNKNOWN_LISTED: usize = 64;
/// The longest unknown key name listed, in characters; longer ones are cut.
const MAX_UNKNOWN_KEY_CHARS: usize = 128;
/// The longest parser message kept, in characters.
const MAX_MESSAGE_CHARS: usize = 200;

/// Words that, as a whole key or a word of one, mean the key holds a secret.
const SECRET_WORDS: [&str; 7] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "privatekey",
    "apikey",
];

// The keys of format 1, per table. Anything else is unknown: listed and kept.
const ROOT_KEYS: &[&str] = &[
    "format", "id", "name", "protocol", "host", "port", "user", "jump", "notes", "ssh", "rdp",
    "vnc",
];
const SSH_KEYS: &[&str] = &[
    "sign_in",
    "credential",
    "vault_role",
    "key_file",
    "terminal_type",
    "start_folder",
    "keep_alive",
    "keep_alive_count",
    "forward_agent",
    "forward_x11",
    "x11_full_access",
    "proxy_command",
    "host_key_alias",
    "user_known_hosts",
    "global_known_hosts",
    "revoked_host_keys",
    "accept_ssh_rsa",
    "tunnels",
];
const TUNNEL_KEYS: &[&str] = &[
    "id",
    "kind",
    "listen_host",
    "listen_port",
    "target_host",
    "target_port",
    "description",
    "start",
    "enabled",
];
const RDP_KEYS: &[&str] = &[
    "domain",
    "credential",
    "gateway_host",
    "gateway_port",
    "gateway_credential",
    "screen",
    "all_monitors",
    "share_clipboard",
    "share_sound",
    "share_folder",
    "share_printers",
    "share_smart_cards",
    "share_microphone",
    "load_balance_info",
    "admin_session",
    "require_nla",
    "keyboard_layout",
];
const VNC_KEYS: &[&str] = &[
    "credential",
    "scale_to_window",
    "view_only",
    "clipboard",
    "shared",
    "require_encryption",
    "ca_file",
];
const FOLDER_KEYS: &[&str] = &["format", "id", "name", "notes", "defaults"];
const DEFAULTS_KEYS: &[&str] = &[
    "user",
    "sign_in",
    "credential",
    "vault_role",
    "key_file",
    "jump",
];

/// The listening host of a tunnel whose file names none: this computer's (or, for a remote
/// tunnel, the server's) loopback address, as OpenSSH does.
const DEFAULT_LISTEN_HOST: &str = "127.0.0.1";

/// A file read into the model, with what was found beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed<T> {
    /// The value.
    pub value: T,
    /// Keys this version does not know, as key paths (`ssh.new_option`), at most 64. They are
    /// kept when the file is rewritten.
    pub unknown_keys: Vec<String>,
    /// Findings about the file that did not stop it from loading.
    pub warnings: Vec<FileWarning>,
}

/// Reads a connection file. `max_bytes` is the size limit (64 KiB by default).
pub fn parse_connection(bytes: &[u8], max_bytes: u64) -> Result<Parsed<Connection>, FileError> {
    let doc = parse_document(bytes, max_bytes)?;
    let mut found = Found::default();
    let root = Reader::new(doc.as_table(), KeyPath::default());
    found.unknown(&root, ROOT_KEYS);

    let id = root.required("id", ConnectionId::parse)?;
    let name = root.required("name", Name::new)?;
    let protocol_key = KeyPath::top("protocol");
    let protocol =
        Protocol::from_name(root.required_str("protocol")?).ok_or(FileError::UnknownValue {
            key: protocol_key,
            allowed: "ssh, rdp, vnc",
        })?;
    let host = root.required("host", Host::parse)?;
    let port = root.port("port")?;
    let user = root.or_folder("user", UserName::new)?;
    let jump = root.or_folder("jump", ConnectionId::parse)?;
    let notes = root.optional("notes", notes)?;
    found.check_text(&KeyPath::top("notes"), notes.as_ref().map(Notes::as_str));

    let settings = match protocol {
        Protocol::Ssh => Settings::Ssh(read_ssh(&root, &mut found)?),
        Protocol::Rdp => Settings::Rdp(read_rdp(&root, &mut found)?),
        Protocol::Vnc => Settings::Vnc(read_vnc(&root, &mut found)?),
    };
    let connection = Connection {
        id,
        name,
        host,
        port,
        user,
        jump,
        notes,
        settings,
    };
    connection.check().map_err(FileError::Check)?;
    Ok(found.finish(connection))
}

/// Reads a folder's `folder.toml`. A file without `name` takes `dir_name`, the name of its
/// directory.
pub fn parse_folder(
    bytes: &[u8],
    max_bytes: u64,
    dir_name: &str,
) -> Result<Parsed<Folder>, FileError> {
    let doc = parse_document(bytes, max_bytes)?;
    let mut found = Found::default();
    let root = Reader::new(doc.as_table(), KeyPath::default());
    found.unknown(&root, FOLDER_KEYS);
    let id = root.required("id", FolderId::parse)?;
    let name = match root.optional("name", Name::new)? {
        Some(name) => name,
        None => Name::new(dir_name).map_err(|problem| FileError::Invalid {
            key: KeyPath::top("name"),
            problem,
        })?,
    };
    let notes = root.optional("notes", notes)?;
    found.check_text(&KeyPath::top("notes"), notes.as_ref().map(Notes::as_str));
    let defaults = match root.table("defaults")? {
        None => FolderDefaults::default(),
        Some(table) => {
            found.unknown(&table, DEFAULTS_KEYS);
            FolderDefaults {
                user: table.or_folder("user", UserName::new)?,
                sign_in: read_sign_in(&table)?,
                jump: table.or_folder("jump", ConnectionId::parse)?,
            }
        }
    };
    Ok(found.finish(Folder {
        id,
        name,
        notes,
        defaults,
    }))
}

/// The id a connection file that could not be used says it has, if that much of it can be read:
/// whoever looks for that connection then learns that it is here, and does not take another
/// source's for it.
pub(crate) fn connection_id_in(bytes: &[u8]) -> Option<ConnectionId> {
    let doc = DocumentMut::from_str(std::str::from_utf8(bytes).ok()?).ok()?;
    ConnectionId::parse(doc.get("id")?.as_str()?).ok()
}

/// Writes a connection file. With `previous` (the file's current text), the result keeps its
/// unknown keys, its comments and the order of its keys; changed values keep the comment after
/// them. Without it, or when it is not TOML, a new file is written.
pub fn render_connection(connection: &Connection, previous: Option<&str>) -> String {
    let mut doc = previous
        .and_then(|text| DocumentMut::from_str(text).ok())
        .unwrap_or_default();
    let root = doc.as_table_mut();
    set_int(root, "format", Some(FORMAT));
    set_str(root, "id", Some(&connection.id.to_string()));
    set_str(root, "name", Some(connection.name.as_str()));
    set_str(root, "protocol", Some(connection.protocol().as_str()));
    set_str(root, "host", Some(&connection.host.to_string()));
    set_int(root, "port", connection.port.map(|p| i64::from(p.get())));
    set_or_folder(root, "user", &connection.user);
    set_or_folder(root, "jump", &connection.jump);
    set_str(root, "notes", connection.notes.as_ref().map(Notes::as_str));
    // Only the connection's own protocol has a table; another one's settings are dropped.
    for protocol in Protocol::ALL {
        if protocol != connection.protocol() {
            root.remove(protocol.as_str());
        }
    }
    match &connection.settings {
        Settings::Ssh(ssh) => write_ssh(table_mut(root, "ssh"), ssh),
        Settings::Rdp(rdp) => write_rdp(table_mut(root, "rdp"), rdp),
        Settings::Vnc(vnc) => write_vnc(table_mut(root, "vnc"), vnc),
    }
    doc.to_string()
}

/// Writes a folder's `folder.toml`, keeping what [`render_connection`] keeps.
pub fn render_folder(folder: &Folder, previous: Option<&str>) -> String {
    let mut doc = previous
        .and_then(|text| DocumentMut::from_str(text).ok())
        .unwrap_or_default();
    let root = doc.as_table_mut();
    set_int(root, "format", Some(FORMAT));
    set_str(root, "id", Some(&folder.id.to_string()));
    set_str(root, "name", Some(folder.name.as_str()));
    set_str(root, "notes", folder.notes.as_ref().map(Notes::as_str));
    write_defaults(root, &folder.defaults);
    doc.to_string()
}

/// Checks that a file on disk is one this version may rewrite: valid TOML, format 1. The value
/// in it does not have to be valid (the user is replacing it).
pub(crate) fn check_rewritable(bytes: &[u8], max_bytes: u64) -> Result<(), FileError> {
    parse_document(bytes, max_bytes).map(drop)
}

fn parse_document(bytes: &[u8], max_bytes: u64) -> Result<DocumentMut, FileError> {
    if u64::try_from(bytes.len()).map_or(true, |len| len > max_bytes) {
        return Err(FileError::TooLarge { max: max_bytes });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| FileError::NotUtf8)?;
    let doc = DocumentMut::from_str(text).map_err(|error| {
        let (line, column) = error
            .span()
            .map_or((1, 1), |span| line_and_column(text, span.start));
        FileError::Syntax {
            line,
            column,
            message: plain_message(error.message()),
        }
    })?;
    match doc.get("format") {
        None => Err(FileError::NoFormat),
        Some(item) => match item.as_integer() {
            Some(FORMAT) => Ok(doc),
            Some(found) => Err(FileError::UnsupportedFormat { found }),
            None => Err(FileError::WrongType {
                key: KeyPath::top("format"),
                expected: "a whole number",
            }),
        },
    }
}

fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let mut end = offset.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let before = &text[..end];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, column)
}

/// A parser message made safe to show: one plain line of at most 200 characters. toml_edit's
/// messages name what it expected, not what it found, but nothing from a parser is shown as it
/// is.
fn plain_message(message: &str) -> String {
    let message: String = message.trim().chars().take(MAX_MESSAGE_CHARS).collect();
    asya_connect_model::sanitize_line(&message)
}

/// Notes as read from a file: line ends written as CRLF (a file edited on Windows) become `\n`.
fn notes(text: &str) -> Result<Notes, FieldProblem> {
    Notes::new(text.replace("\r\n", "\n"))
}

/// What a read found beside the value.
#[derive(Default)]
struct Found {
    unknown_keys: Vec<String>,
    warnings: Vec<FileWarning>,
}

impl Found {
    fn unknown(&mut self, reader: &Reader<'_>, known: &[&str]) {
        for (key, item) in reader.table.iter() {
            if item.is_none() || known.contains(&key) {
                continue;
            }
            let path = reader.path.child(&shown_key(key)).to_string();
            if is_secret_like(key) && self.warnings.len() < MAX_UNKNOWN_LISTED {
                self.warnings.push(FileWarning::SecretLikeKey(path.clone()));
            }
            if self.unknown_keys.len() < MAX_UNKNOWN_LISTED {
                self.unknown_keys.push(path);
            }
        }
    }

    /// Warns when free text (notes, a command) looks like it holds a secret.
    fn check_text(&mut self, path: &KeyPath, text: Option<&str>) {
        if text.is_some_and(asya_connect_model::looks_like_secret) {
            self.warnings
                .push(FileWarning::SecretLikeValue(path.as_str().to_owned()));
        }
    }

    fn finish<T>(self, value: T) -> Parsed<T> {
        Parsed {
            value,
            unknown_keys: self.unknown_keys,
            warnings: self.warnings,
        }
    }
}

/// An unknown key as it is listed: cut to 128 characters, every character a one-line field
/// refuses replaced by U+FFFD, and in quotes (as TOML writes it, `"a.b"`) unless it is a bare key
/// of letters, digits, `_` and `-`, so a key path reads one way only (`ssh."a.b"` is one key,
/// `ssh.a.b` two).
fn shown_key(key: &str) -> String {
    let cut: String = key.chars().take(MAX_UNKNOWN_KEY_CHARS).collect();
    let plain = asya_connect_model::sanitize_line(&cut);
    let bare = !plain.is_empty()
        && plain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if bare {
        plain
    } else {
        let mut quoted = String::with_capacity(plain.len() + 2);
        quoted.push('"');
        for c in plain.chars() {
            if matches!(c, '"' | '\\') {
                quoted.push('\\');
            }
            quoted.push(c);
        }
        quoted.push('"');
        quoted
    }
}

/// Whether a key's name says it holds a secret: a word of [`SECRET_WORDS`] is the whole key
/// once everything but letters and digits is taken out (`api-key`, `API.KEY`, `api\0key`), or
/// one of its words (split at anything that is not a letter or a digit, and where a lower-case
/// letter is followed by an upper-case one: `db_password`, `vaultToken`), or, for the longer
/// words, anywhere in it (`sshPrivateKeyData`). Case does not matter.
fn is_secret_like(key: &str) -> bool {
    let squashed: String = key
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut previous_lower = false;
    for c in key.chars() {
        if (!c.is_alphanumeric() || (previous_lower && c.is_uppercase())) && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if c.is_alphanumeric() {
            word.extend(c.to_lowercase());
        }
        previous_lower = c.is_lowercase();
    }
    if !word.is_empty() {
        words.push(word);
    }
    SECRET_WORDS.iter().any(|secret| {
        squashed == *secret
            || words.iter().any(|w| w == secret)
            || (secret.len() > 6 && squashed.contains(secret))
    })
}

/// Reads the keys of one table.
struct Reader<'t> {
    table: &'t dyn TableLike,
    path: KeyPath,
}

impl<'t> Reader<'t> {
    fn new(table: &'t dyn TableLike, path: KeyPath) -> Self {
        Self { table, path }
    }

    fn get(&self, key: &str) -> Option<&'t Item> {
        self.table.get(key).filter(|item| !item.is_none())
    }

    fn str(&self, key: &str) -> Result<Option<&'t str>, FileError> {
        match self.get(key) {
            None => Ok(None),
            Some(item) => item.as_str().map(Some).ok_or(FileError::WrongType {
                key: self.path.child(key),
                expected: "text in quotes",
            }),
        }
    }

    fn required_str(&self, key: &str) -> Result<&'t str, FileError> {
        self.str(key)?.ok_or(FileError::Missing {
            key: self.path.child(key),
        })
    }

    fn optional<T>(
        &self,
        key: &str,
        make: impl FnOnce(&'t str) -> Result<T, FieldProblem>,
    ) -> Result<Option<T>, FileError> {
        self.str(key)?
            .map(|text| {
                make(text).map_err(|problem| FileError::Invalid {
                    key: self.path.child(key),
                    problem,
                })
            })
            .transpose()
    }

    fn required<T>(
        &self,
        key: &str,
        make: impl FnOnce(&'t str) -> Result<T, FieldProblem>,
    ) -> Result<T, FileError> {
        self.optional(key, make)?.ok_or(FileError::Missing {
            key: self.path.child(key),
        })
    }

    /// A value that can be left to the folder: absent leaves it, an empty text says "none".
    fn or_folder<T>(
        &self,
        key: &str,
        make: impl FnOnce(&'t str) -> Result<T, FieldProblem>,
    ) -> Result<OrFolder<Option<T>>, FileError> {
        if self.str(key)? == Some("") {
            return Ok(OrFolder::Own(None));
        }
        Ok(OrFolder::from_option(self.optional(key, make)?))
    }

    /// A whole number of 16 bits, or `default`; what it may be is for the value made of it.
    fn number(&self, key: &str, default: u16) -> Result<u16, FileError> {
        match self.get(key) {
            None => Ok(default),
            Some(item) => {
                let number = item.as_integer().ok_or(FileError::WrongType {
                    key: self.path.child(key),
                    expected: "a whole number",
                })?;
                // Out of range for any of them; the check of the value says which range it is.
                Ok(u16::try_from(number).unwrap_or(u16::MAX))
            }
        }
    }

    fn port(&self, key: &str) -> Result<Option<Port>, FileError> {
        match self.get(key) {
            None => Ok(None),
            Some(item) => {
                let number = item.as_integer().ok_or(FileError::WrongType {
                    key: self.path.child(key),
                    expected: "a whole number",
                })?;
                u16::try_from(number)
                    .map_err(|_| FieldProblem::PortOutOfRange)
                    .and_then(Port::new)
                    .map(Some)
                    .map_err(|problem| FileError::Invalid {
                        key: self.path.child(key),
                        problem,
                    })
            }
        }
    }

    fn required_port(&self, key: &str) -> Result<Port, FileError> {
        self.port(key)?.ok_or(FileError::Missing {
            key: self.path.child(key),
        })
    }

    fn bool(&self, key: &str, default: bool) -> Result<bool, FileError> {
        match self.get(key) {
            None => Ok(default),
            Some(item) => item.as_bool().ok_or(FileError::WrongType {
                key: self.path.child(key),
                expected: "true or false",
            }),
        }
    }

    fn word(
        &self,
        key: &str,
        allowed: &'static str,
        words: &[&str],
    ) -> Result<Option<usize>, FileError> {
        match self.str(key)? {
            None => Ok(None),
            Some(text) => {
                words
                    .iter()
                    .position(|w| *w == text)
                    .map(Some)
                    .ok_or(FileError::UnknownValue {
                        key: self.path.child(key),
                        allowed,
                    })
            }
        }
    }

    /// The table under `key`; an empty one when the key is absent.
    fn table(&self, key: &str) -> Result<Option<Reader<'t>>, FileError> {
        match self.get(key) {
            None => Ok(None),
            Some(item) => item
                .as_table_like()
                .map(|table| Some(Reader::new(table, self.path.child(key))))
                .ok_or(FileError::WrongType {
                    key: self.path.child(key),
                    expected: "a table",
                }),
        }
    }

    /// The files of a list of paths; `None` when the key is absent, which is not an empty list.
    fn files(&self, key: &str) -> Result<Option<Vec<HostKeyFile>>, FileError> {
        let path = self.path.child(key);
        let expected = "a list of paths in quotes";
        let Some(item) = self.get(key) else {
            return Ok(None);
        };
        let array = item.as_array().ok_or_else(|| FileError::WrongType {
            key: path.clone(),
            expected,
        })?;
        array
            .iter()
            .enumerate()
            .map(|(i, value)| {
                let key = path.index(i);
                match value.as_str().map(HostKeyFile::new) {
                    Some(Ok(file)) => Ok(file),
                    Some(Err(problem)) => Err(FileError::Invalid { key, problem }),
                    None => Err(FileError::WrongType { key, expected }),
                }
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    /// The tables of an array of tables (`[[ssh.tunnels]]`) or an array of inline tables.
    fn tables(&self, key: &str) -> Result<Vec<Reader<'t>>, FileError> {
        let path = self.path.child(key);
        let wrong = || FileError::WrongType {
            key: path.clone(),
            expected: "a list of tables",
        };
        match self.get(key) {
            None => Ok(Vec::new()),
            Some(Item::ArrayOfTables(array)) => Ok(array
                .iter()
                .enumerate()
                .map(|(i, t)| Reader::new(t, path.index(i)))
                .collect()),
            Some(Item::Value(Value::Array(array))) => array
                .iter()
                .enumerate()
                .map(|(i, value)| {
                    value
                        .as_inline_table()
                        .map(|t| Reader::new(t, path.index(i)))
                        .ok_or_else(wrong)
                })
                .collect(),
            Some(_) => Err(wrong()),
        }
    }
}

const SIGN_IN_WORDS: [&str; 5] = [
    "ask",
    "credential",
    "vault-certificate",
    "agent",
    "key-file",
];

/// How to sign in, of an SSH connection or a folder; absent leaves it to the folder above.
fn read_sign_in(table: &Reader<'_>) -> Result<OrFolder<SshSignIn>, FileError> {
    let Some(word) = table.word(
        "sign_in",
        "ask, credential, vault-certificate, agent, key-file",
        &SIGN_IN_WORDS,
    )?
    else {
        return Ok(OrFolder::Folder);
    };
    Ok(OrFolder::Own(match word {
        0 => SshSignIn::Ask,
        1 => SshSignIn::Credential(table.required("credential", CredentialName::new)?),
        2 => SshSignIn::VaultCertificate {
            role: table.required("vault_role", VaultRole::new)?,
        },
        3 => SshSignIn::Agent,
        _ => SshSignIn::KeyFile(table.required("key_file", KeyFilePath::new)?),
    }))
}

fn read_keep_alive(ssh: &Reader<'_>) -> Result<KeepAlive, FileError> {
    let defaults = KeepAlive::default();
    let interval = ssh.number("keep_alive", defaults.interval())?;
    let missed = ssh.number("keep_alive_count", defaults.missed())?;
    KeepAlive::new(interval, missed).map_err(|error| FileError::Invalid {
        key: ssh.path.child(match error.field {
            Field::KeepAliveCount => "keep_alive_count",
            _ => "keep_alive",
        }),
        problem: error.problem,
    })
}

fn read_ssh(root: &Reader<'_>, found: &mut Found) -> Result<SshSettings, FileError> {
    let Some(ssh) = root.table("ssh")? else {
        return Ok(SshSettings::default());
    };
    found.unknown(&ssh, SSH_KEYS);
    let sign_in = read_sign_in(&ssh)?;
    let mut tunnels = Vec::new();
    for tunnel in ssh.tables("tunnels")? {
        found.unknown(&tunnel, TUNNEL_KEYS);
        tunnels.push(read_tunnel(&tunnel)?);
    }
    let proxy_command = ssh.optional("proxy_command", ProxyCommand::new)?;
    found.check_text(
        &KeyPath::top("ssh").child("proxy_command"),
        proxy_command.as_ref().map(ProxyCommand::as_str),
    );
    let forward_x11 = ssh.bool("forward_x11", false)?;
    // Read also where it says nothing, so that a value of another type is an error everywhere.
    let x11_full_access = ssh.bool("x11_full_access", false)? && forward_x11;
    Ok(SshSettings {
        sign_in,
        terminal_type: ssh.optional("terminal_type", TerminalType::new)?,
        start_folder: ssh.optional("start_folder", ServerFolder::new)?,
        keep_alive: read_keep_alive(&ssh)?,
        forward_agent: ssh.bool("forward_agent", false)?,
        forward_x11,
        x11_full_access,
        tunnels,
        proxy_command,
        host_keys: HostKeySettings {
            alias: ssh.optional("host_key_alias", HostKeyAlias::new)?,
            user_known_hosts: ssh.files("user_known_hosts")?,
            global_known_hosts: ssh.files("global_known_hosts")?,
            revoked: ssh.files("revoked_host_keys")?.unwrap_or_default(),
            accept_ssh_rsa: ssh.bool("accept_ssh_rsa", false)?,
        },
    })
}

const KIND_WORDS: [&str; 3] = ["local", "remote", "socks"];
const START_WORDS: [&str; 2] = ["with-session", "by-hand"];

fn read_tunnel(tunnel: &Reader<'_>) -> Result<Tunnel, FileError> {
    let id = tunnel.required("id", TunnelId::parse)?;
    let kind = tunnel
        .word("kind", "local, remote, socks", &KIND_WORDS)?
        .ok_or(FileError::Missing {
            key: tunnel.path.child("kind"),
        })?;
    let listen = Endpoint {
        host: match tunnel.optional("listen_host", Host::parse)? {
            Some(host) => host,
            None => Host::parse(DEFAULT_LISTEN_HOST).map_err(|problem| FileError::Invalid {
                key: tunnel.path.child("listen_host"),
                problem,
            })?,
        },
        port: tunnel.required_port("listen_port")?,
    };
    let target = || -> Result<Endpoint, FileError> {
        Ok(Endpoint {
            host: tunnel.required("target_host", Host::parse)?,
            port: tunnel.required_port("target_port")?,
        })
    };
    let forward = match kind {
        0 => Forward::Local { to: target()? },
        1 => Forward::Remote { to: target()? },
        _ => {
            for key in ["target_host", "target_port"] {
                if tunnel.get(key).is_some() {
                    return Err(FileError::Needs {
                        key: tunnel.path.child(key),
                        needs: "kind = \"local\" or \"remote\"",
                    });
                }
            }
            Forward::Socks
        }
    };
    let start = match tunnel.word("start", "with-session, by-hand", &START_WORDS)? {
        None | Some(0) => TunnelStart::WithSession,
        Some(_) => TunnelStart::ByHand,
    };
    Ok(Tunnel {
        id,
        listen,
        forward,
        description: tunnel.optional("description", Description::new)?,
        start,
        enabled: tunnel.bool("enabled", true)?,
    })
}

fn read_rdp(root: &Reader<'_>, found: &mut Found) -> Result<RdpSettings, FileError> {
    let Some(rdp) = root.table("rdp")? else {
        return Ok(RdpSettings::default());
    };
    found.unknown(&rdp, RDP_KEYS);
    let gateway = match rdp.optional("gateway_host", Host::parse)? {
        Some(host) => Some(RdpGateway {
            host,
            port: rdp.port("gateway_port")?,
            credential: rdp.optional("gateway_credential", CredentialName::new)?,
        }),
        None => {
            for key in ["gateway_port", "gateway_credential"] {
                if rdp.get(key).is_some() {
                    return Err(FileError::Needs {
                        key: rdp.path.child(key),
                        needs: "gateway_host",
                    });
                }
            }
            None
        }
    };
    let screen = match rdp.str("screen")? {
        None | Some("fit-window") => RdpScreen::FitWindow,
        Some("full-screen") => RdpScreen::FullScreen,
        Some(text) => {
            let key = rdp.path.child("screen");
            let unknown = || FileError::UnknownValue {
                key: key.clone(),
                allowed: "fit-window, full-screen, or a size such as 1920x1080",
            };
            let (width, height) = text.split_once('x').ok_or_else(unknown)?;
            let side = |s: &str| {
                if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(unknown());
                }
                u16::from_str(s).map_err(|_| unknown())
            };
            let size = ScreenSize::new(side(width)?, side(height)?)
                .map_err(|problem| FileError::Invalid { key, problem })?;
            RdpScreen::Fixed(size)
        }
    };
    let defaults = RdpShare::default();
    Ok(RdpSettings {
        domain: rdp.optional("domain", Domain::new)?,
        credential: rdp.or_folder("credential", CredentialName::new)?,
        gateway,
        screen,
        all_monitors: rdp.bool("all_monitors", false)?,
        share: RdpShare {
            clipboard: rdp.bool("share_clipboard", defaults.clipboard)?,
            sound: rdp.bool("share_sound", defaults.sound)?,
            folder: rdp.bool("share_folder", defaults.folder)?,
            printers: rdp.bool("share_printers", defaults.printers)?,
            smart_cards: rdp.bool("share_smart_cards", defaults.smart_cards)?,
            microphone: rdp.bool("share_microphone", defaults.microphone)?,
        },
        load_balance_info: rdp.optional("load_balance_info", LoadBalanceInfo::new)?,
        admin_session: rdp.bool("admin_session", false)?,
        require_nla: rdp.bool("require_nla", false)?,
        keyboard_layout: rdp.optional("keyboard_layout", KeyboardLayout::parse)?,
    })
}

fn read_vnc(root: &Reader<'_>, found: &mut Found) -> Result<VncSettings, FileError> {
    let Some(vnc) = root.table("vnc")? else {
        return Ok(VncSettings::default());
    };
    found.unknown(&vnc, VNC_KEYS);
    let defaults = VncSettings::default();
    Ok(VncSettings {
        credential: vnc.or_folder("credential", CredentialName::new)?,
        scale_to_window: vnc.bool("scale_to_window", defaults.scale_to_window)?,
        view_only: vnc.bool("view_only", defaults.view_only)?,
        clipboard: vnc.bool("clipboard", defaults.clipboard)?,
        shared: vnc.bool("shared", defaults.shared)?,
        require_encryption: vnc.bool("require_encryption", defaults.require_encryption)?,
        ca_file: vnc.optional("ca_file", CertificateFile::new)?,
    })
}

// Writing.

/// Whether two values are the same TOML value, whatever their formatting.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(_), Value::String(_)) => a.as_str() == b.as_str(),
        (Value::Integer(_), Value::Integer(_)) => a.as_integer() == b.as_integer(),
        (Value::Boolean(_), Value::Boolean(_)) => a.as_bool() == b.as_bool(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(a, b)| same(a, b))
        }
        _ => false,
    }
}

/// Sets or removes one key. An unchanged value is left exactly as written; a changed one keeps
/// the spacing and the comment around it.
fn set(table: &mut Table, key: &str, value: Option<Value>) {
    let Some(mut value) = value else {
        table.remove(key);
        return;
    };
    if let Some(Item::Value(old)) = table.get_mut(key) {
        if !same(old, &value) {
            *value.decor_mut() = old.decor().clone();
            *old = value;
        }
        return;
    }
    table.insert(key, Item::Value(value));
}

fn set_str(table: &mut Table, key: &str, value: Option<&str>) {
    set(table, key, value.map(Value::from));
}

/// What is left to the folder has no key; "none" is an empty text.
fn set_or_folder<T: ToString>(table: &mut Table, key: &str, value: &OrFolder<Option<T>>) {
    let text = value
        .own()
        .map(|value| value.as_ref().map_or_else(String::new, T::to_string));
    set_str(table, key, text.as_deref());
}

fn set_int(table: &mut Table, key: &str, value: Option<i64>) {
    set(table, key, value.map(Value::from));
}

fn set_bool(table: &mut Table, key: &str, value: bool) {
    set(table, key, Some(Value::from(value)));
}

/// A switch few connections have: it is written when it is on, and kept up to date where it is there
/// already. `None` takes it out.
fn set_if_on(table: &mut Table, key: &str, value: Option<bool>) {
    let value = value.filter(|on| *on || table.contains_key(key));
    set(table, key, value.map(Value::from));
}

fn set_files(table: &mut Table, key: &str, files: Option<&[HostKeyFile]>) {
    let array = files.map(|files| files.iter().map(HostKeyFile::as_str).collect::<Array>());
    set(table, key, array.map(Value::Array));
}

/// The table under `key`, made a standard table: an inline one is turned into one (keeping its
/// keys), anything else under that key is replaced.
#[allow(
    clippy::expect_used,
    reason = "the item was made a table on the line before; see the comment there"
)]
fn table_mut<'a>(parent: &'a mut Table, key: &str) -> &'a mut Table {
    let item = parent.entry(key).or_insert(Item::None);
    let table = match std::mem::take(item) {
        Item::Table(table) => table,
        Item::Value(Value::InlineTable(inline)) => inline.into_table(),
        _ => Table::new(),
    };
    // `item` now holds a table, so `as_table_mut` returns it.
    *item = Item::Table(table);
    item.as_table_mut()
        .expect("the item was just set to a table")
}

/// How to sign in, with the keys of the other ways taken out.
fn write_sign_in(table: &mut Table, sign_in: &OrFolder<SshSignIn>) {
    let (word, credential, role, key_file) = match sign_in {
        OrFolder::Folder => (None, None, None, None),
        OrFolder::Own(own) => match own {
            SshSignIn::Ask => (Some("ask"), None, None, None),
            SshSignIn::Credential(name) => (Some("credential"), Some(name.as_str()), None, None),
            SshSignIn::VaultCertificate { role } => {
                (Some("vault-certificate"), None, Some(role.as_str()), None)
            }
            SshSignIn::Agent => (Some("agent"), None, None, None),
            SshSignIn::KeyFile(path) => (Some("key-file"), None, None, Some(path.as_str())),
        },
    };
    set_str(table, "sign_in", word);
    set_str(table, "credential", credential);
    set_str(table, "vault_role", role);
    set_str(table, "key_file", key_file);
}

/// What a folder says for its connections. A folder that says nothing has no table, unless one
/// with keys this version does not know, or an empty one, is there.
fn write_defaults(root: &mut Table, defaults: &FolderDefaults) {
    if defaults.is_empty() && !root.contains_key("defaults") {
        return;
    }
    let table = table_mut(root, "defaults");
    let was_empty = table.is_empty();
    set_or_folder(table, "user", &defaults.user);
    write_sign_in(table, &defaults.sign_in);
    set_or_folder(table, "jump", &defaults.jump);
    if table.is_empty() && !was_empty {
        root.remove("defaults");
    }
}

fn write_ssh(ssh: &mut Table, settings: &SshSettings) {
    write_sign_in(ssh, &settings.sign_in);
    set_str(
        ssh,
        "terminal_type",
        settings.terminal_type.as_ref().map(TerminalType::as_str),
    );
    set_str(
        ssh,
        "start_folder",
        settings.start_folder.as_ref().map(ServerFolder::as_str),
    );
    let keep_alive = settings.keep_alive;
    set_int(ssh, "keep_alive", Some(keep_alive.interval().into()));
    set_int(ssh, "keep_alive_count", Some(keep_alive.missed().into()));
    set_bool(ssh, "forward_agent", settings.forward_agent);
    set_bool(ssh, "forward_x11", settings.forward_x11);
    // Without the windows it says nothing and goes, as a credential does that no sign-in uses.
    set_if_on(
        ssh,
        "x11_full_access",
        settings.forward_x11.then_some(settings.x11_full_access),
    );
    set_str(
        ssh,
        "proxy_command",
        settings.proxy_command.as_ref().map(ProxyCommand::as_str),
    );
    let host_keys = &settings.host_keys;
    set_str(
        ssh,
        "host_key_alias",
        host_keys.alias.as_ref().map(HostKeyAlias::as_str),
    );
    set_files(
        ssh,
        "user_known_hosts",
        host_keys.user_known_hosts.as_deref(),
    );
    set_files(
        ssh,
        "global_known_hosts",
        host_keys.global_known_hosts.as_deref(),
    );
    // No revocation file is the default and is not written, but an empty list that is there
    // already says the same and stays.
    let empty_already = ssh
        .get("revoked_host_keys")
        .and_then(Item::as_array)
        .is_some_and(Array::is_empty);
    let revoked = (!host_keys.revoked.is_empty() || empty_already).then_some(&host_keys.revoked);
    set_files(ssh, "revoked_host_keys", revoked.map(Vec::as_slice));
    set_if_on(ssh, "accept_ssh_rsa", Some(host_keys.accept_ssh_rsa));
    write_tunnels(ssh, &settings.tunnels);
}

/// Writes the tunnel list. Each tunnel is written over the table that had its id before, so the
/// keys a newer Asya Connect wrote into a tunnel stay with that tunnel however the list was
/// reordered.
fn write_tunnels(ssh: &mut Table, tunnels: &[Tunnel]) {
    let mut old: Vec<(String, Table)> = match ssh.remove("tunnels") {
        Some(Item::ArrayOfTables(array)) => array.into_iter().filter_map(with_id).collect(),
        Some(Item::Value(Value::Array(array))) => array
            .into_iter()
            .filter_map(|value| match value {
                Value::InlineTable(inline) => with_id(inline.into_table()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    if tunnels.is_empty() {
        return;
    }
    // toml_edit writes tables in the order of their place in the document, not of the array.
    // The tunnels take the places the old ones had, in the new order; tunnels beyond them go at
    // the end of the file.
    let mut places: Vec<isize> = old.iter().filter_map(|(_, t)| t.position()).collect();
    places.sort_unstable();
    let mut array = ArrayOfTables::new();
    for (index, tunnel) in tunnels.iter().enumerate() {
        let id = tunnel.id.to_string();
        let mut table = old
            .iter()
            .position(|(old_id, _)| *old_id == id)
            .map(|at| old.swap_remove(at).1)
            .unwrap_or_default();
        write_tunnel(&mut table, tunnel, &id);
        table.set_position(places.get(index).copied());
        array.push(table);
    }
    ssh.insert("tunnels", Item::ArrayOfTables(array));
}

fn with_id(table: Table) -> Option<(String, Table)> {
    let id = table.get("id")?.as_str()?.to_ascii_lowercase();
    Some((id, table))
}

fn write_tunnel(table: &mut Table, tunnel: &Tunnel, id: &str) {
    set_str(table, "id", Some(id));
    let (kind, target) = match &tunnel.forward {
        Forward::Local { to } => ("local", Some(to)),
        Forward::Remote { to } => ("remote", Some(to)),
        Forward::Socks => ("socks", None),
    };
    set_str(table, "kind", Some(kind));
    set_str(table, "listen_host", Some(&tunnel.listen.host.to_string()));
    set_int(
        table,
        "listen_port",
        Some(i64::from(tunnel.listen.port.get())),
    );
    set_str(
        table,
        "target_host",
        target.map(|t| t.host.to_string()).as_deref(),
    );
    set_int(
        table,
        "target_port",
        target.map(|t| i64::from(t.port.get())),
    );
    set_str(
        table,
        "description",
        tunnel.description.as_ref().map(Description::as_str),
    );
    let start = match tunnel.start {
        TunnelStart::WithSession => "with-session",
        TunnelStart::ByHand => "by-hand",
    };
    set_str(table, "start", Some(start));
    set_bool(table, "enabled", tunnel.enabled);
}

fn write_rdp(rdp: &mut Table, settings: &RdpSettings) {
    set_str(rdp, "domain", settings.domain.as_ref().map(Domain::as_str));
    set_or_folder(rdp, "credential", &settings.credential);
    let gateway = settings.gateway.as_ref();
    set_str(
        rdp,
        "gateway_host",
        gateway.map(|g| g.host.to_string()).as_deref(),
    );
    set_int(
        rdp,
        "gateway_port",
        gateway.and_then(|g| g.port).map(|p| i64::from(p.get())),
    );
    set_str(
        rdp,
        "gateway_credential",
        gateway
            .and_then(|g| g.credential.as_ref())
            .map(CredentialName::as_str),
    );
    let screen = match settings.screen {
        RdpScreen::FitWindow => "fit-window".to_owned(),
        RdpScreen::FullScreen => "full-screen".to_owned(),
        RdpScreen::Fixed(size) => format!("{}x{}", size.width(), size.height()),
    };
    set_str(rdp, "screen", Some(&screen));
    set_bool(rdp, "all_monitors", settings.all_monitors);
    set_bool(rdp, "share_clipboard", settings.share.clipboard);
    set_bool(rdp, "share_sound", settings.share.sound);
    set_bool(rdp, "share_folder", settings.share.folder);
    set_bool(rdp, "share_printers", settings.share.printers);
    set_bool(rdp, "share_smart_cards", settings.share.smart_cards);
    set_bool(rdp, "share_microphone", settings.share.microphone);
    set_str(
        rdp,
        "load_balance_info",
        settings
            .load_balance_info
            .as_ref()
            .map(LoadBalanceInfo::as_str),
    );
    set_bool(rdp, "admin_session", settings.admin_session);
    set_bool(rdp, "require_nla", settings.require_nla);
    // Read without case: an identifier written in capitals stays as it is.
    let layout = settings.keyboard_layout;
    let same_layout = rdp
        .get("keyboard_layout")
        .and_then(Item::as_str)
        .is_some_and(|text| KeyboardLayout::parse(text).ok() == layout);
    if layout.is_none() || !same_layout {
        let text = layout.map(|layout| layout.to_string());
        set_str(rdp, "keyboard_layout", text.as_deref());
    }
}

fn write_vnc(vnc: &mut Table, settings: &VncSettings) {
    set_or_folder(vnc, "credential", &settings.credential);
    set_bool(vnc, "scale_to_window", settings.scale_to_window);
    set_bool(vnc, "view_only", settings.view_only);
    set_bool(vnc, "clipboard", settings.clipboard);
    set_bool(vnc, "shared", settings.shared);
    set_bool(vnc, "require_encryption", settings.require_encryption);
    set_str(
        vnc,
        "ca_file",
        settings.ca_file.as_ref().map(CertificateFile::as_str),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u64 = 64 * 1024;

    const WEB_01: &str = r#"# Front end, managed by the web team.
format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "web-01"
protocol = "ssh"
host = "web-01.example.org"
port = 22 # moved from 2222 in May
user = "deploy"
notes = "Nginx front end"
colour = "blue" # a key from a newer Asya Connect

[ssh]
sign_in = "credential"
credential = "team-deploy"
keep_alive = 30
keep_alive_count = 3
forward_agent = false
forward_x11 = false
future_option = 3

[[ssh.tunnels]]
id = "0193b2c4-7d1e-7a3b-9c4d-000000000001"
kind = "local"
listen_host = "127.0.0.1"
listen_port = 5432
target_host = "db.example.org"
target_port = 5432
description = "The database, from here"
start = "with-session"
enabled = true
priority = "high"

[[ssh.tunnels]]
id = "0193b2c4-7d1e-7a3b-9c4d-000000000002"
kind = "socks"
listen_host = "127.0.0.1"
listen_port = 1080
start = "by-hand"
enabled = false
"#;

    #[test]
    fn a_full_file_reads_with_its_unknown_keys() {
        let parsed = parse_connection(WEB_01.as_bytes(), MAX).unwrap();
        let c = &parsed.value;
        assert_eq!(c.name.as_str(), "web-01");
        assert_eq!(c.port, Port::new(22).ok());
        let Settings::Ssh(ssh) = &c.settings else {
            unreachable!()
        };
        assert_eq!(
            ssh.sign_in,
            OrFolder::Own(SshSignIn::Credential(
                CredentialName::new("team-deploy").unwrap()
            ))
        );
        assert_eq!(ssh.tunnels.len(), 2);
        assert_eq!(ssh.tunnels[1].forward, Forward::Socks);
        assert_eq!(ssh.tunnels[1].listen.host.to_string(), "127.0.0.1");
        assert_eq!(
            parsed.unknown_keys,
            ["colour", "ssh.future_option", "ssh.tunnels[0].priority"]
        );
        assert!(parsed.warnings.is_empty());
    }

    #[test]
    fn an_unchanged_connection_is_written_back_byte_for_byte() {
        let parsed = parse_connection(WEB_01.as_bytes(), MAX).unwrap();
        assert_eq!(render_connection(&parsed.value, Some(WEB_01)), WEB_01);
    }

    #[test]
    fn defaults_a_file_leaves_out_are_written_explicitly() {
        let text = WEB_01.replacen(
            "listen_host = \"127.0.0.1\"\nlisten_port = 1080",
            "listen_port = 1080",
            1,
        );
        assert_eq!(text.matches("listen_host").count(), 1);
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        let written = render_connection(&parsed.value, Some(&text));
        assert_eq!(written.matches("listen_host = \"127.0.0.1\"").count(), 2);
        assert_eq!(
            parse_connection(written.as_bytes(), MAX).unwrap().value,
            parsed.value
        );
    }

    #[test]
    fn a_change_keeps_comments_unknown_keys_and_follows_tunnels_by_id() {
        let mut c = parse_connection(WEB_01.as_bytes(), MAX).unwrap().value;
        c.port = Port::new(2200).ok();
        let Settings::Ssh(ssh) = &mut c.settings else {
            unreachable!()
        };
        ssh.tunnels.reverse();
        ssh.sign_in = OrFolder::Own(SshSignIn::Agent);
        let text = render_connection(&c, Some(WEB_01));
        assert!(text.starts_with("# Front end, managed by the web team.\n"));
        assert!(
            text.contains("port = 2200 # moved from 2222 in May\n"),
            "{text}"
        );
        assert!(text.contains("colour = \"blue\" # a key from a newer Asya Connect"));
        assert!(text.contains("future_option = 3"));
        assert!(
            !text.contains("credential"),
            "the old sign-in's key is removed"
        );
        // `priority` followed its tunnel, now the second one.
        let reread = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(reread.value, c);
        assert_eq!(
            reread.unknown_keys,
            ["colour", "ssh.future_option", "ssh.tunnels[1].priority"]
        );
    }

    #[test]
    fn host_key_settings_are_read_kept_as_written_and_changed_one_by_one() {
        let text = WEB_01.replacen(
            "[ssh]\n",
            r#"[ssh]
host_key_alias = "web" # behind the load balancer
user_known_hosts = [
  "~/.ssh/known_hosts",
  '/srv/team/known_hosts', # the team's
]
global_known_hosts = [] # none
revoked_host_keys = []
"#,
            1,
        );
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        let file = |path: &str| HostKeyFile::new(path).unwrap();
        let mut c = parsed.value;
        let host_keys = |c: &mut Connection, edit: &dyn Fn(&mut HostKeySettings)| {
            let Settings::Ssh(ssh) = &mut c.settings else {
                unreachable!()
            };
            edit(&mut ssh.host_keys);
            ssh.host_keys.clone()
        };
        assert_eq!(
            host_keys(&mut c, &|_| {}),
            HostKeySettings {
                alias: Some(HostKeyAlias::new("web").unwrap()),
                user_known_hosts: Some(vec![
                    file("~/.ssh/known_hosts"),
                    file("/srv/team/known_hosts")
                ]),
                global_known_hosts: Some(Vec::new()),
                revoked: Vec::new(),
                accept_ssh_rsa: false,
            }
        );
        assert!(!parsed.unknown_keys.iter().any(|key| key.contains("host")));
        assert_eq!(render_connection(&c, Some(&text)), text);

        host_keys(&mut c, &|h| {
            h.user_known_hosts = None;
            h.global_known_hosts = Some(vec![file("/etc/ssh/team \"hosts\"")]);
            h.revoked = vec![file("~/.ssh/revoked"), file("/etc/ssh/revoked")];
        });
        let written = render_connection(&c, Some(&text));
        assert_eq!(parse_connection(written.as_bytes(), MAX).unwrap().value, c);
        assert!(written.contains("host_key_alias = \"web\" # behind the load balancer\n"));
        assert!(!written.contains("user_known_hosts"), "{written}");
        assert!(written.contains("team \"hosts\"") && written.contains("# none\n"));
        assert!(written.contains(r#"revoked_host_keys = ["~/.ssh/revoked", "/etc/ssh/revoked"]"#));
    }

    /// The top of a file, for the tests that write the rest.
    fn file(protocol: &str, rest: &str) -> String {
        format!(
            "format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0e\"\nname = \"x\"\n\
             protocol = \"{protocol}\"\nhost = \"192.0.2.10\"\n{rest}"
        )
    }

    fn read(text: &str) -> Connection {
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert!(parsed.unknown_keys.is_empty(), "{:?}", parsed.unknown_keys);
        parsed.value
    }

    #[test]
    fn what_is_left_to_the_folder_is_not_what_is_said_to_be_none() {
        for (protocol, none) in [
            ("ssh", "[ssh]\nsign_in = \"ask\"\n"),
            ("rdp", "[rdp]\ncredential = \"\"\n"),
            ("vnc", "[vnc]\ncredential = \"\"\n"),
        ] {
            let text = file(protocol, "");
            let left = read(&text);
            assert_eq!(left.user, OrFolder::Folder);
            assert_eq!(left.jump, OrFolder::Folder);
            let written = render_connection(&left, Some(&text));
            for key in ["user", "jump", "sign_in", "credential"] {
                assert!(!written.contains(key), "{written}");
            }
            assert_eq!(read(&written), left);

            let text = file(
                protocol,
                &format!("user = \"\"\njump = \"\" # direct\n{none}"),
            );
            let said = read(&text);
            assert_eq!(said.user, OrFolder::Own(None));
            assert_eq!(said.jump, OrFolder::Own(None));
            match &said.settings {
                Settings::Ssh(s) => assert_eq!(s.sign_in, OrFolder::Own(SshSignIn::Ask)),
                Settings::Rdp(s) => assert_eq!(s.credential, OrFolder::Own(None)),
                Settings::Vnc(s) => assert_eq!(s.credential, OrFolder::Own(None)),
            }
            let written = render_connection(&said, Some(&text));
            assert!(
                written.contains("user = \"\"\njump = \"\" # direct\n"),
                "{written}"
            );
            assert!(written.contains(none.lines().last().unwrap()), "{written}");
            assert_eq!(read(&written), said);
            assert_eq!(read(&render_connection(&said, None)), said);
        }
    }

    #[test]
    fn a_file_of_before_the_newer_keys_has_their_defaults() {
        let ssh = read(&file(
            "ssh",
            "[ssh]\nsign_in = \"agent\"\nforward_agent = true\n",
        ));
        let Settings::Ssh(ssh) = &ssh.settings else {
            unreachable!()
        };
        assert_eq!(ssh.keep_alive, KeepAlive::default());
        assert!(ssh.terminal_type.is_none() && ssh.start_folder.is_none());
        let rdp = read(&file("rdp", "[rdp]\nshare_folder = true\n"));
        let Settings::Rdp(rdp) = &rdp.settings else {
            unreachable!()
        };
        assert!(!rdp.share.microphone && !rdp.admin_session && !rdp.require_nla);
        let vnc = read(&file("vnc", "[vnc]\nview_only = true\n"));
        let Settings::Vnc(vnc) = &vnc.settings else {
            unreachable!()
        };
        assert!(vnc.shared && !vnc.require_encryption && vnc.ca_file.is_none());
    }

    #[test]
    fn full_x11_access_and_older_host_keys_are_written_only_when_on() {
        let ssh = |c: &mut Connection, edit: &dyn Fn(&mut SshSettings)| {
            let Settings::Ssh(ssh) = &mut c.settings else {
                unreachable!()
            };
            edit(ssh);
            (ssh.x11_full_access, ssh.host_keys.accept_ssh_rsa)
        };
        let text = file("ssh", "[ssh]\nforward_x11 = true\n");
        let mut c = read(&text);
        assert_eq!(ssh(&mut c, &|_| {}), (false, false));
        let plain = render_connection(&c, Some(&text));
        assert!(!plain.contains("x11_full_access") && !plain.contains("accept_ssh_rsa"));

        ssh(&mut c, &|s| {
            s.x11_full_access = true;
            s.host_keys.accept_ssh_rsa = true;
        });
        let on = render_connection(&c, Some(&text));
        assert!(on.contains("x11_full_access = true\n") && on.contains("accept_ssh_rsa = true\n"));
        assert_eq!(read(&on), c);
        let parsed = parse_connection(on.as_bytes(), MAX).unwrap();
        assert!(parsed.unknown_keys.is_empty());

        // Once there they are kept up to date.
        ssh(&mut c, &|s| {
            s.x11_full_access = false;
            s.host_keys.accept_ssh_rsa = false;
        });
        let off = render_connection(&c, Some(&on));
        assert!(off.contains("x11_full_access = false\n"));
        assert!(off.contains("accept_ssh_rsa = false\n"));

        // Without the windows, full access says nothing, and goes.
        let text = file("ssh", "[ssh]\nx11_full_access = true\n");
        let mut c = read(&text);
        assert_eq!(ssh(&mut c, &|_| {}), (false, false));
        assert!(!render_connection(&c, Some(&text)).contains("x11_full_access"));
        for line in ["x11_full_access = 1", "accept_ssh_rsa = \"yes\""] {
            let text = file("ssh", &format!("[ssh]\n{line}\n"));
            let error = parse_connection(text.as_bytes(), MAX).unwrap_err();
            assert!(matches!(error, FileError::WrongType { .. }), "{line}");
        }
    }

    #[test]
    fn the_keys_of_the_other_pages_are_read_and_kept_as_written() {
        for (protocol, rest) in [
            (
                "ssh",
                "[ssh]\nterminal_type = \"vt100\" # an old one\nstart_folder = \"/srv/www\"\n\
                 keep_alive = 0\nkeep_alive_count = 5\nforward_agent = false\nforward_x11 = false\n",
            ),
            (
                "rdp",
                "[rdp]\nscreen = \"fit-window\"\nall_monitors = false\nshare_clipboard = true\n\
                 share_sound = true\nshare_folder = false\nshare_printers = false\n\
                 share_smart_cards = false\nshare_microphone = true\n\
                 load_balance_info = \"tsv://MS Terminal Services Plugin.1.Farm\"\n\
                 admin_session = true\nrequire_nla = true\nkeyboard_layout = \"0001041F\"\n",
            ),
            (
                "vnc",
                "[vnc]\nscale_to_window = true\nview_only = false\nclipboard = false\n\
                 shared = false\nrequire_encryption = true\nca_file = '~/team-ca.pem'\n",
            ),
        ] {
            let text = file(protocol, rest);
            let c = read(&text);
            assert_eq!(render_connection(&c, Some(&text)), text);
            assert_eq!(read(&render_connection(&c, None)), c);
            match &c.settings {
                Settings::Ssh(ssh) => {
                    assert_eq!(ssh.terminal_type.as_ref().unwrap().as_str(), "vt100");
                    assert_eq!(ssh.start_folder.as_ref().unwrap().as_str(), "/srv/www");
                    assert_eq!(ssh.keep_alive, KeepAlive::new(0, 5).unwrap());
                }
                Settings::Rdp(rdp) => {
                    assert!(rdp.share.microphone && rdp.admin_session && rdp.require_nla);
                    assert_eq!(rdp.keyboard_layout, KeyboardLayout::new(0x0001_041f));
                    assert!(rdp.load_balance_info.is_some());
                }
                Settings::Vnc(vnc) => {
                    assert!(!vnc.shared && vnc.require_encryption);
                    assert_eq!(vnc.ca_file.as_ref().unwrap().as_str(), "~/team-ca.pem");
                }
            }
        }
    }

    #[test]
    fn the_keys_of_the_other_pages_are_checked() {
        let error = |protocol: &str, line: &str| {
            let text = file(protocol, &format!("[{protocol}]\n{line}\n"));
            parse_connection(text.as_bytes(), MAX).unwrap_err()
        };
        let invalid = |table: &str, key: &str, problem| FileError::Invalid {
            key: KeyPath::top(table).child(key),
            problem,
        };
        let range = |min, max| FieldProblem::NumberOutOfRange { min, max };
        for value in ["-1", "3601", "65536", "9223372036854775807"] {
            assert_eq!(
                error("ssh", &format!("keep_alive = {value}")),
                invalid("ssh", "keep_alive", range(0, 3600))
            );
        }
        for value in ["0", "101", "-5"] {
            assert_eq!(
                error("ssh", &format!("keep_alive_count = {value}")),
                invalid("ssh", "keep_alive_count", range(1, 100))
            );
        }
        assert!(matches!(
            error("ssh", "keep_alive = \"30\""),
            FileError::WrongType { .. }
        ));
        assert!(matches!(
            error("ssh", "terminal_type = \"../x\""),
            FileError::Invalid { .. }
        ));
        assert_eq!(
            error("rdp", "keyboard_layout = \"tr\""),
            invalid(
                "rdp",
                "keyboard_layout",
                FieldProblem::InvalidKeyboardLayout
            )
        );
        assert_eq!(
            error("rdp", "load_balance_info = \"a\\r\\nb\""),
            invalid("rdp", "load_balance_info", FieldProblem::ControlCharacter)
        );
        assert_eq!(
            error("vnc", "ca_file = \"ca.pem\""),
            invalid("vnc", "ca_file", FieldProblem::NotAbsolutePath)
        );
        assert_eq!(
            error("vnc", "ca_file = '\\\\server.example.com\\share\\ca.pem'"),
            invalid("vnc", "ca_file", FieldProblem::NetworkPath)
        );
    }

    #[test]
    fn paths_of_windows_are_kept_as_written_and_of_other_computers_refused() {
        let text = |path: &str| {
            format!(
                "format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d\"\nname = \"web\"\n\
                 protocol = \"ssh\"\nhost = \"192.0.2.1\"\n\n[ssh]\nsign_in = \"key-file\"\n\
                 key_file = '{path}'\nuser_known_hosts = ['{path}']\n"
            )
        };
        for path in [r"C:\Users\alice\.ssh\id_ed25519", "D:/keys/id_ed25519"] {
            let parsed = parse_connection(text(path).as_bytes(), MAX).unwrap();
            let Settings::Ssh(ssh) = &parsed.value.settings else {
                panic!("SSH");
            };
            assert!(
                matches!(&ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(p)) if p.as_str() == path)
            );
            let written = render_connection(&parsed.value, None);
            assert_eq!(
                parse_connection(written.as_bytes(), MAX).unwrap().value,
                parsed.value
            );
        }
        for path in [
            r"\\server.example.com\share\id",
            "//server.example.com/share/id",
            r"\\?\C:\id",
            r"\\.\pipe\x",
        ] {
            assert!(
                matches!(
                    parse_connection(text(path).as_bytes(), MAX),
                    Err(FileError::Invalid {
                        problem: FieldProblem::NetworkPath,
                        ..
                    })
                ),
                "{path}"
            );
        }
    }

    #[test]
    fn a_folder_s_defaults_are_read_changed_and_taken_away() {
        let text = r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0f"
name = "Production"

[defaults]
user = "deploy" # everywhere
sign_in = "credential"
credential = "team-deploy"
jump = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0e"
terminal = "dark"
"#;
        let parsed = parse_folder(text.as_bytes(), MAX, "prod").unwrap();
        assert_eq!(parsed.unknown_keys, ["defaults.terminal"]);
        let mut folder = parsed.value;
        assert_eq!(folder.defaults.user.named().unwrap().as_str(), "deploy");
        assert!(matches!(
            &folder.defaults.sign_in,
            OrFolder::Own(SshSignIn::Credential(name)) if name.as_str() == "team-deploy"
        ));
        assert!(folder.defaults.jump.named().is_some());
        assert_eq!(render_folder(&folder, Some(text)), text);

        folder.defaults.user = OrFolder::Own(None);
        folder.defaults.sign_in = OrFolder::Own(SshSignIn::KeyFile(
            KeyFilePath::new("~/.ssh/id_ed25519").unwrap(),
        ));
        folder.defaults.jump = OrFolder::Folder;
        let written = render_folder(&folder, Some(text));
        assert!(written.contains("user = \"\" # everywhere\n"), "{written}");
        assert!(written.contains("terminal = \"dark\""));
        assert!(!written.contains("credential") && !written.contains("jump"));
        let again = parse_folder(written.as_bytes(), MAX, "prod").unwrap();
        assert_eq!(again.value, folder);

        // Nothing said any more: the table stays for the key of a newer version alone.
        folder.defaults = FolderDefaults::default();
        let written = render_folder(&folder, Some(text));
        assert!(written.contains("[defaults]\nterminal"), "{written}");
        let own = text.replace("terminal = \"dark\"\n", "");
        assert!(!render_folder(&folder, Some(&own)).contains("defaults"));
        assert!(!render_folder(&folder, None).contains("defaults"));
        // And a file that never had one gets none.
        let plain =
            "format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0f\"\nname = \"Production\"\n";
        assert_eq!(render_folder(&folder, Some(plain)), plain);
    }

    #[test]
    fn a_folder_s_defaults_are_checked() {
        let error = |line: &str| {
            let text = format!(
                "format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0f\"\n[defaults]\n{line}\n"
            );
            parse_folder(text.as_bytes(), MAX, "prod").unwrap_err()
        };
        let key = |key: &str| KeyPath::top("defaults").child(key);
        assert_eq!(
            error("sign_in = \"credential\""),
            FileError::Missing {
                key: key("credential")
            }
        );
        assert_eq!(
            error("user = \"a b\""),
            FileError::Invalid {
                key: key("user"),
                problem: FieldProblem::UnsafeUserName,
            }
        );
        assert_eq!(
            error("jump = \"bastion\""),
            FileError::Invalid {
                key: key("jump"),
                problem: FieldProblem::InvalidId,
            }
        );
        let text = "format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0f\"\ndefaults = 1\n";
        assert!(matches!(
            parse_folder(text.as_bytes(), MAX, "prod"),
            Err(FileError::WrongType { .. })
        ));
    }

    #[test]
    fn the_id_of_a_file_that_cannot_be_used_is_still_read() {
        let id = ConnectionId::parse("0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d").unwrap();
        let broken = [
            WEB_01.replacen("port = 22", "port = 0", 1),
            WEB_01.replacen("format = 1", "format = 2", 1),
            WEB_01.replacen("protocol = \"ssh\"", "", 1),
        ];
        for text in broken {
            assert!(parse_connection(text.as_bytes(), MAX).is_err());
            assert_eq!(connection_id_in(text.as_bytes()), Some(id));
        }
        for bytes in [
            &b"id = "[..],
            b"\xff",
            b"id = 1",
            b"id = \"x\"",
            b"format = 1",
        ] {
            assert_eq!(connection_id_in(bytes), None);
        }
    }

    #[test]
    fn host_key_settings_are_checked() {
        let read = |line: &str| {
            let text = WEB_01.replacen("[ssh]\n", &format!("[ssh]\n{line}\n"), 1);
            parse_connection(text.as_bytes(), MAX).unwrap_err()
        };
        let ssh = |key: &str| KeyPath::top("ssh").child(key);
        assert!(matches!(
            read("host_key_alias = \"*.example.org\""),
            FileError::Invalid { key, problem: FieldProblem::InvalidCharacter { .. } }
                if key == ssh("host_key_alias")
        ));
        assert_eq!(
            read("user_known_hosts = [\"/a\", \"none\"]"),
            FileError::Invalid {
                key: ssh("user_known_hosts").index(1),
                problem: FieldProblem::NotAbsolutePath,
            }
        );
        let expected = "a list of paths in quotes";
        assert_eq!(
            read("global_known_hosts = \"/a\""),
            FileError::WrongType {
                key: ssh("global_known_hosts"),
                expected,
            }
        );
        assert_eq!(
            read("revoked_host_keys = [\"/a\", 1]"),
            FileError::WrongType {
                key: ssh("revoked_host_keys").index(1),
                expected,
            }
        );
        let max = asya_connect_model::MAX_HOST_KEY_FILES;
        assert_eq!(
            read(&format!(
                "revoked_host_keys = [{}]",
                "\"/a\", ".repeat(max + 1)
            )),
            FileError::Check(vec![asya_connect_model::FieldError::new(
                asya_connect_model::Field::RevokedHostKeys,
                FieldProblem::TooMany { max },
            )])
        );
    }

    #[test]
    fn changing_the_protocol_drops_the_old_table() {
        let mut c = parse_connection(WEB_01.as_bytes(), MAX).unwrap().value;
        c.settings = Protocol::Vnc.default_settings();
        let text = render_connection(&c, Some(WEB_01));
        assert!(!text.contains("[ssh]") && !text.contains("tunnels") && text.contains("[vnc]"));
        assert_eq!(parse_connection(text.as_bytes(), MAX).unwrap().value, c);
    }

    #[test]
    fn inline_and_dotted_tables_are_read_and_rewritten() {
        let text = r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "kiosk"
protocol = "vnc"
host = "192.0.2.7"
vnc = { view_only = true, extra = 1 }
"#;
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(parsed.unknown_keys, ["vnc.extra"]);
        let written = render_connection(&parsed.value, Some(text));
        let again = parse_connection(written.as_bytes(), MAX).unwrap();
        assert_eq!(again.value, parsed.value);
        assert_eq!(again.unknown_keys, ["vnc.extra"]);

        let dotted = text.replace(
            "vnc = { view_only = true, extra = 1 }",
            "vnc.view_only = true",
        );
        let parsed = parse_connection(dotted.as_bytes(), MAX).unwrap();
        let Settings::Vnc(vnc) = &parsed.value.settings else {
            unreachable!()
        };
        assert!(vnc.view_only);
    }

    #[test]
    fn errors_name_their_key() {
        let cases: &[(&str, &str, FileError)] = &[
            (
                "port = 22",
                "port = 0",
                FileError::Invalid {
                    key: KeyPath::top("port"),
                    problem: FieldProblem::PortOutOfRange,
                },
            ),
            (
                "port = 22",
                "port = \"22\"",
                FileError::WrongType {
                    key: KeyPath::top("port"),
                    expected: "a whole number",
                },
            ),
            (
                "format = 1",
                "format = 2",
                FileError::UnsupportedFormat { found: 2 },
            ),
            (
                "protocol = \"ssh\"",
                "protocol = \"telnet\"",
                FileError::UnknownValue {
                    key: KeyPath::top("protocol"),
                    allowed: "ssh, rdp, vnc",
                },
            ),
            (
                "host = \"web-01.example.org\"",
                "host = \"web 01\"",
                FileError::Invalid {
                    key: KeyPath::top("host"),
                    problem: FieldProblem::InvalidHostLabel,
                },
            ),
            (
                "credential = \"team-deploy\"",
                "",
                FileError::Missing {
                    key: KeyPath::top("ssh").child("credential"),
                },
            ),
            (
                "listen_port = 1080",
                "listen_port = 5432",
                FileError::Check(vec![asya_connect_model::FieldError::new(
                    asya_connect_model::Field::Tunnel {
                        index: 1,
                        part: asya_connect_model::TunnelField::ListenPort,
                    },
                    FieldProblem::DuplicateListener,
                )]),
            ),
            (
                "name = \"web-01\"",
                "name = \"web\\u001b[2J\"",
                FileError::Invalid {
                    key: KeyPath::top("name"),
                    problem: FieldProblem::ControlCharacter,
                },
            ),
            (
                "listen_port = 1080",
                "listen_port = 1080\ntarget_port = 1",
                FileError::Needs {
                    key: KeyPath::top("ssh")
                        .child("tunnels")
                        .index(1)
                        .child("target_port"),
                    needs: "kind = \"local\" or \"remote\"",
                },
            ),
        ];
        for (from, to, expected) in cases {
            let text = WEB_01.replacen(from, to, 1);
            assert_eq!(
                parse_connection(text.as_bytes(), MAX).as_ref().err(),
                Some(expected),
                "{to}"
            );
        }
    }

    #[test]
    fn size_utf8_and_syntax_are_checked_first() {
        let big = format!("format = 1\nnotes = \"{}\"\n", "x".repeat(70_000));
        assert_eq!(
            parse_connection(big.as_bytes(), MAX),
            Err(FileError::TooLarge { max: MAX })
        );
        assert_eq!(
            parse_connection(b"format = 1\n\xff", MAX),
            Err(FileError::NotUtf8)
        );
        assert_eq!(
            parse_connection(b"name = \"x\"", MAX),
            Err(FileError::NoFormat)
        );
        let Err(FileError::Syntax { line, .. }) = parse_connection(b"format = 1\nname = \n", MAX)
        else {
            unreachable!()
        };
        assert_eq!(line, 2);
        let deep = format!(
            "format = 1\nx = {}{}\n",
            "[".repeat(10_000),
            "]".repeat(10_000)
        );
        assert!(matches!(
            parse_connection(deep.as_bytes(), MAX),
            Err(FileError::Syntax { .. })
        ));
    }

    #[test]
    fn unknown_keys_are_listed_plainly_and_unambiguously() {
        let text = format!(
            "{}{}",
            r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "web"
protocol = "ssh"
host = "example.org"
"#,
            "\"\\u202eevil\\n\\u001b[2Jx\" = 1\n\"api\\u0000token\" = 1\n\"a.b\" = 1\nplain_key-2 = 1\n\"q\\\"uote\" = 1\n\"\" = 1\n[ssh]\n\"x[0]\" = 1\n"
        );
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(
            parsed.unknown_keys,
            [
                "\"\u{FFFD}evil\u{FFFD}\u{FFFD}[2Jx\"",
                "\"api\u{FFFD}token\"",
                "\"a.b\"",
                "plain_key-2",
                "\"q\\\"uote\"",
                "\"\"",
                "ssh.\"x[0]\"",
            ]
        );
        for key in &parsed.unknown_keys {
            assert!(asya_connect_model::is_plain_line(key), "{key:?}");
        }
        // The NUL does not hide the secret word.
        assert_eq!(
            parsed.warnings,
            [FileWarning::SecretLikeKey("\"api\u{FFFD}token\"".into())]
        );
    }

    #[test]
    fn parser_messages_are_plain() {
        assert_eq!(plain_message(" duplicate key\n"), "duplicate key");
        assert_eq!(
            plain_message("a\u{1b}[2Jb\u{202e}"),
            "a\u{FFFD}[2Jb\u{FFFD}"
        );
        assert_eq!(plain_message(&"x".repeat(500)).chars().count(), 200);
        let error = parse_connection(
            b"format = 1\n\"\\u001b[31mEVIL\" = 1\n\"\\u001b[31mEVIL\" = 2\n",
            MAX,
        )
        .unwrap_err();
        let shown = error.to_string();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains("EVIL"),
            "{shown}"
        );
    }

    #[test]
    fn secret_like_notes_and_commands_are_warned_about() {
        let text = r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "web"
protocol = "ssh"
host = "example.org"
notes = "root password=hunter2"

[ssh]
proxy_command = "sshpass -p hunter2 ssh -W %h:%p jump.example.org"
"#;
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(
            parsed.warnings,
            [
                FileWarning::SecretLikeValue("notes".into()),
                FileWarning::SecretLikeValue("ssh.proxy_command".into())
            ]
        );
        let shown = format!("{:?}{}", parsed.warnings, parsed.warnings[0]);
        assert!(!shown.contains("hunter2"));
        let folder = parse_folder(
            b"format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0f\"\nnotes = \"-----BEGIN PRIVATE KEY-----\"\n",
            MAX,
            "prod",
        )
        .unwrap();
        assert_eq!(
            folder.warnings,
            [FileWarning::SecretLikeValue("notes".into())]
        );
    }

    #[test]
    fn secret_like_keys_are_reported_without_their_value() {
        let text = WEB_01.replacen(
            "[ssh]\n",
            "[ssh]\npassword = \"hunter2\"\nprivate_key_data = \"x\"\n",
            1,
        );
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(
            parsed.warnings,
            [
                FileWarning::SecretLikeKey("ssh.password".into()),
                FileWarning::SecretLikeKey("ssh.private_key_data".into())
            ]
        );
        assert!(!format!("{:?}{}", parsed.warnings, parsed.warnings[0]).contains("hunter2"));
        for key in [
            "token",
            "api_key",
            "API-Key",
            "API.KEY",
            "api\0token",
            "vaultToken",
            "passwd",
            "ssh_passphrase",
            "PrivateKey",
            "sshPrivateKeyData",
            "\u{202e}password",
        ] {
            assert!(is_secret_like(key), "{key}");
        }
        for key in [
            "printers",
            "tokenizer_mode",
            "pinned",
            "colour",
            "secretary",
        ] {
            assert!(!is_secret_like(key), "{key}");
        }
    }

    #[test]
    fn rdp_and_folder_files() {
        let text = r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0e"
name = "win-jump"
protocol = "rdp"
host = "win-jump.example.org"
user = "operator"

[rdp]
domain = "EXAMPLE"
credential = "win-operator"
screen = "1920x1080"
share_folder = true
"#;
        let c = parse_connection(text.as_bytes(), MAX).unwrap().value;
        let Settings::Rdp(rdp) = &c.settings else {
            unreachable!()
        };
        assert_eq!(
            rdp.screen,
            RdpScreen::Fixed(ScreenSize::new(1920, 1080).unwrap())
        );
        assert!(rdp.share.folder && rdp.share.clipboard);
        for bad in [
            "\"1920x\"",
            "\"x1080\"",
            "\"19200x1080\"",
            "\"+1920x1080\"",
            "\"big\"",
        ] {
            let t = text.replace("\"1920x1080\"", bad);
            assert!(parse_connection(t.as_bytes(), MAX).is_err(), "{bad}");
        }
        let t = text.replace("screen", "gateway_port = 443\nscreen");
        assert!(matches!(
            parse_connection(t.as_bytes(), MAX),
            Err(FileError::Needs { .. })
        ));

        let folder = "format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0f\"\n";
        let parsed = parse_folder(folder.as_bytes(), MAX, "Production").unwrap();
        assert_eq!(parsed.value.name.as_str(), "Production");
        let written = render_folder(&parsed.value, Some(folder));
        assert_eq!(
            parse_folder(written.as_bytes(), MAX, "other")
                .unwrap()
                .value,
            parsed.value
        );
    }
}
