//! Places the settings name: the folders that are sources, and where a credential's name leads.

use std::collections::BTreeMap;

use asya_connect_model::{
    CredentialKind, CredentialName, FieldName, KeyPath, KvPath, Name, SourceId, UserName,
    VaultMount,
};
use toml_edit::{ArrayOfTables, Document, DocumentMut, Item, Table, TableLike, Value};

use crate::error::{ProblemKind, SettingsError};
use crate::format::{Reader, Settings, set, table_mut};
use crate::values::{FullPath, Setting, text};

/// A folder that holds connections (a source, ARCHITECTURE section 3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    /// Its local id, by which local state knows it. It stays when the folder is renamed or moved.
    pub id: SourceId,
    /// Its name in the list.
    pub name: Name,
    /// The folder.
    pub folder: FullPath,
}

/// Where a credential's name leads, when that is not the entry of this name in the user's own vault.
/// It says where to look and holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialPlace {
    /// Ask at every connection.
    Ask,
    /// A secret in HashiCorp Vault or OpenBao, read at each use and never copied.
    HashiCorpVault(Box<KvPlace>),
    /// The file says something this version cannot read. The name leads nowhere then: to look in the
    /// own vault instead would use another credential than the user chose.
    NotUnderstood,
}

/// A secret of a KV version 2 mount, and which of its fields are what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvPlace {
    /// The mount; `None` for the one set for the server
    /// ([`crate::HashiCorpVault::kv_mount`]).
    pub mount: Option<VaultMount>,
    /// Where it is in the mount.
    pub path: KvPath,
    /// What it is.
    pub kind: CredentialKind,
    /// The field with the password, key, passphrase or token.
    pub field: FieldName,
    /// The field with the user name.
    pub user_field: Option<FieldName>,
    /// The user name, when no field has it. Used when a connection gives none.
    pub user: Option<UserName>,
    /// For a key: the field with its passphrase.
    pub passphrase_field: Option<FieldName>,
    /// For a passphrase: the key file it opens.
    pub key_file: Option<KeyPath>,
}

impl KvPlace {
    /// A secret at `path` in the server's own mount, whose `field` is a `kind`.
    pub fn new(path: KvPath, kind: CredentialKind, field: FieldName) -> Self {
        Self {
            mount: None,
            path,
            kind,
            field,
            user_field: None,
            user: None,
            passphrase_field: None,
            key_file: None,
        }
    }
}

const SOURCE: &str = "source";
const CREDENTIALS: &str = "credentials";

/// The `[[source]]` entries, in the file's order.
pub(crate) fn read_sources(reader: &mut Reader<'_>) -> Vec<SourceEntry> {
    let Some(item) = reader.root().get(SOURCE) else {
        return Vec::new();
    };
    // An empty list has no tables, and is not one of them.
    if item.as_array().is_some_and(toml_edit::Array::is_empty) {
        return Vec::new();
    }
    let Ok(tables) = item.clone().into_array_of_tables() else {
        reader.problem(
            SOURCE.to_owned(),
            item,
            ProblemKind::WrongType {
                expected: "written as [[source]]",
            },
        );
        return Vec::new();
    };
    let mut sources: Vec<SourceEntry> = Vec::new();
    for (at, table) in tables.iter().enumerate() {
        let name = format!("{SOURCE}[{}]", at + 1);
        let whole = Item::Table(table.clone());
        let mut required =
            |key: &'static str| reader.required(&name, &whole, table as &dyn TableLike, key);
        // Every one is looked at, so that all problems are told at once.
        let (id, shown, folder) = (required("id"), required("name"), required("folder"));
        let id = id.and_then(|item| reader.read::<SourceId>(&format!("{name}.id"), item));
        let shown = shown.and_then(|item| reader.read::<Name>(&format!("{name}.name"), item));
        let folder =
            folder.and_then(|item| reader.read::<FullPath>(&format!("{name}.folder"), item));
        let (Some(id), Some(shown), Some(folder)) = (id, shown, folder) else {
            continue;
        };
        if sources.iter().any(|source| source.id == id) {
            reader.problem(format!("{name}.id"), &whole, ProblemKind::SameId);
            continue;
        }
        sources.push(SourceEntry {
            id,
            name: shown,
            folder,
        });
    }
    sources
}

/// Writes what is different between two lists of sources: each is known by its id, a new one goes to
/// the end, and the order of those there are stays.
pub(crate) fn write_sources(
    document: &mut DocumentMut,
    now: &[SourceEntry],
    was: &[SourceEntry],
    touched: bool,
) -> Result<(), SettingsError> {
    if now == was {
        // What is no list was told as a problem, and is given up with the setting.
        let odd = |item: &Item| item.clone().into_array_of_tables().is_err();
        if touched && now.is_empty() && document.get(SOURCE).is_some_and(odd) {
            document.remove(SOURCE);
        }
        return Ok(());
    }
    let item = document.entry(SOURCE).or_insert(Item::None);
    let mut tables = std::mem::take(item)
        .into_array_of_tables()
        .unwrap_or_else(|_| ArrayOfTables::new());
    let id_of = |table: &Table| SourceId::parse(table.get("id")?.as_str()?).ok();
    tables.retain(|table| {
        // One that could not be read is not the caller's to remove.
        id_of(table).is_none_or(|id| {
            was.iter().all(|source| source.id != id) || now.iter().any(|source| source.id == id)
        })
    });
    for source in now {
        if was.contains(source) {
            continue;
        }
        let folder = source.folder.write().ok_or(SettingsError::NotWritable {
            table: SOURCE,
            key: "folder",
        })?;
        let values = [
            ("id", source.id.write()),
            ("name", source.name.write()),
            ("folder", Some(folder)),
        ];
        let at = tables
            .iter()
            .position(|table| id_of(table) == Some(source.id));
        let mut new = Table::new();
        let table = match at.and_then(|at| tables.get_mut(at)) {
            Some(table) => table,
            None => &mut new,
        };
        for (key, value) in values {
            set(table, key, value);
        }
        if at.is_none() {
            tables.push(new);
        }
    }
    if tables.is_empty() {
        document.remove(SOURCE);
    } else {
        // In place, so that a comment above the key stays.
        *document.entry(SOURCE).or_insert(Item::None) = Item::ArrayOfTables(tables);
    }
    Ok(())
}

/// The `[credentials."name"]` tables. `None` when `credentials` is no table, so that nobody knows which
/// names it was about.
pub(crate) fn read_credentials(
    reader: &mut Reader<'_>,
) -> Option<BTreeMap<CredentialName, CredentialPlace>> {
    let mut places = BTreeMap::new();
    if !reader.root().contains_key(CREDENTIALS) {
        return Some(places);
    }
    let table = reader.table(CREDENTIALS)?;
    for (key, item) in table.iter() {
        let shown = format!(
            "{CREDENTIALS}.\"{}\"",
            asya_connect_model::sanitize_line(key)
        );
        match CredentialName::new(key) {
            Ok(name) => {
                let place = read_place(reader, &shown, item);
                places.insert(name, place.unwrap_or(CredentialPlace::NotUnderstood));
            }
            Err(problem) => reader.problem(shown, item, problem.into()),
        }
    }
    Some(places)
}

/// The names a file that cannot be used says something about, as far as they can be found, and whether
/// there can be more. Only to tell the user which names were lost; where they led is not looked at.
pub(crate) fn names_in_damaged(text: &str) -> (Vec<CredentialName>, bool) {
    let mut found = Vec::new();
    if let Ok(document) = Document::parse(text) {
        // Of a newer version, perhaps.
        let credentials = document.get(CREDENTIALS);
        let table = credentials.and_then(Item::as_table_like);
        found.extend(table.into_iter().flat_map(names));
        return (found, credentials.is_some() && table.is_none());
    }
    // Line by line: most are good, as one wrong one is enough to lose the file.
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        let header = line.starts_with('[');
        if header {
            inside = false;
        }
        if !(inside || line.contains(CREDENTIALS)) {
            continue;
        }
        let Some(line) = parse_line(line) else {
            continue;
        };
        if inside {
            found.extend(names(line.as_table()));
        } else if let Some(table) = line.get(CREDENTIALS).and_then(Item::as_table_like) {
            inside = header && table.is_empty();
            found.extend(names(table));
        }
    }
    (found, true)
}

/// One line as a document of its own; when its value is what is wrong, with another one.
fn parse_line(line: &str) -> Option<DocumentMut> {
    let parse = |text: &str| Document::parse(text).ok().map(Document::into_mut);
    parse(line).or_else(|| parse(&format!("{}= 0", line.split_once('=')?.0)))
}

fn names(table: &dyn TableLike) -> Vec<CredentialName> {
    let keys = table.iter().map(|(key, _)| key);
    keys.filter_map(|key| CredentialName::new(key).ok())
        .collect()
}

fn read_place(reader: &mut Reader<'_>, name: &str, item: &Item) -> Option<CredentialPlace> {
    let Some(table) = item.as_table_like() else {
        reader.problem(
            name.to_owned(),
            item,
            ProblemKind::WrongType {
                expected: "a table",
            },
        );
        return None;
    };
    let from = reader.required(name, item, table, "from")?;
    match text(from, "a word in quotes") {
        Ok("ask") => return Some(CredentialPlace::Ask),
        Ok("hashicorp-vault") => {}
        Ok(_) => {
            let words = "\"ask\", \"hashicorp-vault\"".to_owned();
            reader.problem(
                format!("{name}.from"),
                from,
                ProblemKind::UnknownWord { words },
            );
            return None;
        }
        Err(problem) => {
            reader.problem(format!("{name}.from"), from, problem);
            return None;
        }
    }
    let path = reader.required(name, item, table, "path")?;
    let kind = reader.required(name, item, table, "kind")?;
    let field = reader.required(name, item, table, "field")?;
    Some(CredentialPlace::HashiCorpVault(Box::new(KvPlace {
        path: reader.read(&format!("{name}.path"), path)?,
        kind: reader.read(&format!("{name}.kind"), kind)?,
        field: reader.read(&format!("{name}.field"), field)?,
        mount: optional(reader, name, table, "mount")?,
        user_field: optional(reader, name, table, "user_field")?,
        user: optional(reader, name, table, "user")?,
        passphrase_field: optional(reader, name, table, "passphrase_field")?,
        key_file: optional(reader, name, table, "key_file")?,
    })))
}

/// The value under `key`, or none; `None` when there is one that cannot be read.
fn optional<T: Setting>(
    reader: &mut Reader<'_>,
    name: &str,
    table: &dyn TableLike,
    key: &str,
) -> Option<Option<T>> {
    match table.get(key) {
        None => Some(None),
        Some(item) => reader.read(&format!("{name}.{key}"), item).map(Some),
    }
}

/// Writes the credentials that are different.
pub(crate) fn write_credentials(
    document: &mut DocumentMut,
    now: &Settings,
    was: &Settings,
) -> Result<(), SettingsError> {
    match (was.credentials_unknown, now.credentials_unknown) {
        // What is there is given up: the user said so.
        (true, false) if now.credentials.is_empty() => {
            document.remove(CREDENTIALS);
        }
        (false, true) => {
            return Err(SettingsError::NotWritable {
                table: CREDENTIALS,
                key: "from",
            });
        }
        (true, true) if now.credentials != was.credentials => {
            return Err(SettingsError::CredentialsUnknown);
        }
        _ => {}
    }
    let (now, was) = (&now.credentials, &was.credentials);
    if now == was {
        return Ok(());
    }
    if !document.contains_key(CREDENTIALS) {
        // Only `[credentials."name"]` is written, without a `[credentials]` of its own.
        let mut table = Table::new();
        table.set_implicit(true);
        document.insert(CREDENTIALS, Item::Table(table));
    }
    let credentials = table_mut(document.as_table_mut(), CREDENTIALS);
    for name in was.keys().filter(|name| !now.contains_key(*name)) {
        credentials.remove(name.as_str());
    }
    for (name, place) in now {
        if was.get(name) == Some(place) {
            continue;
        }
        let kv = match place {
            CredentialPlace::Ask => None,
            CredentialPlace::HashiCorpVault(kv) => Some(kv),
            CredentialPlace::NotUnderstood => {
                return Err(SettingsError::NotWritable {
                    table: CREDENTIALS,
                    key: "from",
                });
            }
        };
        let values: [(&str, Option<Value>); 9] = [
            (
                "from",
                Some(Value::from(if kv.is_some() {
                    "hashicorp-vault"
                } else {
                    "ask"
                })),
            ),
            ("mount", kv.and_then(|kv| kv.mount.write())),
            ("path", kv.and_then(|kv| kv.path.write())),
            ("kind", kv.and_then(|kv| kv.kind.write())),
            ("field", kv.and_then(|kv| kv.field.write())),
            ("user_field", kv.and_then(|kv| kv.user_field.write())),
            ("user", kv.and_then(|kv| kv.user.write())),
            (
                "passphrase_field",
                kv.and_then(|kv| kv.passphrase_field.write()),
            ),
            ("key_file", kv.and_then(|kv| kv.key_file.write())),
        ];
        let table = table_mut(&mut *credentials, name.as_str());
        for (key, value) in values {
            set(&mut *table, key, value);
        }
    }
    Ok(())
}
