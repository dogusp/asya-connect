//! Places the settings name: the folders that are sources, and where a credential's name leads.

use std::collections::BTreeMap;

use asya_connect_model::{
    CredentialName, FieldProblem, KeyPath, Name, SourceId, UserName, VaultMount, is_plain_line,
};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, TableLike, Value};

use crate::error::{Problem, ProblemKind, SettingsError};
use crate::format::{Reader, set, table_mut};
use crate::values::{FullPath, Setting, text, text_settings, words};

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

text_settings!(Name, KeyPath, KvPath, FieldName);

/// The path of a secret inside its mount (`ops/prod-admin`): 1 to 4,096 characters, in parts between
/// `/` of which none is empty, `.` or `..`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KvPath(String);

impl KvPath {
    /// The most characters.
    pub const MAX_CHARS: usize = 4096;

    /// A path, checked.
    pub fn new(path: impl Into<String>) -> Result<Self, FieldProblem> {
        let path = line(path.into(), Self::MAX_CHARS)?;
        if path.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return Err(FieldProblem::InvalidCharacter {
                allowed: "names with one / between them",
            });
        }
        Ok(Self(path))
    }

    /// The path.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The name of a field of a secret (`password`): 1 to 256 characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldName(String);

impl FieldName {
    /// The most characters.
    pub const MAX_CHARS: usize = 256;

    /// A name, checked.
    pub fn new(name: impl Into<String>) -> Result<Self, FieldProblem> {
        line(name.into(), Self::MAX_CHARS).map(Self)
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn line(text: String, max: usize) -> Result<String, FieldProblem> {
    if text.is_empty() {
        Err(FieldProblem::Empty)
    } else if text.chars().nth(max).is_some() {
        Err(FieldProblem::TooLong { max })
    } else if !is_plain_line(&text) {
        Err(FieldProblem::InvalidCharacter {
            allowed: "visible characters on one line",
        })
    } else {
        Ok(text)
    }
}

words! {
    /// What a credential is.
    CredentialKind {
        /// A password.
        Password = "password",
        /// An SSH private key.
        SshKey = "ssh-key",
        /// The passphrase of a key that is kept elsewhere.
        KeyPassphrase = "key-passphrase",
        /// A token.
        Token = "token",
    }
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
) -> Result<(), SettingsError> {
    if now == was {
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

/// The `[credentials."name"]` tables.
pub(crate) fn read_credentials(
    reader: &mut Reader<'_>,
) -> BTreeMap<CredentialName, CredentialPlace> {
    let mut places = BTreeMap::new();
    let Some(table) = reader.table(CREDENTIALS) else {
        return places;
    };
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
    places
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
    now: &BTreeMap<CredentialName, CredentialPlace>,
    was: &BTreeMap<CredentialName, CredentialPlace>,
) -> Result<(), SettingsError> {
    if now == was {
        return Ok(());
    }
    let new = !document.contains_key(CREDENTIALS);
    let credentials = table_mut(document.as_table_mut(), CREDENTIALS);
    if new {
        // Only `[credentials."name"]` is written, without a `[credentials]` of its own.
        credentials.set_implicit(true);
    }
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
        let table = table_mut(credentials, name.as_str());
        for (key, value) in values {
            set(table, key, value);
        }
    }
    Ok(())
}

/// Used by the reader to say what is missing in `whole`.
pub(crate) fn missing(name: &str, line: Option<usize>, key: &'static str) -> Problem {
    Problem {
        key: name.to_owned(),
        line,
        kind: ProblemKind::Missing { key },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_fields_are_names_in_one_line() {
        for good in ["prod-admin", "ops/prod-admin", "a b/ü"] {
            assert!(KvPath::new(good).is_ok(), "{good}");
        }
        for bad in ["", "/ops", "ops/", "ops//x", "../x", "ops/./x", "a\nb"] {
            assert!(KvPath::new(bad).is_err(), "{bad:?}");
        }
        assert!(KvPath::new("a".repeat(4097)).is_err());
        assert!(FieldName::new("password").is_ok());
        assert!(FieldName::new("").is_err());
        assert!(FieldName::new("a\u{202E}b").is_err());
        assert!(FieldName::new("a".repeat(257)).is_err());
    }
}
