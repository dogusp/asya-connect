//! Remote Desktop Manager exports: the `.rdm` XML export (`<ArrayOfConnection>` of
//! `<Connection>` entries, as RDM writes it without a master key) and the JSON form RDM imports
//! and documents (`{"Connections": [ … ]}`, "JSON import strategies and file format").
//!
//! Devolutions does not publish a schema; it says the field list is open and that default
//! values are left out. What is read is what its documentation and its own sample files show:
//! `ConnectionType` (`RDPConfigured`, the default; `SSHShell`; `VNC`; `Group` for a folder;
//! `Credential` for a credential entry), `Name`, `Group` (the folder path, parts split by `\`),
//! `Description`, `Url` or `Host` (with an optional `:port`), `Username`, `Domain`, `Password`
//! (in clear text, as the JSON import takes it) and `CredentialConnectionID` (an entry of type
//! `Credential` whose `Credentials` hold `UserName`, `Domain` and `Password`). Beyond the
//! documentation, the host and port of SSH and VNC entries are also read from `Terminal/Host`,
//! `Terminal/HostPort`, `VNC/Host` and `VNC/Port`, and the user from `RDP/UserName`: these
//! names come from exported files, not from a published schema.
//!
//! Passwords RDM encrypts itself (`SafePassword`) use a scheme it does not document and are
//! reported, never guessed at; a file encrypted as a whole with a master key is refused with a
//! hint to export it without one ([`ImportError::RdmEncrypted`]). A password in clear text in a
//! field the documentation does not explain is reported and not imported. Any such password
//! anywhere in the file, also of an entry that is not imported, makes the report say that the
//! file holds passwords in clear text.
//!
//! As the field list is open, an entry can name a gateway, a proxy or a jump host in a way this
//! reader does not carry: such an entry is skipped ([`SkipReason::RouteNotSupported`]), never
//! imported as a direct connection.
//!
//! The JSON is read entry by entry, straight into the few fields an entry has, within the bounds
//! of [`crate::limits`]; values that stand in the file as they are are not copied.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

use asya_connect_model::{Domain, Field, Protocol, Settings};
use serde::de::{
    DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
};

use crate::Import;
use crate::build::Builder;
use crate::error::ImportError;
use crate::limits::{
    MAX_ENTRY_FIELDS, MAX_FIELD_PATH_BYTES, MAX_ITEMS, MAX_TOTAL_FIELDS, MAX_VALUE_BYTES,
};
use crate::report::{
    CredentialProblem, CredentialRole, FileNote, Label, NotCarriedReason, SkipReason,
};
use crate::secret::{RawSecret, SecretKind};
use crate::text::{CleanNotes, Piece, check_size, cut, decode, split_host_port};
use crate::xml::{self, Element};

/// How deep nested fields are read (`RDP/UserName` is two).
const MAX_FIELD_DEPTH: usize = 4;

/// Fields that only keep RDM's own bookkeeping, passed over without a note.
const BOOKKEEPING: &[&str] = &[
    "id",
    "stamp",
    "name",
    "group",
    "connectiontype",
    "openembedded",
    "templatename",
    "credentialconnectionsavedpath",
    "creationdatetime",
    "creationdatetimestring",
    "sortpriority",
    "imagename",
    "imagedata",
    "metainformation",
    "rdp",
    "terminal",
    "vnc",
    "credentials",
];

/// Fields that say how the server is reached, by the end of their names. Devolutions publishes no
/// list: these are the names of the settings in the programs Remote Desktop Manager starts (Remote
/// Desktop's gateway, a proxy, a jump host).
const ROUTES: &[&str] = &[
    "gatewayhostname",
    "gatewayhost",
    "proxyhost",
    "proxyhostname",
    "proxyserver",
    "proxycommand",
    "proxyurl",
    "jumphost",
    "jumphostname",
    "jumpconnectionid",
];

/// Fields that say whether a gateway or a proxy beside them is used, by the end of their names.
const ROUTE_USES: &[&str] = &["gatewayusagemethod", "proxymode", "proxytype"];

/// The values that say it is not. Of numbers only 0 says so for both: 4 is "no gateway" for a
/// gateway, and may be SOCKS 4 for a proxy.
const ROUTE_OFF: &[&str] = &[
    "0",
    "never",
    "none",
    "nonedirect",
    "nonedetect",
    "noproxy",
    "proxynone",
    "false",
];

/// What decides about a route: the fields around it, what its name starts with, and whether it
/// is a gateway or a proxy.
type RouteUse = (String, String, &'static str);

/// The use that the field `path` belongs to, when its name ends with one of `ends`; `None` in it
/// for a jump host, which no other field switches off.
fn route_use(path: &str, ends: &[&'static str]) -> Option<Option<RouteUse>> {
    let name = leaf(path).to_ascii_lowercase();
    let (start, end) = ends
        .iter()
        .find_map(|&end| name.strip_suffix(end).map(|start| (start, end)))?;
    let kind = ["gateway", "proxy"]
        .into_iter()
        .find(|kind| end.starts_with(*kind));
    Some(kind.map(|kind| (parent(path).to_ascii_lowercase(), start.to_owned(), kind)))
}

/// Fields read by [`connection`], by the last part of their path: no note is needed for them.
const READ: &[&str] = &[
    "description",
    "url",
    "host",
    "port",
    "hostport",
    "username",
    "domain",
    "password",
    "safepassword",
    "credentialconnectionid",
];

/// Fields that hold a command.
const COMMANDS: &[&str] = &[
    "alternateshell",
    "shellworkingdirectory",
    "remoteapplicationprogram",
    "afterconnectmacro",
    "beforeconnectmacro",
];

/// How many fields the entries of a file may still hold together.
struct Budget {
    left: Cell<usize>,
    /// A bound was passed: the file is refused.
    passed: Cell<bool>,
}

impl Budget {
    fn new() -> Self {
        Self {
            left: Cell::new(MAX_TOTAL_FIELDS),
            passed: Cell::new(false),
        }
    }

    /// Notes that a bound was passed.
    fn pass(&self) -> ImportError {
        self.passed.set(true);
        ImportError::TooLarge
    }
}

/// One entry's fields, by path (`RDP/UserName`).
#[derive(Default)]
struct Entry<'t> {
    fields: Vec<(Cow<'t, str>, Piece<'t>)>,
    /// It has more fields than [`MAX_ENTRY_FIELDS`]; the rest was not kept.
    too_many: bool,
}

impl<'t> Entry<'t> {
    /// The first field with one of these paths, compared without case, if not empty.
    fn get(&self, paths: &[&str]) -> Option<&str> {
        self.exact(paths).map(str::trim)
    }

    /// [`Entry::get`] with the spaces at the value's ends, for a password.
    fn exact(&self, paths: &[&str]) -> Option<&str> {
        paths.iter().find_map(|path| {
            self.fields
                .iter()
                .find(|(p, _)| p.eq_ignore_ascii_case(path))
                .map(|(_, v)| &**v)
                .filter(|v| !v.trim().is_empty())
        })
    }

    /// The fields that are not empty and whose last part is `name`.
    fn leaves<'e>(&'e self, name: &'e str) -> impl Iterator<Item = &'e str> {
        self.fields
            .iter()
            .filter(move |(path, value)| {
                leaf(path).eq_ignore_ascii_case(name) && !value.trim().is_empty()
            })
            .map(|(path, _)| &**path)
    }

    /// The setting that says the entry goes through a gateway, a proxy or a jump host, if one
    /// does. A gateway or a proxy is passed over only when every field beside it that says
    /// whether it is used says that it is not.
    fn route(&self) -> Option<&str> {
        let mut off: HashMap<RouteUse, bool> = HashMap::new();
        for (path, value) in &self.fields {
            let value = value.trim();
            let Some(Some(about)) = route_use(path, ROUTE_USES) else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            let says_off = ROUTE_OFF.iter().any(|off| value.eq_ignore_ascii_case(off))
                || (about.2 == "gateway" && value == "4");
            *off.entry(about).or_insert(true) &= says_off;
        }
        self.fields.iter().find_map(|(path, value)| {
            let value = value.trim();
            let set = !value.is_empty() && !value.eq_ignore_ascii_case("false") && value != "0";
            let about = route_use(path, ROUTES).filter(|_| set)?;
            let unused = about.is_some_and(|about| off.get(&about) == Some(&true));
            (!unused).then_some(&**path)
        })
    }

    /// Adds a field, within the bounds.
    fn push(
        &mut self,
        path: Cow<'t, str>,
        value: Piece<'t>,
        budget: &Budget,
    ) -> Result<(), ImportError> {
        if value.len() > MAX_VALUE_BYTES {
            return Err(budget.pass());
        }
        if self.fields.len() >= MAX_ENTRY_FIELDS {
            self.too_many = true;
            return Ok(());
        }
        let Some(left) = budget.left.get().checked_sub(1) else {
            return Err(budget.pass());
        };
        budget.left.set(left);
        self.fields.push((path, value));
        Ok(())
    }

    fn from_xml(element: &'t Element<'_>, budget: &Budget) -> Result<Self, ImportError> {
        fn walk<'t>(
            entry: &mut Entry<'t>,
            element: &'t Element<'_>,
            prefix: &str,
            depth: usize,
            budget: &Budget,
        ) -> Result<(), ImportError> {
            for child in &element.children {
                let path = join(prefix, Cow::Borrowed(&*child.name));
                if child.children.is_empty() {
                    entry.push(path, Piece::Borrowed(child.text()), budget)?;
                } else if depth < MAX_FIELD_DEPTH {
                    walk(entry, child, &path, depth + 1, budget)?;
                }
            }
            Ok(())
        }
        let mut entry = Self::default();
        walk(&mut entry, element, "", 1, budget)?;
        Ok(entry)
    }
}

/// The last part of a field's path.
fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A field's path without its last part.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// `prefix/name`, cut at [`MAX_FIELD_PATH_BYTES`]; no field that is read is as long.
fn join<'t>(prefix: &str, name: Cow<'t, str>) -> Cow<'t, str> {
    if prefix.is_empty() && name.len() <= MAX_FIELD_PATH_BYTES {
        return name;
    }
    let name = cut(&name, MAX_FIELD_PATH_BYTES);
    if prefix.is_empty() {
        return Cow::Owned(name.to_owned());
    }
    let path = format!("{prefix}/{name}");
    Cow::Owned(cut(&path, MAX_FIELD_PATH_BYTES).to_owned())
}

/// Reads a Remote Desktop Manager export, XML or JSON.
///
/// # Errors
/// [`ImportError`] for a file that is too large, not text, not XML or JSON, encrypted as a
/// whole, or not a list of entries.
pub fn import(bytes: &[u8]) -> Result<Import, ImportError> {
    check_size(bytes)?;
    let text = decode(bytes)?;
    match text.trim_start().chars().next() {
        Some('<') => {
            let root = xml::parse(&text)?;
            Ok(read(&xml_entries(&root)?))
        }
        Some('{') => Ok(read(&json_entries(&text)?)),
        _ => Err(ImportError::RdmEncrypted),
    }
}

/// Turns the entries into folders and connections.
fn read(entries: &[Entry<'_>]) -> Import {
    let mut builder = Builder::new();
    if entries
        .iter()
        .any(|entry| entry.leaves("Password").next().is_some())
    {
        builder.file_note(FileNote::PasswordsInClearText);
    }
    let credentials: HashMap<String, Credential<'_>> = entries
        .iter()
        .filter(|e| type_of(e).eq_ignore_ascii_case("Credential"))
        .filter_map(|e| {
            e.get(&["ID"])
                .map(|id| (id.to_ascii_lowercase(), Credential::of(e)))
        })
        .collect();
    for entry in entries {
        let kind = type_of(entry);
        let name = entry.get(&["Name"]).unwrap_or("");
        if kind.eq_ignore_ascii_case("Credential") {
            continue;
        }
        if kind.eq_ignore_ascii_case("Group") {
            let path = entry.get(&["Group"]).unwrap_or(name);
            match builder.folder_path(path.split('\\')) {
                Ok(Some(at)) => {
                    if let Some(text) = entry.get(&["Description"]) {
                        builder.set_folder_notes(at, &CleanNotes::new(text));
                    }
                }
                Ok(None) => {}
                Err(reason) => builder.skip(name, reason),
            }
            continue;
        }
        let credential = entry
            .get(&["CredentialConnectionID"])
            .and_then(|id| credentials.get(&id.to_ascii_lowercase()));
        if let Err(reason) = connection(&mut builder, entry, kind, credential) {
            let host = entry.get(&["Url", "Host"]).unwrap_or("");
            builder.skip_connection(name, host, reason);
        }
    }
    builder.finish()
}

/// A `Credential` entry, its values found once for all the entries that use it.
struct Credential<'e> {
    name: Option<&'e str>,
    user: Option<&'e str>,
    domain: Option<&'e str>,
    password: Option<Rc<RawSecret>>,
    /// It has a password that Remote Desktop Manager encrypted itself.
    sealed: bool,
}

impl<'e> Credential<'e> {
    fn of(entry: &'e Entry<'_>) -> Self {
        Self {
            name: entry.get(&["Name"]),
            user: entry.get(&["Credentials/UserName"]),
            domain: entry.get(&["Credentials/Domain"]),
            password: entry
                .exact(&["Credentials/Password"])
                .map(|password| Rc::new(RawSecret::new(password))),
            sealed: entry.leaves("SafePassword").next().is_some(),
        }
    }
}

/// The entry's type; RDP when it has none, as RDM reads it.
fn type_of<'e>(entry: &'e Entry<'_>) -> &'e str {
    entry.get(&["ConnectionType"]).unwrap_or("RDPConfigured")
}

fn xml_entries<'t>(root: &'t Element<'_>) -> Result<Vec<Entry<'t>>, ImportError> {
    if !matches!(&*root.name, "ArrayOfConnection" | "Connections") {
        return Err(ImportError::RdmEncrypted);
    }
    let list = || root.children.iter().filter(|c| c.name == "Connection");
    if list().count() > MAX_ITEMS {
        return Err(ImportError::TooLarge);
    }
    let budget = Budget::new();
    list()
        .map(|element| Entry::from_xml(element, &budget))
        .collect()
}

fn json_entries(text: &str) -> Result<Vec<Entry<'_>>, ImportError> {
    let budget = Budget::new();
    let mut json = serde_json::Deserializer::from_str(text);
    let read = Document(&budget)
        .deserialize(&mut json)
        .and_then(|entries| json.end().map(|()| entries));
    match read {
        Ok(Some(entries)) => Ok(entries),
        Ok(None) => Err(ImportError::RdmEncrypted),
        Err(_) if budget.passed.get() => Err(ImportError::TooLarge),
        // JSON, but not of this form.
        Err(e) if e.classify() == serde_json::error::Category::Data => {
            Err(ImportError::RdmEncrypted)
        }
        Err(e) => Err(ImportError::Json {
            line: e.line(),
            column: e.column(),
        }),
    }
}

/// Reads the document: the entries of its `Connections` list, or `None` when it has none.
struct Document<'b>(&'b Budget);

impl<'de> DeserializeSeed<'de> for Document<'_> {
    type Value = Option<Vec<Entry<'de>>>;

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> Result<Self::Value, D::Error> {
        json.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Document<'_> {
    type Value = Option<Vec<Entry<'de>>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an export of entries")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = None;
        // `Connections` is taken before `connections`, and the last of two alike.
        let mut documented = false;
        while let Some(Key(key)) = map.next_key_seed(KeySeed)? {
            match &*key {
                "Connections" => documented = true,
                "connections" if !documented => {}
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            }
            entries = Some(map.next_value_seed(List(self.0))?);
        }
        Ok(entries)
    }
}

/// An object's key, borrowed from the text where it has no escape.
struct Key<'de>(Cow<'de, str>);
struct KeySeed;

impl<'de> DeserializeSeed<'de> for KeySeed {
    type Value = Key<'de>;

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> Result<Self::Value, D::Error> {
        json.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for KeySeed {
    type Value = Key<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a name")
    }

    fn visit_borrowed_str<E>(self, key: &'de str) -> Result<Self::Value, E> {
        Ok(Key(Cow::Borrowed(key)))
    }

    fn visit_str<E>(self, key: &str) -> Result<Self::Value, E> {
        Ok(Key(Cow::Owned(key.to_owned())))
    }
}

/// Reads the list of entries, at most [`MAX_ITEMS`].
struct List<'b>(&'b Budget);

impl<'de> DeserializeSeed<'de> for List<'_> {
    type Value = Vec<Entry<'de>>;

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> Result<Self::Value, D::Error> {
        json.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for List<'_> {
    type Value = Vec<Entry<'de>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of entries")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::new();
        loop {
            let mut entry = Entry::default();
            let value = ValueSeed {
                entry: &mut entry,
                path: Cow::Borrowed(""),
                depth: 0,
                budget: self.0,
            };
            if seq.next_element_seed(value)?.is_none() {
                return Ok(entries);
            }
            if entries.len() >= MAX_ITEMS {
                return Err(A::Error::custom(self.0.pass()));
            }
            entries.push(entry);
        }
    }
}

/// Reads one value into the entry: an object's fields under their paths, down to
/// [`MAX_FIELD_DEPTH`], and a text, a number or a truth value as the text it is. Lists, `null` and
/// what is deeper are passed over. The entry itself is the value of the empty path; one that is
/// no object has no fields.
struct ValueSeed<'e, 'de, 'b> {
    entry: &'e mut Entry<'de>,
    path: Cow<'de, str>,
    depth: usize,
    budget: &'b Budget,
}

impl<'de> ValueSeed<'_, 'de, '_> {
    fn push<E: serde::de::Error>(self, value: Piece<'de>) -> Result<(), E> {
        if self.depth == 0 {
            return Ok(());
        }
        self.entry
            .push(self.path, value, self.budget)
            .map_err(E::custom)
    }
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_, 'de, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> Result<(), D::Error> {
        json.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ValueSeed<'_, 'de, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a value")
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<(), E> {
        self.push(Piece::Borrowed(if value { "true" } else { "false" }))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<(), E> {
        self.push(Piece::copy(&value.to_string()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<(), E> {
        self.push(Piece::copy(&value.to_string()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<(), E> {
        // `3389.0`, not `3389`: a port is a whole number.
        self.push(Piece::copy(&format!("{value:?}")))
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, value: &'de str) -> Result<(), E> {
        self.push(Piece::Borrowed(value))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<(), E> {
        if value.len() > MAX_VALUE_BYTES {
            return Err(E::custom(self.budget.pass()));
        }
        self.push(Piece::copy(value))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(Key(key)) = map.next_key_seed(KeySeed)? {
            if self.depth >= MAX_FIELD_DEPTH || self.entry.too_many {
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            map.next_value_seed(ValueSeed {
                entry: &mut *self.entry,
                path: join(&self.path, key),
                depth: self.depth + 1,
                budget: self.budget,
            })?;
        }
        Ok(())
    }
}

fn connection(
    builder: &mut Builder,
    entry: &Entry<'_>,
    kind: &str,
    credential: Option<&Credential<'_>>,
) -> Result<(), SkipReason> {
    let protocol = match kind.to_ascii_lowercase().as_str() {
        "rdpconfigured" => Protocol::Rdp,
        "sshshell" => Protocol::Ssh,
        "vnc" => Protocol::Vnc,
        _ => {
            return Err(SkipReason::UnsupportedProtocol {
                protocol: Label::new(kind),
            });
        }
    };
    if entry.too_many {
        return Err(SkipReason::TooManyFields);
    }
    if let Some(setting) = entry.route() {
        return Err(SkipReason::RouteNotSupported {
            setting: Label::new(setting),
        });
    }
    let folder = builder.folder_path(entry.get(&["Group"]).unwrap_or("").split('\\'))?;
    let address = match protocol {
        Protocol::Rdp => entry.get(&["Url", "Host", "RDP/Host"]),
        Protocol::Ssh => entry.get(&["Terminal/Host", "Host", "Url"]),
        Protocol::Vnc => entry.get(&["VNC/Host", "Host", "Url"]),
    }
    .unwrap_or("");
    let (host, port) = split_host_port(address);
    let name = entry.get(&["Name"]).unwrap_or("");
    let mut draft = builder.draft(protocol, folder, name, host)?;
    let port = port.or_else(|| match protocol {
        Protocol::Rdp => entry.get(&["RDP/Port", "Port", "HostPort"]),
        Protocol::Ssh => entry.get(&["Terminal/HostPort", "Terminal/Port", "HostPort", "Port"]),
        Protocol::Vnc => entry.get(&["VNC/Port", "Port", "HostPort"]),
    });
    if let Some(port) = port {
        draft.set_port_text(port)?;
    }
    let user = entry
        .get(&[
            "Username",
            "RDP/UserName",
            "Terminal/Username",
            "VNC/Username",
        ])
        .or_else(|| credential.and_then(|c| c.user));
    if let Some(user) = user {
        draft.set_user(user);
    }
    if let Some(text) = entry.get(&["Description"]) {
        draft.set_notes(&CleanNotes::new(text));
    }
    let domain = entry
        .get(&["Domain", "RDP/Domain"])
        .or_else(|| credential.and_then(|c| c.domain));
    if let Some(domain) = domain
        && protocol == Protocol::Rdp
    {
        let domain = draft.typed(Field::RdpDomain, domain, Domain::new);
        if let Settings::Rdp(rdp) = &mut draft.settings {
            rdp.domain = domain;
        }
    }
    let user = draft.user.clone();
    let kind_of = || SecretKind::Password { user: user.clone() };
    if let Some(password) = entry.exact(&["Password"]) {
        draft.secret(
            kind_of(),
            Rc::new(RawSecret::new(password)),
            CredentialRole::SignIn,
            None,
        );
    } else if let Some(credential) = credential {
        if let Some(password) = &credential.password {
            draft.secret(
                kind_of(),
                Rc::clone(password),
                CredentialRole::SignIn,
                credential.name,
            );
        } else if credential.sealed {
            draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::Undocumented);
        }
    }
    if entry.leaves("SafePassword").next().is_some() {
        draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::Undocumented);
    }
    if entry
        .leaves("Password")
        .any(|path| !path.eq_ignore_ascii_case("Password"))
    {
        draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::UnknownUse);
    }
    let mut seen: HashSet<String> = HashSet::new();
    for (path, value) in &entry.fields {
        // Of a field named twice the first is read, as everywhere in an entry.
        if !seen.insert(path.to_ascii_lowercase()) || value.trim().is_empty() {
            continue;
        }
        let name = leaf(path).to_ascii_lowercase();
        let top = path.split('/').next().unwrap_or(path).to_ascii_lowercase();
        if READ.contains(&name.as_str())
            || (BOOKKEEPING.contains(&top.as_str()) && !path.contains('/'))
            || top == "metainformation"
        {
            continue;
        }
        let reason = if COMMANDS.contains(&name.as_str()) {
            NotCarriedReason::Command
        } else if ROUTES.iter().any(|route| name.ends_with(route)) {
            // Only a route that is switched off gets here.
            NotCarriedReason::Off
        } else {
            NotCarriedReason::Unknown
        };
        draft.not_carried(path, reason);
    }
    builder.add(draft);
    Ok(())
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{Host, Port};
    use proptest::prelude::*;
    use secrecy::ExposeSecret;

    use super::*;
    use crate::Note;

    #[test]
    fn an_xml_export_is_read() {
        let text = "<?xml version=\"1.0\"?>\n<ArrayOfConnection>\
            <Connection><ConnectionType>Group</ConnectionType><Group>Site\\Servers</Group>\
              <Name>Servers</Name><Description>All servers</Description></Connection>\
            <Connection><ConnectionType>RDPConfigured</ConnectionType><Group>Site\\Servers</Group>\
              <ID>11111111-0000-0000-0000-000000000010</ID><Name>Files</Name>\
              <Url>files.example.com:3390</Url><Domain>EXAMPLE</Domain>\
              <AlternateShell>cmd.exe</AlternateShell><Stamp>x</Stamp>\
              <RDP><UserName>alice</UserName><NetworkLevelAuthentication>false</NetworkLevelAuthentication></RDP>\
            </Connection>\
            <Connection><ConnectionType>SSHShell</ConnectionType><Name>Web</Name>\
              <Terminal><Host>192.0.2.21</Host><HostPort>2222</HostPort></Terminal>\
              <UserName>alice</UserName><Password>clear text</Password></Connection>\
            <Connection><ConnectionType>SSHShell</ConnectionType><Name>Locked</Name>\
              <Terminal><Host>192.0.2.22</Host><SafePassword>AAAA</SafePassword></Terminal></Connection>\
            <Connection><ConnectionType>WebBrowser</ConnectionType><Name>Site</Name><Url>https://example.com</Url></Connection>\
            </ArrayOfConnection>";
        let import = import(text.as_bytes()).unwrap();
        assert_eq!(import.folders.len(), 2);
        assert_eq!(
            import.folders[1].folder.notes.as_ref().unwrap().as_str(),
            "All servers"
        );
        let [files, web, locked] = &import.connections[..] else {
            panic!("{:?}", import.connections)
        };
        assert_eq!(files.folder, Some(1));
        assert_eq!(files.connection.port, Some(Port::new(3390).unwrap()));
        assert_eq!(files.connection.user.as_ref().unwrap().as_str(), "alice");
        assert!(files.notes.contains(&Note::NotCarried {
            setting: Label::new("AlternateShell"),
            reason: NotCarriedReason::Command
        }));
        assert!(files.notes.contains(&Note::NotCarried {
            setting: Label::new("RDP/NetworkLevelAuthentication"),
            reason: NotCarriedReason::Unknown
        }));
        assert_eq!(web.connection.host, Host::parse("192.0.2.21").unwrap());
        assert_eq!(web.connection.port, Some(Port::new(2222).unwrap()));
        assert_eq!(import.secrets[0].value.expose_secret(), "clear text");
        assert!(import.file_notes.contains(&FileNote::PasswordsInClearText));
        assert!(locked.notes.contains(&Note::CredentialNotImported {
            role: CredentialRole::SignIn,
            problem: CredentialProblem::Undocumented
        }));
        assert!(matches!(
            import.skipped[0].reason,
            SkipReason::UnsupportedProtocol { .. }
        ));
    }

    #[test]
    fn the_documented_json_form_is_read() {
        let text = r#"{ "Connections": [
            { "Url": "server.example.com", "ConnectionType": "RDPConfigured",
              "CredentialConnectionID": "D2FE9656-d3dd-4511-813e-b9bc4ab341c1",
              "Description": "Description of this RDP entry", "Name": "Server XYZ",
              "OpenEmbedded": true, "MetaInformation": { "SerialNumber": "AV123" }, "RDP": {} },
            { "ConnectionType": "Credential", "ID": "d2fe9656-d3dd-4511-813e-b9bc4ab341c1",
              "Name": "Bob", "Credentials": { "Domain": "EXAMPLE", "Password": "pw!", "UserName": "bob" } },
            { "Host": "192.0.2.30", "Name": "No type is RDP" }
        ] }"#;
        let import = import(text.as_bytes()).unwrap();
        let [server, default] = &import.connections[..] else {
            panic!("{:?}", import.connections)
        };
        assert_eq!(server.connection.user.as_ref().unwrap().as_str(), "bob");
        let Settings::Rdp(rdp) = &server.connection.settings else {
            panic!()
        };
        assert_eq!(rdp.domain.as_ref().unwrap().as_str(), "EXAMPLE");
        assert_eq!(import.secrets[0].suggested_name.as_str(), "Bob");
        assert_eq!(import.secrets[0].value.expose_secret(), "pw!");
        assert!(server.notes.is_empty(), "{:?}", server.notes);
        assert_eq!(default.connection.protocol(), Protocol::Rdp);
    }

    #[test]
    fn encrypted_and_foreign_files_are_refused() {
        assert_eq!(
            import(b"AAAAQkFTRTY0").unwrap_err(),
            ImportError::RdmEncrypted
        );
        assert_eq!(
            import(b"<RDMExport><Data>AAAA</Data></RDMExport>").unwrap_err(),
            ImportError::RdmEncrypted
        );
        assert_eq!(
            import(b"{\"Other\": []}").unwrap_err(),
            ImportError::RdmEncrypted
        );
        assert_eq!(
            import(b"{\"Connections\": [").unwrap_err(),
            ImportError::Json {
                line: 1,
                column: 17
            }
        );
        let deep = "[".repeat(200);
        assert!(matches!(
            import(format!("{{\"Connections\": {deep}").as_bytes()).unwrap_err(),
            ImportError::Json { .. }
        ));
    }

    fn json(entries: &str) -> Import {
        import(format!("{{\"Connections\":[{entries}]}}").as_bytes()).unwrap()
    }

    #[test]
    fn json_values_are_read_as_the_text_they_are() {
        let import = json(
            r#"{"Name":"a\u0062c","Url":"192.0.2.1","Port":3390,"Username":"\u0061lice",
                "Nested":{"One":{"Two":{"Three":{"Four":"too deep"},"Seen":true}}},
                "List":[1,[2],{"x":3}],"Nothing":null,"Half":1.5},
               7, [1], null, "text", {"Name":"b","Url":"192.0.2.2","Port":3389.0}"#,
        );
        let c = &import.connections[0];
        assert_eq!(c.connection.name.as_str(), "abc");
        assert_eq!(c.connection.user.as_ref().unwrap().as_str(), "alice");
        assert_eq!(c.connection.port, Some(Port::new(3390).unwrap()));
        let said = |setting: &str| {
            c.notes.contains(&Note::NotCarried {
                setting: Label::new(setting),
                reason: NotCarriedReason::Unknown,
            })
        };
        assert!(said("Nested/One/Two/Seen") && said("Half"));
        assert!(!said("Nested/One/Two/Three/Four") && !said("List") && !said("Nothing"));
        let reasons: Vec<&SkipReason> = import.skipped.iter().map(|s| &s.reason).collect();
        assert_eq!(reasons.len(), 5);
        assert_eq!(reasons[..4], [&SkipReason::NoHost; 4]);
        assert!(matches!(reasons[4], SkipReason::Port { .. }));
    }

    #[test]
    fn only_a_list_of_entries_is_an_export() {
        for other in [
            "{\"Connections\": 3}",
            "{\"Connections\": {\"a\": 1}}",
            "{\"Connections\": null}",
            "{}",
        ] {
            assert_eq!(
                import(other.as_bytes()).unwrap_err(),
                ImportError::RdmEncrypted,
                "{other}"
            );
        }
        assert!(matches!(
            import(b"{\"Connections\": []} x").unwrap_err(),
            ImportError::Json { .. }
        ));
        let one = r#"{"Url":"192.0.2.1"}"#;
        let both = format!("{{\"Connections\":[{one}],\"connections\":[{one},{one}]}}");
        assert_eq!(import(both.as_bytes()).unwrap().connections.len(), 1);
        let lower = format!("{{\"connections\":[{one}]}}");
        assert_eq!(import(lower.as_bytes()).unwrap().connections.len(), 1);
    }

    #[test]
    fn entries_and_fields_are_bounded() {
        let many = format!("{{\"Connections\":[{}0]}}", "0,".repeat(MAX_ITEMS));
        assert_eq!(import(many.as_bytes()).unwrap_err(), ImportError::TooLarge);
        let long = format!(
            "{{\"Connections\":[{{\"a\":\"{}\"}}]}}",
            "x".repeat(MAX_VALUE_BYTES + 1)
        );
        assert_eq!(import(long.as_bytes()).unwrap_err(), ImportError::TooLarge);
        let fields = |n: usize| -> String { (0..n).map(|i| format!(",\"f{i}\":1")).collect() };
        let wide = format!(
            "{{\"Name\":\"wide\",\"Url\":\"192.0.2.1\"{}}},{{\"Name\":\"ok\",\"Url\":\"192.0.2.2\"}}",
            fields(MAX_ENTRY_FIELDS)
        );
        let import_wide = json(&wide);
        assert_eq!(import_wide.skipped[0].reason, SkipReason::TooManyFields);
        assert_eq!(import_wide.connections.len(), 1);
        // The same as XML.
        let children: String = (0..=MAX_ENTRY_FIELDS)
            .map(|i| format!("<f{i}>1</f{i}>"))
            .collect();
        let xml = format!("<Connections><Connection>{children}</Connection></Connections>");
        assert_eq!(
            import(xml.as_bytes()).unwrap().skipped[0].reason,
            SkipReason::TooManyFields
        );
        // All the entries together.
        let full = format!("{{\"Url\":\"192.0.2.1\"{}}},", fields(MAX_ENTRY_FIELDS - 1));
        let all = format!(
            "{{\"Connections\":[{}{{}}]}}",
            full.repeat(MAX_TOTAL_FIELDS / MAX_ENTRY_FIELDS + 1)
        );
        assert_eq!(import(all.as_bytes()).unwrap_err(), ImportError::TooLarge);
    }

    #[test]
    fn a_route_that_is_not_read_skips_the_entry() {
        for route in [
            r#""RDP":{"GatewayHostname":"gw.example.com","GatewayUsageMethod":"Always"}"#,
            r#""RDP":{"GatewayHostname":"gw.example.com"}"#,
            r#""GatewayUsageMethod":"None","RDP":{"GatewayHostname":"gw.example.com"}"#,
            r#""ProxyHost":"proxy.example.com""#,
            r#""ProxyType":"None","GatewayHostname":"gw.example.com""#,
            r#""Terminal":{"ProxyCommand":"nc %h %p"}"#,
            r#""SshJumpHost":"bastion""#,
            // A proxy or a gateway that is off says nothing about a jump host beside it.
            r#""SshJumpHost":"bastion","ProxyMode":"None""#,
            r#""JumpConnectionID":"7","ProxyType":"0","GatewayUsageMethod":"0""#,
            // 4 is "no gateway", and no such thing for a proxy.
            r#""ProxyHost":"proxy.example.com","ProxyType":"4""#,
            // The Remote Desktop gateway's switch is not the SSH gateway's.
            r#""SshGatewayHost":"gw.example.com","GatewayUsageMethod":"0""#,
            // Said twice, and not the same.
            r#""GatewayHostname":"gw.example.com","GatewayUsageMethod":"0","gatewayusagemethod":"1""#,
            r#""ProxyHost":"proxy.example.com","ProxyMode":"None","ProxyType":"Socks5""#,
        ] {
            let import = json(&format!(r#"{{"Name":"a","Url":"192.0.2.1",{route}}}"#));
            assert!(import.connections.is_empty(), "{route}");
            assert!(matches!(
                import.skipped[0].reason,
                SkipReason::RouteNotSupported { .. }
            ));
        }
        for unused in [
            r#""RDP":{"GatewayHostname":"gw.example.com","GatewayUsageMethod":"NoneDirect"}"#,
            r#""GatewayHostname":"gw.example.com","GatewayUsageMethod":0"#,
            r#""GatewayHostname":"gw.example.com","GatewayUsageMethod":4"#,
            r#""ProxyHost":"proxy.example.com","ProxyMode":"None""#,
            r#""ProxyHost":"""#,
        ] {
            let import = json(&format!(r#"{{"Name":"a","Url":"192.0.2.1",{unused}}}"#));
            assert_eq!(import.connections.len(), 1, "{unused}");
        }
    }

    #[test]
    fn every_password_in_clear_text_is_warned_about() {
        for entry in [
            r#"{"ConnectionType":"Credential","ID":"1","Credentials":{"Password":"hunter2"}}"#,
            r#"{"ConnectionType":"WebBrowser","Name":"w","Password":"hunter2"}"#,
            r#"{"ConnectionType":"SSHShell","Terminal":{"Host":"192.0.2.1","Password":"hunter2"}}"#,
        ] {
            let import = json(entry);
            assert!(
                import.file_notes.contains(&FileNote::PasswordsInClearText),
                "{entry}"
            );
            assert!(import.secrets.is_empty());
            for connection in &import.connections {
                assert!(connection.notes.contains(&Note::CredentialNotImported {
                    role: CredentialRole::SignIn,
                    problem: CredentialProblem::UnknownUse
                }));
            }
        }
        assert!(
            json(r#"{"Url":"192.0.2.1","Password":" "}"#)
                .file_notes
                .is_empty()
        );
    }

    #[test]
    fn a_password_is_taken_exactly_as_written() {
        let import = json(r#"{"Url":"192.0.2.1","Password":" spa\u0063ed "}"#);
        assert_eq!(import.secrets[0].value.expose_secret(), " spaced ");
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = import(&bytes);
        }

        #[test]
        fn json_entries_are_read(entries in proptest::collection::vec(
            ("(RDPConfigured|SSHShell|VNC|Group|Credential|x)", "[a-z0-9.:\\\\ -]{0,12}", "[a-z0-9.:-]{0,12}"), 0..8)) {
            let list: Vec<String> = entries
                .iter()
                .map(|(t, g, h)| {
                    let g = g.replace('\\', "\\\\");
                    format!("{{\"ConnectionType\":\"{t}\",\"Group\":\"{g}\",\"Url\":\"{h}\",\"Name\":\"n\"}}")
                })
                .collect();
            let text = format!("{{\"Connections\":[{}]}}", list.join(","));
            let import = import(text.as_bytes()).unwrap();
            prop_assert_eq!(import.check(), Ok(()));
        }
    }
}
