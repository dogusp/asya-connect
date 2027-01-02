//! What a source holds, found by path, by id, and by name in its folder.
//!
//! Every write looks a name and an id up first: with a scan for each, an import of a thousand
//! connections into a large source would look at every item a thousand times. [`Entries`] keeps
//! the three ways in step: nothing changes an item in it except by [`Entries::insert`] and
//! [`Entries::remove`].

use std::collections::btree_map::{self, BTreeMap};
use std::collections::{BTreeSet, HashMap};

use asya_connect_model::{ConnectionId, FolderId, name_key};

use crate::names::ItemPath;
use crate::source::{Entry, FolderItem, Item};

/// The items of a source, in path order.
#[derive(Debug, Default)]
pub(crate) struct Entries {
    by_path: BTreeMap<ItemPath, Entry>,
    /// Where each id is. An id is held once: a second holder is left out before it gets here.
    connections: HashMap<ConnectionId, ItemPath>,
    folders: HashMap<FolderId, ItemPath>,
    /// The items of each folder (by its path) that have each name (by its key).
    names: HashMap<String, HashMap<String, BTreeSet<ItemPath>>>,
}

impl From<BTreeMap<ItemPath, Entry>> for Entries {
    fn from(by_path: BTreeMap<ItemPath, Entry>) -> Self {
        let mut entries = Self::default();
        for (path, entry) in by_path {
            entries.insert(path, entry);
        }
        entries
    }
}

impl Entries {
    /// Puts `entry` at `path`, in place of what was there.
    pub(crate) fn insert(&mut self, path: ItemPath, entry: Entry) {
        self.remove(&path);
        match &entry.item {
            Item::Connection(c) => {
                self.connections.insert(c.connection.id, path.clone());
            }
            Item::Folder(FolderItem {
                folder: Some(folder),
                ..
            }) => {
                self.folders.insert(folder.id, path.clone());
            }
            Item::Folder(_) => {}
        }
        self.names
            .entry(parent_str(&path).to_owned())
            .or_default()
            .entry(name_key(entry.item.name()))
            .or_default()
            .insert(path.clone());
        self.by_path.insert(path, entry);
    }

    /// Takes the entry at `path` out.
    pub(crate) fn remove(&mut self, path: &ItemPath) -> Option<Entry> {
        let entry = self.by_path.remove(path)?;
        match &entry.item {
            Item::Connection(c) => forget(&mut self.connections, &c.connection.id, path),
            Item::Folder(FolderItem {
                folder: Some(folder),
                ..
            }) => forget(&mut self.folders, &folder.id, path),
            Item::Folder(_) => {}
        }
        let parent = parent_str(path);
        if let Some(names) = self.names.get_mut(parent) {
            let key = name_key(entry.item.name());
            if let Some(paths) = names.get_mut(&key) {
                paths.remove(path);
                if paths.is_empty() {
                    names.remove(&key);
                }
            }
            if names.is_empty() {
                self.names.remove(parent);
            }
        }
        Some(entry)
    }

    /// The paths of `path` and of everything in it.
    pub(crate) fn under(&self, path: &ItemPath) -> Vec<ItemPath> {
        self.by_path
            .keys()
            .filter(|p| p.starts_with(path))
            .cloned()
            .collect()
    }

    pub(crate) fn get(&self, path: &ItemPath) -> Option<&Entry> {
        self.by_path.get(path)
    }

    pub(crate) fn iter(&self) -> btree_map::Iter<'_, ItemPath, Entry> {
        self.by_path.iter()
    }

    pub(crate) fn by_path(&self) -> &BTreeMap<ItemPath, Entry> {
        &self.by_path
    }

    pub(crate) fn len(&self) -> usize {
        self.by_path.len()
    }

    /// Where the connection with this id is.
    pub(crate) fn connection(&self, id: ConnectionId) -> Option<&ItemPath> {
        self.connections.get(&id)
    }

    /// Where the folder with this id is.
    pub(crate) fn folder(&self, id: FolderId) -> Option<&ItemPath> {
        self.folders.get(&id)
    }

    /// The items of `folder` that have this name, in path order.
    pub(crate) fn named(&self, folder: &ItemPath, name: &str) -> impl Iterator<Item = &ItemPath> {
        self.names
            .get(folder.as_str())
            .and_then(|names| names.get(&name_key(name)))
            .into_iter()
            .flatten()
    }

    /// The items directly in `folder`, in no order.
    pub(crate) fn in_folder(&self, folder: &ItemPath) -> impl Iterator<Item = &Item> {
        self.names
            .get(folder.as_str())
            .into_iter()
            .flat_map(HashMap::values)
            .flatten()
            .filter_map(|path| self.by_path.get(path))
            .map(|entry| &entry.item)
    }

    /// The items that share their name with another one of their folder.
    pub(crate) fn same_names(&self) -> BTreeSet<ItemPath> {
        self.names
            .values()
            .flat_map(HashMap::values)
            .filter(|paths| paths.len() > 1)
            .flatten()
            .cloned()
            .collect()
    }
}

/// Takes `id` out if `path` holds it: another item may hold it by now.
fn forget<I: std::hash::Hash + Eq>(held: &mut HashMap<I, ItemPath>, id: &I, path: &ItemPath) {
    if held.get(id) == Some(path) {
        held.remove(id);
    }
}

/// The path of the folder `path` is in, as [`ItemPath::parent`] gives it, without a copy.
pub(crate) fn parent_str(path: &ItemPath) -> &str {
    path.as_str()
        .rsplit_once('/')
        .map_or("", |(parent, _)| parent)
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{Connection, Folder, Host, Name, Protocol};

    use super::*;
    use crate::Revision;
    use crate::source::ConnectionItem;

    fn path(text: &str) -> ItemPath {
        ItemPath::parse(text).unwrap()
    }

    fn connection(at: &str, name: &str) -> (ItemPath, Entry) {
        let item = ConnectionItem {
            path: path(at),
            connection: Connection::new(
                Name::new(name).unwrap(),
                Host::parse("192.0.2.10").unwrap(),
                Protocol::Ssh,
            ),
            revision: Revision::of(b""),
            unknown_keys: Vec::new(),
            warnings: Vec::new(),
        };
        (path(at), Entry::for_test(Item::Connection(Box::new(item))))
    }

    fn folder(at: &str, name: &str) -> (ItemPath, Entry) {
        let item = FolderItem {
            path: path(at),
            folder: Some(Folder::new(Name::new(name).unwrap())),
            unreadable: false,
            revision: None,
            unknown_keys: Vec::new(),
            warnings: Vec::new(),
        };
        (path(at), Entry::for_test(Item::Folder(item)))
    }

    fn id_of(entry: &Entry) -> ConnectionId {
        match &entry.item {
            Item::Connection(c) => c.connection.id,
            Item::Folder(_) => unreachable!("the tests ask for connections"),
        }
    }

    fn named(entries: &Entries, folder: &str, name: &str) -> Vec<String> {
        entries
            .named(&path(folder), name)
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn names_and_ids_follow_every_change() {
        let mut entries = Entries::default();
        let (at, web) = connection("lab/web.toml", "Web");
        let web_id = id_of(&web);
        entries.insert(at.clone(), web.clone());
        let (_, lab) = folder("lab", "Lab");
        let Item::Folder(FolderItem {
            folder: Some(lab_folder),
            ..
        }) = &lab.item
        else {
            unreachable!()
        };
        let lab_id = lab_folder.id;
        entries.insert(path("lab"), lab);
        assert_eq!(entries.connection(web_id), Some(&at));
        assert_eq!(entries.folder(lab_id), Some(&path("lab")));
        assert_eq!(named(&entries, "lab", "wEB"), ["lab/web.toml"]);
        assert!(named(&entries, "", "web").is_empty(), "another folder");
        assert_eq!(named(&entries, "", "lab"), ["lab"]);

        // Another connection in its place: the old name and id are free.
        let (_, db) = connection("lab/web.toml", "db");
        let db_id = id_of(&db);
        entries.insert(at.clone(), db);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries.connection(web_id), None);
        assert_eq!(entries.connection(db_id), Some(&at));
        assert!(named(&entries, "lab", "web").is_empty());

        // Moved: put at the new place before it is taken from the old one.
        let moved = entries.get(&at).unwrap().clone();
        entries.insert(path("db.toml"), moved);
        entries.remove(&at);
        assert_eq!(entries.connection(db_id), Some(&path("db.toml")));
        assert!(entries.in_folder(&path("lab")).next().is_none());

        entries.remove(&path("lab"));
        entries.remove(&path("db.toml"));
        assert!(entries.remove(&at).is_none());
        assert_eq!(entries.len(), 0);
        assert!(entries.names.is_empty() && entries.connections.is_empty());
        assert!(entries.folders.is_empty());
    }

    #[test]
    fn items_of_one_name_are_told() {
        let entries: BTreeMap<_, _> = [
            connection("a.toml", "db"),
            connection("b.toml", "DB"),
            folder("db", "db"),
            connection("db/c.toml", "db"),
            connection("z.toml", "web"),
        ]
        .into();
        let entries = Entries::from(entries);
        let same: Vec<String> = entries
            .same_names()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(same, ["a.toml", "b.toml", "db"]);
        assert_eq!(named(&entries, "", "Db"), ["a.toml", "b.toml", "db"]);
        assert_eq!(entries.in_folder(&ItemPath::root()).count(), 4);
        assert_eq!(entries.under(&path("db")).len(), 2);
    }
}
