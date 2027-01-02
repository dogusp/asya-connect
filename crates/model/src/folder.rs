//! Folders: a name, notes, a stable id, and what they say for the connections in them
//! ([`FolderDefaults`]). Which folder a connection is in is where its file is (crates/sources),
//! not a field of the connection.

use crate::effective::FolderDefaults;
use crate::id::FolderId;
use crate::text::{Name, Notes};

/// A folder of connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// Its stable id.
    pub id: FolderId,
    /// Its name in the tree.
    pub name: Name,
    /// Free notes.
    pub notes: Option<Notes>,
    /// What its connections, and those of the folders in it, take when they don't say otherwise.
    pub defaults: FolderDefaults,
}

impl Folder {
    /// A new folder with a fresh id, which says nothing for its connections.
    pub fn new(name: Name) -> Self {
        Self {
            id: FolderId::generate(),
            name,
            notes: None,
            defaults: FolderDefaults::default(),
        }
    }
}
