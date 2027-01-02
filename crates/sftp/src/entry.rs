//! What a thing on the server is, in the words of docs/SSH.md section 9.1.

use std::fmt;

use crate::wire::{Attributes, Length};

/// The bits of a mode that say what a thing is, as POSIX systems have them (`S_IFMT`). The draft says
/// only "as defined by posix"; every server that sets them uses these.
const KIND: u32 = 0o170_000;
const FILE: u32 = 0o100_000;
const FOLDER: u32 = 0o040_000;
const LINK: u32 = 0o120_000;

/// A thing on the server.
///
/// `Debug` says how long its name and its link are, and not what they say.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name: the server's bytes, without a slash or a NUL. Empty only for the top folder and when a
    /// path ends in a slash only.
    pub name: Vec<u8>,
    /// What it is.
    pub kind: Kind,
    /// Its size, if the server says it.
    pub size: Option<u64>,
    /// Its mode as the server says it, with or without the bits of its kind.
    pub mode: Option<u32>,
    /// The number of its owner.
    pub uid: Option<u32>,
    /// The number of its group.
    pub gid: Option<u32>,
    /// Its last change, in seconds since 1970.
    pub modified: Option<u32>,
    /// What is written in a link: 1 to [`MAX_PATH`](crate::wire::MAX_PATH) bytes without a NUL.
    pub link: Option<Vec<u8>>,
}

impl Entry {
    pub(crate) fn new(name: &[u8], attributes: &Attributes) -> Self {
        Entry {
            name: name.to_vec(),
            kind: Kind::of(attributes),
            size: attributes.size,
            mode: attributes.mode,
            uid: attributes.owner.map(|(user, _)| user),
            gid: attributes.owner.map(|(_, group)| group),
            modified: attributes.modified(),
            link: None,
        }
    }

    pub(crate) fn is_link(&self) -> bool {
        matches!(self.kind, Kind::Link { .. })
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("name", &Length(&self.name))
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("mode", &self.mode)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("modified", &self.modified)
            .field("link", &self.link.as_ref().map(Vec::len))
            .finish()
    }
}

/// What a thing is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A regular file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link.
    Link {
        /// What it leads to.
        to: LinkTo,
    },
    /// A device, a pipe, a socket, or what the server does not say.
    Other,
}

impl Kind {
    /// What the mode says; [`Kind::Other`] where there is none, or none with the bits for it.
    pub fn of(attributes: &Attributes) -> Self {
        match attributes.mode.map(|mode| mode & KIND) {
            Some(FILE) => Kind::File,
            Some(FOLDER) => Kind::Folder,
            Some(LINK) => Kind::Link {
                to: LinkTo::Unknown,
            },
            _ => Kind::Other,
        }
    }
}

/// Whether content can be moved: a file, or a thing of which the server does not say what it is. A pipe
/// is never opened, as that would stop a server that does one thing after the other.
pub(crate) fn may_be_a_file(attributes: &Attributes) -> bool {
    match attributes.mode.map(|mode| mode & KIND) {
        None | Some(0 | FILE) => true,
        Some(_) => false,
    }
}

/// What a link leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkTo {
    /// A file.
    File,
    /// A folder.
    Folder,
    /// Nothing that is there.
    Nothing,
    /// Something else, or the server did not say.
    Unknown,
}

/// What a file was, to see later whether it is still the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mark {
    /// Its size.
    pub size: u64,
    /// Its last change, in seconds since 1970.
    pub modified: Option<u32>,
}

impl Mark {
    /// The mark of a file; none if the server does not say its size.
    pub fn of(attributes: &Attributes) -> Option<Self> {
        Some(Mark {
            size: attributes.size?,
            modified: attributes.modified(),
        })
    }
}

/// What an upload that did not end left on the server ([`Upload::partial`](crate::Upload::partial)): how
/// far it is good, and how to know it again. [`Files::put`](crate::Files::put) goes on with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Partial {
    /// The server has everything before this, without a gap.
    pub offset: u64,
    /// The file is no longer than this: nothing was ever sent beyond it.
    pub sent: u64,
    /// The numbers of its owner and its group.
    pub owner: Option<(u32, u32)>,
    /// Its last change when it was opened, by the server's clock. It was written to since, so it can
    /// only be later now. How much later is not known: what was under way when the connection broke has
    /// no answer, and a computer that slept does not know how long. Where the file was already to get the
    /// time of its source, this is the earlier of both.
    pub modified: Option<u32>,
}

impl Partial {
    /// Whether what `SSH_FXP_LSTAT` says can be this file. A link is never it.
    pub(crate) fn can_be(&self, found: &Attributes) -> bool {
        let as_late = match (self.modified, found.modified()) {
            (Some(then), Some(now)) => then <= now,
            (None, None) => true,
            _ => false,
        };
        Kind::of(found) == Kind::File
            && found
                .size
                .is_some_and(|size| (self.offset..=self.sent).contains(&size))
            && found.owner == self.owner
            && as_late
    }
}

/// Whether two answers about a file, one by its path and one by its handle, say the same of it. The time
/// of its last use is left out, and of its mode only the kind counts: a system without such rights makes
/// them up, and nothing says that it does so alike for both.
pub(crate) fn same_file(one: &Attributes, other: &Attributes) -> bool {
    let of = |file: &Attributes| (Kind::of(file), file.size, file.owner, file.modified());
    of(one) == of(other)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEFT: Partial = Partial {
        offset: 100,
        sent: 200,
        owner: Some((1000, 100)),
        modified: Some(50),
    };

    fn file(size: u64) -> Attributes {
        Attributes {
            size: Some(size),
            owner: Some((1000, 100)),
            mode: Some(FILE | 0o600),
            times: Some((7, 50)),
        }
    }

    #[test]
    fn a_partial_file_is_known_again() {
        for size in [100, 150, 200] {
            assert!(LEFT.can_be(&file(size)), "{size}");
        }
        let later = Attributes {
            times: Some((7, 51)),
            ..file(150)
        };
        assert!(LEFT.can_be(&later));
        // A server that says neither owner nor time did not say them before either.
        let silent = Attributes {
            owner: None,
            times: None,
            ..file(150)
        };
        let of_silent = Partial {
            owner: None,
            modified: None,
            ..LEFT
        };
        assert!(of_silent.can_be(&silent));
        assert!(!LEFT.can_be(&silent) && !of_silent.can_be(&file(150)));
    }

    #[test]
    fn what_differs_from_it_is_another_file() {
        let with = |change: fn(&mut Attributes)| {
            let mut attributes = file(150);
            change(&mut attributes);
            attributes
        };
        for other in [
            file(99),
            file(201),
            with(|it| it.size = None),
            with(|it| it.owner = Some((1001, 100))),
            with(|it| it.owner = Some((1000, 101))),
            with(|it| it.times = Some((60, 49))),
            with(|it| it.mode = Some(LINK | 0o777)),
            with(|it| it.mode = Some(FOLDER | 0o700)),
            with(|it| it.mode = Some(0o010_600)),
            // Nothing says that it is a file.
            with(|it| it.mode = Some(0o600)),
            with(|it| it.mode = None),
        ] {
            assert!(!LEFT.can_be(&other), "{other:?}");
        }
    }

    #[test]
    fn the_same_file_differs_in_its_last_use_and_rights_only() {
        let used = Attributes {
            times: Some((99, 50)),
            mode: Some(FILE | 0o666),
            ..file(150)
        };
        assert!(same_file(&file(150), &used));
        let changed = Attributes {
            times: Some((7, 51)),
            ..file(150)
        };
        let folder = Attributes {
            mode: Some(FOLDER | 0o600),
            ..file(150)
        };
        let of_another = Attributes {
            owner: Some((0, 0)),
            ..file(150)
        };
        for other in [changed, folder, of_another, file(151)] {
            assert!(!same_file(&file(150), &other), "{other:?}");
        }
    }

    #[test]
    fn debug_shows_no_name() {
        let entry = Entry {
            link: Some(b"hunter2".to_vec()),
            ..Entry::new(b"hunter2", &file(1))
        };
        let shown = format!("{entry:?}");
        // As text, and as the numbers of its bytes.
        assert!(
            !shown.contains("hunter2") && !shown.contains("104"),
            "{shown}"
        );
        assert!(
            shown.starts_with("Entry { name: [7 bytes], kind: File"),
            "{shown}"
        );
    }
}
