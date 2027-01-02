//! What the import screens ask of an import (ARCHITECTURE 3.3): taking only the connections the
//! user ticked, together with the jump hosts those go through, and what was not carried, grouped
//! so that one setting missing from many connections is one row.

use std::collections::{BTreeMap, HashMap, HashSet};

use asya_connect_model::ConnectionId;

use crate::note_list::add_note;
use crate::report::{CredentialProblem, CredentialRole, Label, NotCarriedReason, Note};
use crate::{Import, ImportedConnection};

/// A jump host the user did not tick, which ticked connections go through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeededJumpHost {
    /// The jump host, as an index into [`Import::connections`].
    pub jump_host: usize,
    /// The ticked connections that go through it, directly or further out, in order.
    pub needed_by: Vec<usize>,
}

/// What was not carried, as one row of the report.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NotCarriedItem {
    /// A setting ([`Note::NotCarried`]).
    Setting {
        /// The setting, as the file names it.
        setting: Label,
        /// Why.
        reason: NotCarriedReason,
    },
    /// A credential ([`Note::CredentialNotImported`]).
    Credential {
        /// What it was for.
        role: CredentialRole,
        /// Why.
        problem: CredentialProblem,
    },
}

/// One row: what was not carried, and by which connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotCarriedGroup {
    /// What.
    pub item: NotCarriedItem,
    /// The connections it was not carried into, by index into [`Import::connections`], in
    /// order; their number is the row's count.
    pub connections: Vec<usize>,
}

/// Everything of the connections that was not carried.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NotCarried {
    /// The rows, in the order of the first connection each concerns.
    pub groups: Vec<NotCarriedGroup>,
    /// How many notes the connections' own lists left out ([`Note::More`]): settings beyond
    /// these rows, or connections missing from a row's count.
    pub not_listed: usize,
}

impl Import {
    /// The jump hosts that are not among the `ticked` connections (indices into
    /// [`Import::connections`]) but are needed by them: [`Import::take_only`] takes them too, and
    /// the screen ticks them and says why. A jump host is never left behind, and a connection
    /// never goes without it.
    #[must_use]
    pub fn needed_jump_hosts(&self, ticked: &HashSet<usize>) -> Vec<NeededJumpHost> {
        let at: HashMap<ConnectionId, usize> = self
            .connections
            .iter()
            .enumerate()
            .map(|(at, imported)| (imported.connection.id, at))
            .collect();
        let jump_of = |from: usize| {
            self.connections
                .get(from)
                .and_then(|imported| imported.connection.jump.named().copied())
                .and_then(|jump| at.get(&jump).copied())
        };
        let mut needed: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for from in 0..self.connections.len() {
            if !ticked.contains(&from) {
                continue;
            }
            let mut seen = HashSet::from([from]);
            let mut next = jump_of(from);
            while let Some(jump) = next.filter(|jump| seen.insert(*jump)) {
                if !ticked.contains(&jump) {
                    needed.entry(jump).or_default().push(from);
                }
                next = jump_of(jump);
            }
        }
        needed
            .into_iter()
            .map(|(jump_host, needed_by)| NeededJumpHost {
                jump_host,
                needed_by,
            })
            .collect()
    }

    /// Keeps the `ticked` connections (indices into [`Import::connections`]) and the jump hosts
    /// they need, each of those with a [`Note::TakenAsJumpHost`], and leaves out the rest.
    /// Folders stay when something in them does, or when every connection is ticked; found
    /// credentials stay when a connection that is kept uses them. Indices change; returns how
    /// many jump hosts were taken along.
    ///
    /// Called before [`Import::place_into`], so that names left out take no numbers.
    pub fn take_only(&mut self, ticked: &HashSet<usize>) -> usize {
        let along = self.needed_jump_hosts(ticked);
        let everything = (0..self.connections.len()).all(|at| ticked.contains(&at));
        for needed in &along {
            let of = needed
                .needed_by
                .first()
                .and_then(|&at| self.connections.get(at))
                .map(|imported| Label::new(imported.connection.name.as_str()));
            if let (Some(of), Some(jump)) = (of, self.connections.get_mut(needed.jump_host)) {
                add_note(&mut jump.notes, Note::TakenAsJumpHost { of });
            }
        }
        let along: HashSet<usize> = along.iter().map(|needed| needed.jump_host).collect();
        let mut at = 0;
        self.connections.retain(|_| {
            let keep = ticked.contains(&at) || along.contains(&at);
            at += 1;
            keep
        });
        if !everything {
            self.drop_empty_folders();
        }
        self.drop_unused_secrets();
        along.len()
    }

    /// Drops the folders with no connection in them or below them, and renumbers the rest.
    fn drop_empty_folders(&mut self) {
        let mut used = vec![false; self.folders.len()];
        for folder in self.connections.iter().filter_map(|c| c.folder) {
            if let Some(used) = used.get_mut(folder) {
                *used = true;
            }
        }
        // A parent comes before its children, so one pass from the end reaches every one.
        for at in (0..self.folders.len()).rev() {
            if used.get(at) == Some(&true)
                && let Some(parent) = self.folders.get(at).and_then(|f| f.parent)
                && let Some(used) = used.get_mut(parent)
            {
                *used = true;
            }
        }
        let mut renumbered: HashMap<usize, usize> = HashMap::new();
        let mut kept = Vec::new();
        for (at, mut folder) in std::mem::take(&mut self.folders).into_iter().enumerate() {
            if used.get(at) != Some(&true) {
                continue;
            }
            folder.parent = folder.parent.and_then(|p| renumbered.get(&p).copied());
            renumbered.insert(at, kept.len());
            kept.push(folder);
        }
        self.folders = kept;
        for imported in &mut self.connections {
            imported.folder = imported.folder.and_then(|f| renumbered.get(&f).copied());
        }
    }

    /// What was not carried into the connections, one row per setting and reason (or
    /// credential and reason) with the connections it concerns.
    #[must_use]
    pub fn not_carried(&self) -> NotCarried {
        let mut summary = NotCarried::default();
        let mut rows: HashMap<NotCarriedItem, usize> = HashMap::new();
        for (at, ImportedConnection { notes, .. }) in self.connections.iter().enumerate() {
            for note in notes {
                let item = match note {
                    Note::NotCarried { setting, reason } => NotCarriedItem::Setting {
                        setting: setting.clone(),
                        reason: *reason,
                    },
                    Note::CredentialNotImported { role, problem } => NotCarriedItem::Credential {
                        role: *role,
                        problem: *problem,
                    },
                    Note::More { count } => {
                        summary.not_listed = summary.not_listed.saturating_add(*count);
                        continue;
                    }
                    _ => continue,
                };
                let row = *rows.entry(item.clone()).or_insert_with(|| {
                    summary.groups.push(NotCarriedGroup {
                        item,
                        connections: Vec::new(),
                    });
                    summary.groups.len() - 1
                });
                if let Some(group) = summary.groups.get_mut(row)
                    && group.connections.last() != Some(&at)
                {
                    group.connections.push(at);
                }
            }
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::csv;

    const TREE: &str = "name,host,folder,jump,password,key_file,protocol\n\
        outer,192.0.2.1,Way in,,s3cret,,\n\
        inner,192.0.2.2,Way in/Deep,outer,,,\n\
        web,192.0.2.3,Prod,inner,,,\n\
        db,192.0.2.4,Prod,inner,hunter2,,\n\
        desk,192.0.2.5,Office,,,/home/alice/key,rdp\n\
        room,192.0.2.6,Office,,,/home/alice/key,vnc\n";

    fn names(import: &Import) -> Vec<&str> {
        import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect()
    }

    #[test]
    fn a_ticked_connection_brings_its_jump_hosts() {
        let mut import = csv::import(TREE.as_bytes()).unwrap();
        let ticked = HashSet::from([2, 3]);
        assert_eq!(
            import.needed_jump_hosts(&ticked),
            [
                NeededJumpHost {
                    jump_host: 0,
                    needed_by: vec![2, 3]
                },
                NeededJumpHost {
                    jump_host: 1,
                    needed_by: vec![2, 3]
                },
            ]
        );
        assert_eq!(import.take_only(&ticked), 2);
        assert_eq!(names(&import), ["outer", "inner", "web", "db"]);
        assert_eq!(
            import.check(),
            Ok(()),
            "every jump host and folder is there"
        );
        let taken = Note::TakenAsJumpHost {
            of: Label::new("web"),
        };
        assert!(import.connections[0].notes.contains(&taken));
        assert!(import.connections[1].notes.contains(&taken));
        assert!(!import.connections[2].notes.contains(&taken));
        let folders: Vec<&str> = import
            .folders
            .iter()
            .map(|f| f.folder.name.as_str())
            .collect();
        assert_eq!(folders, ["Way in", "Deep", "Prod"]);
        assert_eq!(import.secrets.len(), 2);
    }

    #[test]
    fn what_is_not_ticked_leaves_nothing_behind() {
        let mut import = csv::import(TREE.as_bytes()).unwrap();
        assert_eq!(import.take_only(&HashSet::from([4, 99])), 0);
        assert_eq!(names(&import), ["desk"]);
        assert_eq!(import.folders.len(), 1);
        assert_eq!(import.connections[0].folder, Some(0));
        assert!(import.secrets.is_empty());
        assert_eq!(import.check(), Ok(()));
    }

    #[test]
    fn everything_ticked_keeps_empty_folders() {
        let text = "{\"Connections\":[{\"ConnectionType\":\"Group\",\"Name\":\"Empty\"},\
                    {\"Name\":\"a\",\"Url\":\"192.0.2.1\"}]}";
        let mut import = crate::rdm::import(text.as_bytes()).unwrap();
        import.take_only(&HashSet::from([0]));
        assert_eq!(import.folders.len(), 1);
    }

    #[test]
    fn a_setting_missing_from_many_is_one_row() {
        let import = csv::import(TREE.as_bytes()).unwrap();
        let summary = import.not_carried();
        assert_eq!(
            summary,
            NotCarried {
                groups: vec![NotCarriedGroup {
                    item: NotCarriedItem::Setting {
                        setting: Label::new("key_file"),
                        reason: NotCarriedReason::NotSupported
                    },
                    connections: vec![4, 5]
                }],
                not_listed: 0
            }
        );
    }

    #[test]
    fn notes_a_connection_could_not_list_are_counted() {
        let many: String = (0..100).map(|n| format!("made up {n}:i:1\n")).collect();
        let text = format!("full address:s:192.0.2.1\n{many}");
        let import = crate::rdp::import(&[crate::InputFile {
            name: "x.rdp",
            bytes: text.as_bytes(),
        }])
        .unwrap();
        let summary = import.not_carried();
        assert_eq!(summary.groups.len() + summary.not_listed, 100);
        assert!(summary.not_listed > 0);
    }

    proptest! {
        #[test]
        fn any_selection_holds_together(
            jumps in proptest::collection::vec(0usize..12, 1..12),
            ticks in proptest::collection::hash_set(0usize..12, 0..12),
        ) {
            let mut text = String::from("name,host,jump,folder\n");
            for (at, jump) in jumps.iter().enumerate() {
                let jump = if *jump < at { format!("c{jump}") } else { String::new() };
                text.push_str(&format!("c{at},192.0.2.{at},{jump},f{}/g{at}\n", at % 3));
            }
            let mut import = csv::import(text.as_bytes()).unwrap();
            let wanted: Vec<_> = import.connections.iter().enumerate()
                .filter(|(at, _)| ticks.contains(at))
                .map(|(_, c)| (c.connection.id, c.connection.jump))
                .collect();
            import.take_only(&ticks);
            prop_assert_eq!(import.check(), Ok(()));
            for (id, jump) in wanted {
                let kept = import.connections.iter().find(|c| c.connection.id == id);
                prop_assert_eq!(kept.map(|c| c.connection.jump), Some(jump), "never without its jump host");
            }
        }
    }
}
