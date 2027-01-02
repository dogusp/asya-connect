//! The notes of one item while it is read. A file can give one connection any number of settings,
//! so the list is bounded as it grows, not at the end: each [`Weight`] keeps its own first
//! [`MAX_NOTES_PER_ITEM`] and counts the rest, and finding a note already there never looks at
//! more than those.

use crate::limits::MAX_NOTES_PER_ITEM;
use crate::report::{Note, Weight};

/// A bounded list of notes, the ones that matter most first.
#[derive(Debug, Default)]
pub(crate) struct NoteList {
    /// By [`Weight`], in its order.
    kept: [Vec<Note>; Weight::COUNT],
    left_out: usize,
}

impl NoteList {
    /// Adds `note` unless it is there already.
    pub(crate) fn push(&mut self, note: Note) {
        if let Note::More { count } = note {
            self.leave_out(count);
            return;
        }
        let list = &mut self.kept[note.weight() as usize];
        if list.contains(&note) {
            return;
        }
        if list.len() < MAX_NOTES_PER_ITEM {
            list.push(note);
        } else {
            self.left_out = self.left_out.saturating_add(1);
        }
    }

    /// Whether another note of this weight would be kept. A reader with a long list of settings
    /// asks first, and only counts them ([`NoteList::leave_out`]) when not.
    pub(crate) fn has_room(&self, weight: Weight) -> bool {
        self.kept[weight as usize].len() < MAX_NOTES_PER_ITEM
    }

    /// Counts notes that were not made.
    pub(crate) fn leave_out(&mut self, count: usize) {
        self.left_out = self.left_out.saturating_add(count);
    }

    /// How many bytes the notes take: the room of each and its text.
    pub(crate) fn kept_len(&self) -> usize {
        let room: usize = self.kept.iter().map(Vec::capacity).sum();
        let text: usize = self.kept.iter().flatten().map(Note::text_len).sum();
        room * size_of::<Note>() + text
    }

    /// The notes, at most [`MAX_NOTES_PER_ITEM`]: when there are more, the last one counts the
    /// rest.
    pub(crate) fn into_notes(self) -> Vec<Note> {
        let mut left_out = self.left_out;
        let mut notes: Vec<Note> = self.kept.into_iter().flatten().collect();
        if left_out > 0 || notes.len() > MAX_NOTES_PER_ITEM {
            left_out = left_out.saturating_add(notes.len().saturating_sub(MAX_NOTES_PER_ITEM - 1));
            notes.truncate(MAX_NOTES_PER_ITEM - 1);
            notes.push(Note::More { count: left_out });
        }
        notes
    }
}

/// Adds `note` to the finished notes of an item, within the same bound.
pub(crate) fn add_note(notes: &mut Vec<Note>, note: Note) {
    let mut list = NoteList::default();
    for old in std::mem::take(notes) {
        list.push(old);
    }
    list.push(note);
    *notes = list.into_notes();
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::report::{CredentialProblem, CredentialRole, Label, NotCarriedReason};

    fn unknown(n: usize) -> Note {
        Note::NotCarried {
            setting: Label::new(&format!("setting {n}")),
            reason: NotCarriedReason::Unknown,
        }
    }

    #[test]
    fn what_matters_is_kept_however_much_comes_before_it() {
        let mut list = NoteList::default();
        for n in 0..10_000 {
            list.push(unknown(n));
        }
        let password = Note::CredentialNotImported {
            role: CredentialRole::SignIn,
            problem: CredentialProblem::WindowsAccount,
        };
        list.push(password.clone());
        list.push(password.clone());
        let notes = list.into_notes();
        assert_eq!(notes.len(), MAX_NOTES_PER_ITEM);
        assert_eq!(notes[0], password);
        assert_eq!(
            notes[MAX_NOTES_PER_ITEM - 1],
            Note::More {
                count: 10_001 - (MAX_NOTES_PER_ITEM - 1)
            }
        );
    }

    #[test]
    fn a_full_list_stays_within_its_bound_when_a_note_is_added() {
        let mut list = NoteList::default();
        for n in 0..100 {
            list.push(unknown(n));
        }
        let mut notes = list.into_notes();
        add_note(&mut notes, Note::ProxyCommandOff);
        assert_eq!(notes.len(), MAX_NOTES_PER_ITEM);
        assert_eq!(notes[0], Note::ProxyCommandOff);
        assert_eq!(
            notes.last(),
            Some(&Note::More {
                count: 101 - (MAX_NOTES_PER_ITEM - 1)
            })
        );
    }

    proptest! {
        #[test]
        fn every_note_is_kept_or_counted(numbers in proptest::collection::vec(0usize..90, 0..200)) {
            let mut list = NoteList::default();
            for &n in &numbers {
                list.push(if n < 10 { Note::MayHoldSecret { field: asya_connect_model::Field::Notes } } else { unknown(n) });
            }
            let notes = list.into_notes();
            prop_assert!(notes.len() <= MAX_NOTES_PER_ITEM);
            let counted: usize = notes.iter().map(|n| match n { Note::More { count } => *count, _ => 1 }).sum();
            let distinct: std::collections::BTreeSet<usize> = numbers.iter().map(|&n| n.max(9)).collect();
            prop_assert!(counted >= distinct.len());
            if distinct.len() <= MAX_NOTES_PER_ITEM {
                prop_assert_eq!(counted, distinct.len());
            }
        }
    }
}
