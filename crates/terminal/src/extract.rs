//! The text of the grid: of a selection, for a copy, and of everything, for a file.
//!
//! What a line becomes is what `alacritty_terminal` makes of it (`Term::bounds_to_string`): a wide
//! character once, a tab as a tab, no blanks at the end, and no line break where a line only went on
//! because it was full. Two mistakes of its version 0.26.0 are kept away from it here, both of which a
//! server can bring about with a few bytes:
//!
//! - **The second half of a wide character in the first column**, where deleting the first half
//!   leaves it (`CSI P`): `line_to_string` begins a column before the first. That is a panic where
//!   overflow is checked, and otherwise the line comes out empty: what the user sees and copies would
//!   not be in the copy.
//! - **A line that ends with the blank before a wide character that no longer fitted**: if it is the
//!   last one asked for, `line_to_string` adds the first character of the line *above* it, which on
//!   the topmost line is outside the grid.

use alacritty_terminal::Term;
use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::selection::{SelectionRange, SelectionType};
use alacritty_terminal::term::cell::{Flags, LineLength};

/// Whether the line goes on in the one below.
fn goes_on<T: EventListener>(term: &Term<T>, line: Line) -> bool {
    term.grid()[line][term.last_column()]
        .flags
        .contains(Flags::WRAPLINE)
}

/// The text of a line from one column to another, both included, without a line break.
fn part<T: EventListener>(
    term: &Term<T>,
    line: Line,
    mut first: Column,
    mut last: Column,
) -> String {
    let row = &term.grid()[line];
    if row.line_length() <= first {
        return String::new();
    }
    let mut text = String::new();
    // See above: the half is a blank, as it is drawn.
    if first == Column(0) && row[first].flags.contains(Flags::WIDE_CHAR_SPACER) {
        text.push(' ');
        first = Column(1);
    }
    if last == term.last_column() && row[last].flags.contains(Flags::LEADING_WIDE_CHAR_SPACER) {
        last = Column(last.0 - 1);
    }
    if first <= last {
        text += &term.bounds_to_string(Point::new(line, first), Point::new(line, last));
    }
    text
}

/// The text of a selection. `range` covers at least one cell.
pub(crate) fn selection<T: EventListener>(
    term: &Term<T>,
    range: &SelectionRange,
    kind: SelectionType,
) -> String {
    let mut text = String::new();
    for line in (range.start.line.0..=range.end.line.0).map(Line) {
        let is_last = line == range.end.line;
        if range.is_block {
            text += part(term, line, range.start.column, range.end.column).trim_end();
            if !is_last {
                text.push('\n');
            }
            continue;
        }
        let first = if line == range.start.line {
            range.start.column
        } else {
            Column(0)
        };
        let last = if is_last {
            range.end.column
        } else {
            term.last_column()
        };
        text += &part(term, line, first, last);
        if !is_last && !goes_on(term, line) {
            text.push('\n');
        }
    }
    if kind == SelectionType::Lines {
        text.push('\n');
    }
    text
}

/// How far [`crate::Terminal::text`] has come. A new one begins with the oldest line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TextPosition {
    /// The next line, counted from the oldest.
    line: usize,
    /// How many bytes of it were given already.
    bytes: usize,
    /// What the first call found, if there was one.
    found: Option<Found>,
}

/// What was there when a text was begun.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Found {
    /// The state of the terminal's text ([`crate::Terminal::text`]).
    version: u64,
    /// The line after the last one that holds something, counted from the oldest.
    end: usize,
}

/// The terminal's text changed between two pieces of it, so they do not fit together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the terminal's text changed while it was read")]
pub struct TextChanged;

/// The fewest bytes a piece may have: one character.
const LEAST_PIECE: usize = 4;

/// Appends the next piece of the whole text of `term`'s screen and scrollback
/// ([`crate::Terminal::text`]).
pub(crate) fn piece<T: EventListener>(
    term: &Term<T>,
    version: u64,
    from: &mut TextPosition,
    out: &mut Vec<u8>,
    most: usize,
) -> Result<usize, TextChanged> {
    let top = term.topmost_line().0;
    // Both are within the grid, whose lines are numbered in an `i32`.
    let line_at = |number: usize| Line(top + number as i32);
    let found = match from.found {
        Some(found) if found.version != version => return Err(TextChanged),
        Some(found) => found,
        None => {
            let end = (0..term.grid().total_lines())
                .rev()
                .find(|number| term.grid()[line_at(*number)].line_length() > Column(0))
                .map_or(0, |last| last + 1);
            *from.found.insert(Found { version, end })
        }
    };
    let most = most.max(LEAST_PIECE);
    let mut given = 0;
    while from.line < found.end && given < most {
        let line = line_at(from.line);
        let mut text = part(term, line, Column(0), term.last_column());
        if from.line + 1 == found.end || !goes_on(term, line) {
            text.push('\n');
        }
        let rest = text.get(from.bytes..).unwrap_or_default();
        let room = most - given;
        if rest.len() <= room {
            out.extend_from_slice(rest.as_bytes());
            given += rest.len();
            from.line += 1;
            from.bytes = 0;
            continue;
        }
        // Index 0 is a boundary, so there always is one.
        let cut = (0..=room).rev().find(|cut| rest.is_char_boundary(*cut));
        let cut = cut.unwrap_or(0);
        out.extend_from_slice(&rest.as_bytes()[..cut]);
        from.bytes += cut;
        given += cut;
        break;
    }
    Ok(given)
}
