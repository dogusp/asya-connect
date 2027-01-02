//! How much scrollback a terminal keeps, and changing its width without taking more memory than that.
//!
//! `alacritty_terminal` bounds the scrollback by lines alone, and a line is as large as the screen is
//! wide. It is bounded by cells here too ([`MAX_SCROLLBACK_CELLS`]): a wide terminal keeps fewer
//! lines.
//!
//! A change of width needs care of its own (`Grid::resize` of `alacritty_terminal` 0.26.0), because a
//! line's buffer may be longer than the line:
//!
//! - wider: lines that were wrapped are joined, and a `Vec` that grows takes up to twice what it
//!   needs;
//! - narrower: a line is split again and again, and each part keeps the buffer of everything that
//!   came after it. From 2,048 columns to 80, one full line of 48 KiB becomes 13 times as much.
//!
//! None of that is ever given back. So [`resize`] narrows by a quarter of the width at most at a
//! time, and gives every line a buffer of its own length after each step.

use alacritty_terminal::Term;
use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::TermMode;
use alacritty_terminal::term::cell::{Cell, Flags};

use crate::emulator::Dims;
use crate::limits::{MAX_SCROLLBACK_CELLS, MAX_SCROLLBACK_LINES};

/// How many lines of scrollback a terminal of this width keeps, if it is set to `lines`.
pub(crate) fn history_lines(lines: u32, columns: usize) -> usize {
    (lines.min(MAX_SCROLLBACK_LINES) as usize).min(MAX_SCROLLBACK_CELLS / columns.max(1))
}

/// Changes the size. `lines` is what the scrollback is set to. Gives how many lines of it are kept
/// at the new width.
///
/// While it goes on, the screen and the scrollback take three times their cells at most
/// ([`crate::memory_estimate`]).
pub(crate) fn resize<T: EventListener>(
    term: &mut Term<T>,
    columns: usize,
    rows: usize,
    lines: u32,
) -> usize {
    loop {
        let from = term.columns();
        let next = columns.max(from - (from / 4).max(1));
        let most = history_lines(lines, next);
        if next != from {
            with_primary(term, |grid| {
                let keep = if next > from {
                    lines_that_fit(grid, next, most)
                } else {
                    most
                };
                grid.update_history(keep);
            });
        }
        term.resize(Dims {
            columns: next,
            rows,
        });
        if next != from {
            with_primary(term, |grid| {
                grid.update_history(most);
                shrink_buffers(grid);
            });
        }
        if next == columns {
            return most;
        }
    }
}

/// How many of the newest lines of the scrollback to keep, so that they and the screen are no more
/// than `most` lines and a screen once they are `columns` wide. Lines that were wrapped are joined by
/// then, so it may be more than `most` now.
fn lines_that_fit(grid: &Grid<Cell>, columns: usize, most: usize) -> usize {
    let (from, screen) = (grid.columns(), grid.screen_lines());
    let top = grid.topmost_line().0;
    let wrapped = |line: i32| {
        grid[Line(line)][Column(from - 1)]
            .flags
            .contains(Flags::WRAPLINE)
    };
    let mut room = most + screen;
    let (mut kept, mut joined) = (0, 0);
    for line in (top..screen as i32).rev() {
        joined += 1;
        // The rest of this one is above it.
        if line > top && wrapped(line - 1) {
            continue;
        }
        let needed = (joined * from).div_ceil(columns);
        if needed > room {
            // The end of a text that is too long as a whole.
            kept += joined.min(room * columns / from);
            break;
        }
        room -= needed;
        kept += joined;
        joined = 0;
    }
    kept.saturating_sub(screen)
}

/// Gives every line a buffer as long as it is. `Row` does not say how long its buffer is, but a copy
/// has one of exactly its own length.
fn shrink_buffers(grid: &mut Grid<Cell>) {
    for line in grid.topmost_line().0..grid.screen_lines() as i32 {
        let exact = grid[Line(line)].clone();
        grid[Line(line)] = exact;
    }
}

/// Does `work` on the primary screen, which is the one with the scrollback.
///
/// `Term` gives access to the screen in use only. While that is the alternate one, they are swapped
/// for a moment, with an empty one in the alternate's place, as going back to it clears it. What the
/// swap changes beside: the selection ends, which a change of width does anyway, and the primary
/// screen's saved cursor is its cursor, which it became when the alternate screen was entered.
fn with_primary<T: EventListener>(term: &mut Term<T>, work: impl FnOnce(&mut Grid<Cell>)) {
    if !term.mode().contains(TermMode::ALT_SCREEN) {
        return work(term.grid_mut());
    }
    let empty = Grid::new(term.screen_lines(), term.columns(), 0);
    let alternate = std::mem::replace(term.grid_mut(), empty);
    term.swap_alt();
    work(term.grid_mut());
    term.swap_alt();
    *term.grid_mut() = alternate;
}

#[cfg(test)]
mod tests {
    use alacritty_terminal::event::VoidListener;
    use alacritty_terminal::term::Config;
    use proptest::prelude::*;
    use vte::ansi::Processor;

    use super::*;

    fn term(columns: usize, rows: usize, lines: u32) -> Term<VoidListener> {
        let config = Config {
            scrolling_history: history_lines(lines, columns),
            ..Config::default()
        };
        Term::new(config, &Dims { columns, rows }, VoidListener)
    }

    fn feed(term: &mut Term<VoidListener>, text: &str) {
        Processor::<vte::ansi::StdSyncHandler>::new().advance(term, text.as_bytes());
    }

    /// The text of the screen and the scrollback, wrapped lines joined, without the empty end.
    fn text(grid: &Grid<Cell>) -> String {
        let mut text = String::new();
        for line in grid.topmost_line().0..grid.screen_lines() as i32 {
            let row = &grid[Line(line)];
            let hidden = Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER;
            let cells: String = row
                .into_iter()
                .filter(|cell| !cell.flags.intersects(hidden))
                .map(|cell| cell.c)
                .collect();
            if row.last().unwrap().flags.contains(Flags::WRAPLINE) {
                text.push_str(&cells);
            } else {
                text.push_str(cells.trim_end());
                text.push('\n');
            }
        }
        text.trim_end().to_owned()
    }

    #[test]
    fn a_wide_terminal_keeps_fewer_lines() {
        for (columns, lines) in [
            (2, 100_000),
            (240, 100_000),
            (241, 99_585),
            (480, 50_000),
            (960, 25_000),
            (1565, 15_335),
            (2048, 11_718),
        ] {
            assert_eq!(history_lines(u32::MAX, columns), lines, "{columns}");
        }
        // The default is kept at every width.
        assert_eq!(history_lines(10_000, 2048), 10_000);
        assert_eq!(history_lines(0, 80), 0);
    }

    #[test]
    fn a_text_is_the_same_after_every_change_of_width() {
        let mut term = term(200, 5, 1000);
        let mut written = String::new();
        for number in 0..60 {
            written.push_str(&format!("{number} {}\r\n", "ab漢".repeat(number * 3)));
        }
        feed(&mut term, &written);
        let before = text(term.grid());
        assert!(before.starts_with("0\n1 ab漢ab漢ab漢\n2 "));
        for columns in [150, 149, 80, 20, 7, 200, 333, 50, 200] {
            resize(&mut term, columns, 5, 100_000);
            assert_eq!(term.columns(), columns);
            assert_eq!(text(term.grid()), before, "{columns}");
        }
    }

    #[test]
    fn the_scrollback_is_kept_while_the_alternate_screen_is_open() {
        let mut term = term(40, 4, 100);
        for number in 0..50 {
            feed(&mut term, &format!("{number} {}\r\n", "x".repeat(60)));
        }
        let primary = text(term.grid());
        feed(&mut term, "\x1b[?1049h\x1b[Hfull screen");
        resize(&mut term, 9, 4, 1000);
        resize(&mut term, 40, 4, 1000);
        assert!(term.mode().contains(TermMode::ALT_SCREEN));
        assert!(text(term.grid()).starts_with("full scre"));
        feed(&mut term, "\x1b[?1049l");
        assert_eq!(text(term.grid()), primary);
        // The cursor is where the next line goes.
        feed(&mut term, "next");
        assert_eq!(text(term.grid()), format!("{primary}\nnext"));
    }

    #[test]
    fn what_will_be_joined_is_counted_as_joined() {
        // Twelve lines of 10, of which each four are one of 40; the cursor is below them.
        let mut term = term(10, 3, 100);
        for letter in ["a", "b", "c"] {
            feed(&mut term, &format!("{}\r\n", letter.repeat(40)));
        }
        let grid = term.grid();
        assert_eq!(grid.history_size(), 10);
        // Three lines and the empty one: all fit if one of them may be scrollback.
        assert_eq!(lines_that_fit(grid, 40, 1), 10);
        // At 20 columns they are six. Two and a screen of three hold the last two texts whole.
        assert_eq!(lines_that_fit(grid, 20, 2), 6);
        // One text that is longer than all there may be: its end is kept.
        let mut term = self::term(10, 3, 1000);
        feed(&mut term, &"x".repeat(1000));
        assert_eq!(term.grid().history_size(), 97);
        assert_eq!(lines_that_fit(term.grid(), 20, 7), 17);
        assert_eq!(lines_that_fit(term.grid(), 20, 0), 3);
    }

    proptest! {
        #[test]
        fn the_newest_text_is_kept_within_the_limit(
            lengths in prop::collection::vec(0usize..90, 1..60),
            widths in prop::collection::vec(2usize..120, 1..6),
            limit in 0u32..40,
            alternate: bool,
        ) {
            let mut term = term(30, 4, limit);
            for (number, length) in lengths.iter().enumerate() {
                let letter = char::from(b'a' + (number % 26) as u8);
                feed(&mut term, &format!("{}\r\n", letter.to_string().repeat(*length)));
            }
            feed(&mut term, "end");
            let before = text(term.grid());
            if alternate {
                feed(&mut term, "\x1b[?1049h");
            }
            for columns in widths {
                prop_assert_eq!(resize(&mut term, columns, 4, limit), limit as usize);
                prop_assert_eq!(term.columns(), columns);
            }
            if alternate {
                feed(&mut term, "\x1b[?1049l");
            }
            let grid = term.grid();
            prop_assert!(grid.history_size() <= limit as usize);
            for line in grid.topmost_line().0..4 {
                prop_assert_eq!(grid[Line(line)].len(), grid.columns());
            }
            // What is left is the end of what was there.
            let after = text(grid);
            prop_assert!(after.ends_with("end"));
            prop_assert!(before.ends_with(&after), "{after:?}");
        }
    }
}
