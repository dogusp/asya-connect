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
//! None of that is ever given back. So a terminal gets narrower by a quarter of its width at most at a
//! time, and every line gets a buffer of its own length after each change ([`Resizing`]). That also
//! makes it work that can be left and taken up again: a full scrollback takes seconds, and the worker
//! has to answer the window meanwhile.

use alacritty_terminal::Term;
use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::TermMode;
use alacritty_terminal::term::cell::{Cell, Flags};

use crate::emulator::Dims;
use crate::limits::{MAX_SCROLLBACK_CELLS, MAX_SCROLLBACK_LINES};

/// How much scrollback a terminal may keep: so many lines, and no more cells than so many.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Scrollback {
    lines: u32,
    cells: usize,
}

impl Scrollback {
    /// As many lines as the terminal is set to, and the cells of a terminal that shares them with no
    /// other ([`MAX_SCROLLBACK_CELLS`]).
    pub(crate) fn of(lines: u32) -> Self {
        Self {
            lines: lines.min(MAX_SCROLLBACK_LINES),
            cells: MAX_SCROLLBACK_CELLS,
        }
    }

    /// The same with this many cells, [`MAX_SCROLLBACK_CELLS`] at most.
    pub(crate) fn with_cells(self, cells: usize) -> Self {
        Self {
            cells: cells.min(MAX_SCROLLBACK_CELLS),
            ..self
        }
    }

    /// How many lines a terminal of this width keeps.
    pub(crate) fn lines_at(self, columns: usize) -> usize {
        (self.lines as usize).min(self.cells / columns.max(1))
    }
}

/// Lets go of the oldest lines beyond what the terminal may keep, about `cells` cells of them at most,
/// and says whether none is left to let go. A terminal that may keep more than before does so from
/// then on.
pub(crate) fn trim<T: EventListener>(term: &mut Term<T>, most: Scrollback, cells: usize) -> bool {
    let columns = term.columns();
    let most = most.lines_at(columns);
    with_primary(term, |grid| {
        let step = (cells / columns).max(1);
        let keep = most.max(grid.history_size().saturating_sub(step));
        grid.update_history(keep);
        keep == most
    })
}

/// Lets go of the whole scrollback. The memory of its lines is given back too, and not kept for
/// later ones as `Term` does: what the user wants forgotten is gone.
pub(crate) fn clear<T: EventListener>(term: &mut Term<T>) {
    with_primary(term, |grid| {
        grid.clear_history();
        grid.truncate();
    });
}

/// A change of size that is carried out in steps, each at most a few passes over the screen and the
/// scrollback. Between two steps the terminal is whole, at a width on the way.
///
/// While it goes on, the screen and the scrollback take three times their cells at most
/// ([`crate::memory_estimate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Resizing {
    columns: usize,
    rows: usize,
    /// The last step left lines with buffers longer than they are.
    is_loose: bool,
}

impl Resizing {
    /// A change to this size.
    pub(crate) fn to(columns: usize, rows: usize) -> Self {
        Self {
            columns,
            rows,
            is_loose: false,
        }
    }

    /// Goes to this size instead, from wherever it is now.
    pub(crate) fn change(&mut self, columns: usize, rows: usize) {
        (self.columns, self.rows) = (columns, rows);
    }

    /// The columns and rows it goes to.
    pub(crate) fn target(&self) -> (usize, usize) {
        (self.columns, self.rows)
    }

    /// Whether nothing is left to do.
    pub(crate) fn is_done<T: EventListener>(&self, term: &Term<T>) -> bool {
        !self.is_loose && term.columns() == self.columns && term.screen_lines() == self.rows
    }

    /// The next width on the way. A terminal becomes wider at once.
    fn next_width(&self, from: usize) -> usize {
        self.columns.max(from - (from / 4).max(1))
    }

    /// About how many cells the next step reads and writes. A change of the rows alone moves lines
    /// and no cells, and counts as none.
    pub(crate) fn next_cells<T: EventListener>(
        &self,
        term: &mut Term<T>,
        most: Scrollback,
    ) -> usize {
        let from = term.columns();
        if !self.is_loose && from == self.columns {
            return 0;
        }
        let (next, screen) = (self.next_width(from), self.rows.max(term.screen_lines()));
        // Both screens.
        let now = with_primary(term, |grid| grid.history_size()) + 2 * screen;
        if self.is_loose {
            return now * from;
        }
        let then = now.min(most.lines_at(next) + 2 * screen);
        now * from + then * next
    }

    /// Carries out the next step. `most` is how much scrollback there may be.
    pub(crate) fn step<T: EventListener>(&mut self, term: &mut Term<T>, most: Scrollback) {
        if std::mem::take(&mut self.is_loose) {
            with_primary(term, shrink_buffers);
            return;
        }
        let from = term.columns();
        // The rows first, while the scrollback may still have all the lines of this width: what a
        // lower screen pushes up goes there.
        term.resize(Dims {
            columns: from,
            rows: self.rows,
        });
        let next = self.next_width(from);
        if next == from {
            return;
        }
        let most = most.lines_at(next);
        with_primary(term, |grid| {
            let keep = if next > from {
                lines_that_fit(grid, next, most)
            } else {
                most
            };
            grid.update_history(keep);
        });
        term.resize(Dims {
            columns: next,
            rows: self.rows,
        });
        with_primary(term, |grid| grid.update_history(most));
        self.is_loose = true;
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

/// Does `work` on the primary screen ([`on_primary`]).
fn with_primary<T: EventListener, R>(
    term: &mut Term<T>,
    work: impl FnOnce(&mut Grid<Cell>) -> R,
) -> R {
    on_primary(term, |term| work(term.grid_mut()))
}

/// Does `work` while the primary screen, which is the one with the scrollback, is the one in use.
///
/// `Term` gives access to the screen in use only. While that is the alternate one, they are swapped
/// for a moment, with an empty one in the alternate's place, as going back to it clears it. What the
/// swap changes beside: the selection ends, and the primary screen's saved cursor is its cursor,
/// which it became when the alternate screen was entered.
pub(crate) fn on_primary<T: EventListener, R>(
    term: &mut Term<T>,
    work: impl FnOnce(&mut Term<T>) -> R,
) -> R {
    if !term.mode().contains(TermMode::ALT_SCREEN) {
        return work(term);
    }
    let empty = Grid::new(term.screen_lines(), term.columns(), 0);
    let alternate = std::mem::replace(term.grid_mut(), empty);
    term.swap_alt();
    let result = work(term);
    term.swap_alt();
    *term.grid_mut() = alternate;
    result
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
            scrolling_history: Scrollback::of(lines).lines_at(columns),
            ..Config::default()
        };
        Term::new(config, &Dims { columns, rows }, VoidListener)
    }

    /// Changes the size, all steps of it, and gives how many lines of scrollback there may be.
    fn resize(term: &mut Term<VoidListener>, columns: usize, rows: usize, lines: u32) -> usize {
        let mut resizing = Resizing::to(columns, rows);
        let mut steps = 0;
        while !resizing.is_done(term) {
            resizing.step(term, Scrollback::of(lines));
            steps += 1;
            assert!(steps < 100, "to {columns} by {rows}");
        }
        assert_eq!((term.columns(), term.screen_lines()), (columns, rows));
        Scrollback::of(lines).lines_at(columns)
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
            assert_eq!(
                Scrollback::of(u32::MAX).lines_at(columns),
                lines,
                "{columns}"
            );
        }
        // The default is kept at every width.
        assert_eq!(Scrollback::of(10_000).lines_at(2048), 10_000);
        assert_eq!(Scrollback::of(0).lines_at(80), 0);
    }

    #[test]
    fn terminals_that_share_the_cells_keep_their_part_of_them() {
        // Two, three and four of them on one connection, and the default of 10,000 lines.
        for (terminals, columns, lines) in [(2, 240, 50_000), (3, 240, 33_333), (4, 240, 25_000)] {
            let most = Scrollback::of(u32::MAX).with_cells(MAX_SCROLLBACK_CELLS / terminals);
            assert_eq!(most.lines_at(columns), lines, "{terminals}");
        }
        let fourth = Scrollback::of(10_000).with_cells(MAX_SCROLLBACK_CELLS / 4);
        assert_eq!(fourth.lines_at(600), 10_000);
        assert_eq!(fourth.lines_at(601), 9_983);
        // Never more than one has alone.
        let most = Scrollback::of(u32::MAX).with_cells(usize::MAX);
        assert_eq!(most, Scrollback::of(u32::MAX));
        assert_eq!(most.with_cells(0).lines_at(80), 0);
    }

    #[test]
    fn the_oldest_lines_go_in_steps_and_from_the_primary_screen() {
        for alternate in [false, true] {
            let mut term = term(10, 2, 100);
            for number in 0..50 {
                feed(&mut term, &format!("{number}\r\n"));
            }
            let all = text(term.grid());
            if alternate {
                feed(&mut term, "\x1b[?1049h\x1b[Hother");
            }
            let most = Scrollback::of(100).with_cells(200);
            // 49 lines, of which 20 stay: 12 a step.
            let mut left = Vec::new();
            loop {
                let is_done = trim(&mut term, most, 120);
                left.push(with_primary(&mut term, |grid| grid.history_size()));
                if is_done {
                    break;
                }
            }
            assert_eq!(left, [37, 25, 20], "{alternate}");
            if alternate {
                assert_eq!(text(term.grid()), "other");
                feed(&mut term, "\x1b[?1049l");
            }
            assert!(all.ends_with(&text(term.grid())));
            assert!(text(term.grid()).starts_with("29\n"));
            // No more than that from now on, until there may be more again.
            feed(&mut term, &"x\r\n".repeat(30));
            assert_eq!(term.grid().history_size(), 20);
            assert!(trim(&mut term, Scrollback::of(100), 1));
            feed(&mut term, &"x\r\n".repeat(30));
            assert_eq!(term.grid().history_size(), 50);
        }
    }

    #[test]
    fn a_cleared_scrollback_leaves_the_screen_and_fills_again() {
        for alternate in [false, true] {
            let mut term = term(10, 3, 100);
            for number in 0..50 {
                feed(&mut term, &format!("{number}\r\n"));
            }
            if alternate {
                feed(&mut term, "\x1b[?1049h\x1b[Hother");
            }
            clear(&mut term);
            if alternate {
                assert_eq!(text(term.grid()), "other");
                feed(&mut term, "\x1b[?1049l");
            }
            assert_eq!(term.grid().history_size(), 0);
            assert_eq!(text(term.grid()), "48\n49");
            feed(&mut term, "50\r\n51\r\n");
            assert_eq!(term.grid().history_size(), 2);
            assert_eq!(text(term.grid()), "48\n49\n50\n51");
        }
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
    fn a_lower_and_wider_screen_loses_no_line() {
        for alternate in [false, true] {
            let mut term = term(80, 50, 10_000);
            let written: Vec<String> = (0..50).map(|number| format!("line {number}")).collect();
            feed(&mut term, &written.join("\r\n"));
            assert_eq!(term.grid().history_size(), 0);
            if alternate {
                feed(&mut term, "\x1b[?1049h");
            }
            resize(&mut term, 100, 30, 10_000);
            if alternate {
                feed(&mut term, "\x1b[?1049l");
            }
            assert_eq!(term.grid().history_size(), 20, "{alternate}");
            assert_eq!(text(term.grid()), written.join("\n"), "{alternate}");
        }
    }

    #[test]
    fn a_step_narrows_by_a_quarter_at_most_and_every_other_one_shortens_the_buffers() {
        let mut term = term(2048, 4, 100);
        feed(&mut term, &"x".repeat(9000));
        let before = text(term.grid());
        let mut resizing = Resizing::to(80, 4);
        let mut widths = Vec::new();
        while !resizing.is_done(&term) {
            let from = term.columns();
            assert!(
                resizing.next_cells(&mut term, Scrollback::of(1000))
                    >= from * term.grid().total_lines()
            );
            resizing.step(&mut term, Scrollback::of(1000));
            // Between two steps everything is there, at the width on the way.
            assert_eq!(text(term.grid()), before);
            if resizing.is_loose {
                assert!(term.columns() >= from - from / 4);
                widths.push(term.columns());
            } else {
                assert_eq!(term.columns(), from);
            }
        }
        assert_eq!(
            widths,
            [1536, 1152, 864, 648, 486, 365, 274, 206, 155, 117, 88, 80]
        );
    }

    #[test]
    fn another_size_is_gone_to_from_the_width_on_the_way() {
        let mut term = term(200, 4, 1000);
        feed(&mut term, &"ab漢 ".repeat(300));
        let before = text(term.grid());
        let mut resizing = Resizing::to(20, 4);
        resizing.step(&mut term, Scrollback::of(1000));
        assert_eq!(term.columns(), 150);
        resizing.change(170, 6);
        // The buffers come first: nothing is ever reflowed twice without it.
        resizing.step(&mut term, Scrollback::of(1000));
        assert_eq!((term.columns(), term.screen_lines()), (150, 4));
        assert!(!resizing.is_done(&term));
        resizing.step(&mut term, Scrollback::of(1000));
        assert_eq!((term.columns(), term.screen_lines()), (170, 6));
        resizing.step(&mut term, Scrollback::of(1000));
        assert!(resizing.is_done(&term));
        assert_eq!(text(term.grid()), before);
        // Back to the size it has, before anything was done: nothing is.
        let mut resizing = Resizing::to(20, 4);
        resizing.change(170, 6);
        assert!(resizing.is_done(&term));
    }

    #[test]
    fn a_change_of_the_rows_alone_counts_as_no_work() {
        let mut term = term(40, 10, 1000);
        feed(&mut term, &"x\r\n".repeat(300));
        let mut resizing = Resizing::to(40, 5);
        assert_eq!(resizing.next_cells(&mut term, Scrollback::of(1000)), 0);
        resizing.step(&mut term, Scrollback::of(1000));
        assert!(resizing.is_done(&term));
        assert_eq!(term.grid().total_lines(), 301);
        // Wider: as many lines, each of them longer.
        let resizing = Resizing::to(400, 5);
        assert!(resizing.next_cells(&mut term, Scrollback::of(1000)) >= 301 * 440);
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

    /// Lines of one letter each, and `end` where the cursor is.
    fn lines_of_letters(lengths: &[usize]) -> String {
        let mut lines = String::new();
        for (number, length) in lengths.iter().enumerate() {
            let letter = char::from(b'a' + (number % 26) as u8);
            lines.push_str(&format!("{}\r\n", letter.to_string().repeat(*length)));
        }
        lines + "end"
    }

    proptest! {
        #[test]
        fn the_newest_text_is_kept_within_the_limit(
            lengths in prop::collection::vec(0usize..90, 1..60),
            sizes in prop::collection::vec((2usize..120, 1usize..12), 1..6),
            limit in 0u32..40,
            alternate: bool,
        ) {
            let mut term = term(30, 4, limit);
            feed(&mut term, &lines_of_letters(&lengths));
            let before = text(term.grid());
            if alternate {
                feed(&mut term, "\x1b[?1049h");
            }
            for (columns, rows) in sizes {
                prop_assert_eq!(resize(&mut term, columns, rows, limit), limit as usize);
            }
            if alternate {
                feed(&mut term, "\x1b[?1049l");
            }
            let grid = term.grid();
            prop_assert!(grid.history_size() <= limit as usize);
            for line in grid.topmost_line().0..grid.screen_lines() as i32 {
                prop_assert_eq!(grid[Line(line)].len(), grid.columns());
            }
            // What is left is the end of what was there.
            let after = text(grid);
            prop_assert!(after.ends_with("end"));
            prop_assert!(before.ends_with(&after), "{after:?}");
        }

        #[test]
        fn no_text_is_lost_while_there_is_room(
            lengths in prop::collection::vec(0usize..90, 1..60),
            sizes in prop::collection::vec((4usize..120, 1usize..12), 1..6),
            alternate: bool,
        ) {
            // 60 lines of 90 in a terminal of four columns are 1,380.
            let mut term = term(30, 4, 2000);
            feed(&mut term, &lines_of_letters(&lengths));
            let before = text(term.grid());
            if alternate {
                feed(&mut term, "\x1b[?1049h");
            }
            for (columns, rows) in sizes {
                resize(&mut term, columns, rows, 2000);
            }
            if alternate {
                feed(&mut term, "\x1b[?1049l");
            }
            prop_assert_eq!(text(term.grid()), before);
        }
    }
}
