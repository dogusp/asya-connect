//! Every bound the terminal core enforces, in one place, each with its reason.
//!
//! The remote side controls the byte stream a terminal parses, so every quantity it can make grow
//! (strings, marks on a cell, replies, matches, work per step) has a maximum. The bounds on the
//! messages between worker and window live in `asya-connect-terminal-wire` and are re-exported
//! here; the ones below concern only the worker.

pub use asya_connect_terminal_wire::limits::*;

/// The longest OSC string passed to the emulator, in bytes. A longer one is dropped whole, never
/// cut: a cut hyperlink or colour would be a different, wrong one. An endless OSC string grew to
/// 1 GiB in M0; 4 KiB holds the longest legitimate one, an OSC 8 hyperlink with VTE's limits
/// ([`MAX_HYPERLINK_URI_BYTES`] plus [`MAX_HYPERLINK_ID_BYTES`]).
pub const MAX_OSC_BYTES: usize = 4096;

/// The most reply bytes (device attributes, cursor reports, colour answers) waiting to be sent
/// back to the server. A server that floods queries gets its replies dropped beyond this, so a
/// query flood cannot grow the worker's memory.
pub const MAX_PENDING_REPLY_BYTES: usize = 64 * 1024;

/// The most bytes of the line that [`crate::Terminal::restart`] writes between an old shell and the new
/// one.
pub const MAX_RESTART_LINE_BYTES: usize = 1024;

/// The most cells of scrollback a terminal keeps, whatever number of lines it is set to: 549 MiB at 24
/// bytes a cell. That is all of [`MAX_SCROLLBACK_LINES`] up to 240 columns, 50,000 lines at 480 (3,840
/// pixels at 8 a column) and 11,718 at [`MAX_COLUMNS`]; [`DEFAULT_SCROLLBACK_LINES`] fits at every width.
///
/// A change of width takes three times as much for a moment ([`crate::memory_estimate`]), and a
/// session has 4 GiB for all it does (`asya-connect-sandbox`, `memory.rs`).
pub const MAX_SCROLLBACK_CELLS: usize = 24_000_000;

/// The most cells [`crate::Terminal::resize`] reads and writes before it returns; what is more is left to
/// [`crate::Terminal::feed`]. Nearly all of an ordinary screen's resizes are below it: 80 columns with
/// 2,000 lines of scrollback, a quarter narrower, are 0.5 million. Above it a resize would hold up
/// everything else the worker does: a step over [`MAX_SCROLLBACK_CELLS`] takes an estimated 0.3 to 1 s,
/// and from 2,048 columns to 80 there are 24 of them. `examples/step_costs.rs` measures both.
pub const RESIZE_NOW_CELLS: usize = 1_000_000;

/// Bytes handed to the emulator in one step. Replies are collected after every step, so the
/// queue of replies a single step can produce stays small.
pub const FEED_STEP_BYTES: usize = 4096;

/// Lines searched above and below the viewport for matches that start or end outside it.
pub const SEARCH_CONTEXT_LINES: usize = 100;

/// Lines searched between two checks of the time budget.
pub const SEARCH_SLICE_LINES: usize = 512;

/// The least work a single parser step may do, in cells; a step may always do one screen's
/// cells, about the most a single sequence costs (a mode list may ask for a clear
/// with each of its 32 entries, `CSI ? 3 ; 3 ; … h`, but clearing a clean row again costs one step a
/// row; and freeing the scrollback, RIS or `CSI 3 J`, takes as long as the scrollback is). Some sequences touch many cells for few bytes
/// (`ESC # 8` fills the screen for three bytes, `CSI n b` repeats a character `n` times, every
/// character printed in insert mode shifts its line, a line feed moves a scroll region), so a step ends once its budget is used
/// up, a repeat larger than the budget is split across steps, and [`crate::Terminal::feed`]
/// checks its deadline between steps. The measurements are in ARCHITECTURE section 4.4 and
/// come from `examples/step_costs.rs`.
pub const MIN_STEP_CELLS: usize = 64 * 1024;

/// The work of one repeated character, in cells of the step budget, whatever its width (the
/// filter does not know which character is repeated). Measured in release on the largest screen
/// (2048 by 1024, 2026-12-22, `examples/step_costs.rs`, three runs on a loaded machine): alone,
/// the fastest of seven runs, a cell of `ESC # 8` took 2.6 to 3.5 ns, a repeated narrow
/// character 8.6 to 12.8 ns and a wide one 17.6 to 25.0 ns; in a flood of `CSI 65535 b`,
/// which also grows the scrollback to its limit (a new 48 KiB line per 1,024 wide characters),
/// a wide character took about 71 ns against 4 ns per cell of `ESC # 8` (the steps' means).
/// Sixteen keeps a step of wide repeats near a step of `ESC # 8`; narrow ones take less. In
/// insert mode each character costs a line's cells more (2.6 ns per column shifted).
pub const REPEAT_CELL_COST: usize = 16;

/// The work of moving one line of the screen by a place, in cells of the step budget: a line
/// feed at the bottom of a scroll region that does not start at the top swaps every line of the
/// region (`Grid::scroll_up`, alacritty_terminal 0.26.0), for one byte. When a line feed counted
/// as one cell, a step of them (4,096, [`FEED_STEP_BYTES`]) took 97 ms on the largest screen.
/// With a region of nearly all its 1,024 lines that is 23 ns a line, against 2.6 to 3.5 ns for a
/// cell of `ESC # 8`: seven to nine cells. `examples/step_costs.rs` measures it directly.
pub const LINE_MOVE_COST: usize = 8;

/// The work of `CSI 22 t` (push the title), in cells of the step budget: with `Term`'s title
/// stack full (4,096 titles) each push moves the whole stack, 96 KiB, down by one and copies a
/// title. Estimated from the bytes it moves; `examples/step_costs.rs` measures it.
pub const TITLE_PUSH_COST: usize = 2048;

/// The most lines one scroll request moves the view; the scrollback and a screen are less.
pub const MAX_SCROLL_LINES: i32 = MAX_SCROLLBACK_LINES as i32 + MAX_ROWS as i32;
