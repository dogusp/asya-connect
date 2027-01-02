//! The terminal core of Asya Connect's session workers (ARCHITECTURE sections 2.2, 2.4 and 4.4).
//!
//! It wraps `alacritty_terminal`'s `Term` (pinned at 0.26.0; nothing of its pty or event loop is
//! used) and its `vte` parser (pinned at 0.15.0), runs inside the confined session worker, and turns what a server
//! writes into bounded, serialisable frames for the window. Everything a server sends is treated
//! as hostile (the `untrusted-remote` skill):
//!
//! - every quantity a server can grow has a maximum in [`limits`]: OSC strings, combining marks
//!   per cell, titles, hyperlinks, pending replies, search work;
//! - OSC 52 clipboard writes and reads are refused and reported ([`wire::TerminalOutput::ClipboardRefused`]);
//! - nothing a server wrote is ever sent back to it: the replies are `Term`'s fixed-format
//!   answers (device attributes, cursor and mode reports, keyboard mode) and colour and size
//!   answers from our own palette and window. There is no title report, no screen read-back
//!   (DECRQCRA) and no DECRQSS answer;
//! - titles and hyperlink targets reach the window as plain text ([`text`]), and hyperlinks only
//!   with an `http` or `https` target or a plain `mailto` address ([`wire::link`]), opened only
//!   by the user;
//! - work per parser step is bounded: a step ends once its budget of cells is used up
//!   (`ESC # 8`, erasing, text in insert mode, line feeds that move a scroll region), a repeat (`CSI n b`) larger than the budget is
//!   split across steps without changing what it prints, and [`Terminal::feed`] stops at its
//!   deadline, so the worker answers the window between steps;
//! - `alacritty_terminal` and `vte` log through the `log` crate, at trace and debug level with
//!   session content (titles, unhandled sequences). The worker must not install a `log` logger
//!   or bridge (`tracing-log`) for them; this crate's own logs carry no session content.
//!
//! The worker owns one [`Terminal`] per session: [`Terminal::feed`] with the server's bytes until
//! a deadline (feeding the rest after it has handled the window's commands, and feeding again,
//! with no bytes if there are none, while [`Terminal::output_pending`] says that a split repeat, a
//! change of size or a smaller scrollback is not finished),
//! [`Terminal::take_replies`] for what goes back, [`Terminal::handle`] for each
//! [`wire::TerminalCommand`] from the window, and [`Terminal::take_frame`] at the display's
//! refresh rate at most. Several terminals of one connection share the cells of their scrollback
//! ([`Terminal::set_cell_limit`]); after a lost connection [`Terminal::restart`] makes one ready for
//! the next shell, and [`Terminal::text`] gives all its text for a file. The [`wire`] types (`asya-connect-terminal-wire`) travel through
//! `asya-connect-ipc`; the main process links only that crate and checks every message with a
//! [`wire::TerminalSession`].

#[cfg(test)]
mod differential;
mod emulator;
mod extract;
mod guard;
pub mod input;
pub mod limits;
mod scrollback;
mod search;
mod snapshot;

/// The messages to and from the window, shared with the main process.
pub use asya_connect_terminal_wire as wire;
pub use asya_connect_terminal_wire::{Palette, palette, text};
pub use emulator::{
    DEFAULT_SEARCH_BUDGET, MemoryEstimate, Outbox, Terminal, TerminalConfig, TerminalError,
    memory_estimate,
};
pub use extract::{TextChanged, TextPosition};
