//! Differential tests of the whole terminal against an unfiltered `alacritty_terminal`: the
//! byte filter's work budget may split a repeat (`CSI n b`) across steps and end a step inside a
//! sequence, and the guard stops a backward tab (`CSI n Z`) that no longer moves; the screen, the
//! scrollback, the cursor and the modes must end exactly as when the parser gets every byte at
//! once with nothing in between.
//!
//! The reference is a plain `Term` driven by a plain `vte::ansi::Processor`; both sides are
//! drawn with the same row encoding (`crate::snapshot::encode_row`), which keeps at most
//! [`crate::limits::MAX_COMBINING_MARKS`] marks per cell, the cap the guard applies while
//! parsing.

use std::time::Instant;

use alacritty_terminal::Term;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::Line;
use alacritty_terminal::term::{Config, Osc52};
use proptest::prelude::*;
use vte::ansi::Processor;

use crate::emulator::{Listener, TerminalConfig};
use crate::snapshot::encode_row;
use crate::wire::{Span, TerminalSize};
use crate::{Palette, Terminal};

struct Dims(usize, usize);

impl Dimensions for Dims {
    fn total_lines(&self) -> usize {
        self.1
    }
    fn screen_lines(&self) -> usize {
        self.1
    }
    fn columns(&self) -> usize {
        self.0
    }
}

const SCROLLBACK: u32 = 10_000;

fn ours(columns: u16, rows: u16, budget: usize) -> Terminal {
    let mut t = Terminal::new(TerminalConfig {
        size: TerminalSize {
            columns,
            rows,
            cell_width: 8,
            cell_height: 16,
        },
        scrollback_lines: SCROLLBACK,
        palette: Palette::DARK,
        ..TerminalConfig::default()
    });
    t.set_step_budget(budget);
    t
}

/// The reference: `Term` configured as `Terminal::new` configures it, parsing `input` at once.
fn reference(columns: u16, rows: u16, input: &[u8]) -> Term<Listener> {
    let config = Config {
        scrolling_history: SCROLLBACK as usize,
        kitty_keyboard: false,
        osc52: Osc52::Disabled,
        ..Config::default()
    };
    let mut term = Term::new(
        config,
        &Dims(usize::from(columns), usize::from(rows)),
        Listener::default(),
    );
    let mut processor: Processor = Processor::new();
    processor.advance(&mut term, input);
    term
}

/// Every line of the scrollback and the screen, the cursor and the modes.
#[derive(Debug, PartialEq, Eq)]
struct Picture {
    lines: Vec<Vec<Span>>,
    cursor: (i32, usize, bool),
    modes: String,
}

fn picture(term: &Term<Listener>) -> Picture {
    let palette = Palette::DARK;
    let lines = (term.topmost_line().0..=term.bottommost_line().0)
        .map(|line| encode_row(term, Line(line), &palette))
        .collect();
    let cursor = &term.grid().cursor;
    Picture {
        lines,
        cursor: (
            cursor.point.line.0,
            cursor.point.column.0,
            cursor.input_needs_wrap,
        ),
        modes: format!("{:?}", term.mode()),
    }
}

/// Feeds `input` in pieces of `piece` bytes, one step per call (the deadline has always
/// passed), until everything is parsed and every split repeat printed.
fn feed_in_steps(t: &mut Terminal, input: &[u8], piece: usize) {
    for chunk in input.chunks(piece.max(1)) {
        let mut rest = chunk;
        while !rest.is_empty() || t.output_pending() {
            let pending = t.output_pending();
            let taken = t.feed(rest, Instant::now());
            assert!(taken > 0 || pending, "no progress");
            rest = &rest[taken..];
        }
    }
}

fn compare(columns: u16, rows: u16, budget: usize, piece: usize, input: &[u8]) {
    let mut t = ours(columns, rows, budget);
    feed_in_steps(&mut t, input, piece);
    let expected = picture(&reference(columns, rows, input));
    let got = picture(t.term());
    assert_eq!(
        got,
        expected,
        "{columns}x{rows}, budget {budget}, pieces of {piece}: {:?}",
        String::from_utf8_lossy(input)
    );
}

/// The case the security review found: a wide character repeated on an odd number of columns
/// wraps every `columns - 1` cells, which a repeat cut by the screen's geometry got wrong.
#[test]
fn a_repeated_wide_character_ends_as_written_on_any_width() {
    for columns in 2..=9 {
        for rows in 1..=4 {
            for count in [10u32, 37, 100, 1001, 65_535] {
                let input = format!("漢\x1b[{count}bZ");
                compare(columns, rows, 64, 4096, input.as_bytes());
            }
        }
    }
    // The review's own example: 7 by 1, the cursor ends at column 3 after `Z`.
    let mut t = ours(7, 1, 64);
    feed_in_steps(&mut t, "漢\x1b[65535bZ".as_bytes(), 4096);
    assert_eq!(t.row_text(0), "漢Z    ");
    assert_eq!(t.term().grid().cursor.point.column.0, 3);
}

/// Combining marks repeated on screens smaller than the mark cap.
#[test]
fn a_repeated_combining_mark_ends_as_written_on_tiny_screens() {
    for (columns, rows) in [(2, 1), (3, 2), (4, 3), (80, 24)] {
        for input in [
            "e\u{301}\x1b[65535bZ",
            "漢\u{301}\x1b[40b",
            "\u{301}\x1b[20b",
        ] {
            compare(columns, rows, 64, 4096, input.as_bytes());
        }
    }
}

/// Backward tabs with and without tab stops: the guard leaves out only the tabs that move
/// nothing.
#[test]
fn backward_tabs_end_where_they_would_unguarded() {
    for stops in [
        "",
        "\x1b[3g",
        "\x1b[3g\x1b[5G\x1bH\x1b[12G\x1bH",
        "\x1b[1G\x1b[g",
    ] {
        for column in [1u32, 2, 5, 6, 12, 20, 40] {
            for count in [0u32, 1, 2, 3, 7, 300] {
                let input = format!("{stops}\x1b[{column}G\x1b[{count}ZZ");
                compare(40, 2, 64, 4096, input.as_bytes());
            }
        }
    }
    // The widest screen without a tab stop, a read full of the largest count. Unguarded this is
    // 69 thousand million columns looked at, which no build finishes in a test's time.
    let mut t = ours(2048, 1, 2048);
    let flood = [&b"\x1b[3g\x1b[2048G"[..], &b"\x1b[65535Z".repeat(512)].concat();
    feed_in_steps(&mut t, &flood, 4096);
    assert_eq!(t.term().grid().cursor.point.column.0, 2047);
}

/// Scrolling a region, by line feeds alone and among text, ends the same however few cells a
/// step may touch.
#[test]
fn a_scrolled_region_ends_as_written_in_small_steps() {
    let lines: String = ('a'..='h').map(|c| format!("{c}\r\n")).collect();
    for region in ["\x1b[r", "\x1b[1;5r", "\x1b[2;5r", "\x1b[3r"] {
        for scroll in [
            "\n\x0b\x0c\n",
            "\x1bD\x1bE",
            "\x1b[H\x1bM\x1bM",
            "\x1b[\n\n1m\n",
        ] {
            let input = format!("{lines}{region}\x1b[5;1Hone{scroll}two{scroll}{scroll}three");
            for budget in [1, 20, 200] {
                compare(6, 8, budget, 4096, input.as_bytes());
            }
        }
    }
}

fn token() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => "[a-z]{1,4}".prop_map(String::into_bytes),
        1 => Just("漢".as_bytes().to_vec()),
        1 => prop::sample::select(vec!["e\u{301}", "\u{301}", "漢\u{301}", "\u{301}\u{302}"])
            .prop_map(|s| s.as_bytes().to_vec()),
        4 => (0u32..3000).prop_map(|n| format!("\x1b[{n}b").into_bytes()),
        1 => (0u32..3000, 0u32..5).prop_map(|(n, m)| format!("\x1b[{n}:{m}b").into_bytes()),
        1 => (0u32..3000).prop_map(|n| format!("\x1b[:{n}b").into_bytes()),
        1 => prop::sample::select(vec![
            &b"\x1b[4h"[..], b"\x1b[4l", b"\x1b[?7l", b"\x1b[?7h", b"\x1b[?6h", b"\x1b[?6l",
            b"\x1b[r", b"\r", b"\n", b"\x1bD", b"\x1bM", b"\x08", b"\t", b"\x1b7", b"\x1b8",
            b"\x1b[20h", b"\x1b[20l", b"\x1b[2@", b"\x1b[P", b"\x1b(0", b"\x1b(B", b"\x1bc",
            b"\x1b[4:1h", b"\x1b[1:4h", b"\x1b[?4h", b"\x1b[!p",
        ])
        .prop_map(<[u8]>::to_vec),
        1 => (1u32..6, 1u32..6).prop_map(|(a, b)| format!("\x1b[{a};{b}r").into_bytes()),
        // What the work count weighs: tabs without stops, scrolls, screens cleared and switched,
        // and controls inside a sequence.
        1 => (0u32..3000, prop::sample::select(vec!['Z', 'I', 'S', 'T', 'L', 'M', '@', 'P', 'X']))
            .prop_map(|(n, last)| format!("\x1b[{n}{last}").into_bytes()),
        1 => prop::sample::select(vec![
            &b"\x1b[3g"[..], b"\x1b[g", b"\x1bH", b"\x1b[?3h", b"\x1b[?3l", b"\x1b[?1049h",
            b"\x1b[?1049l", b"\x1b[J", b"\x1b[1J", b"\x1b[2J", b"\x1b[3J", b"\x1b[K", b"\x1b#8",
            b"\x1bE", b"\x1b[\n\t\n1m", b"\x1b\n7", b"\x1b[1?\n\nm", b"\x1b[41m", b"\x1b[m",
        ])
        .prop_map(<[u8]>::to_vec),
        1 => (1u32..6, 1u32..10).prop_map(|(a, b)| format!("\x1b[{a};{b}H").into_bytes()),
    ]
}

proptest! {
    /// Narrow and wide text, combining marks, insert mode, wrap off, origin mode, scroll
    /// regions, cursor moves and `:` subparameters, with repeats split by budgets from one
    /// character a step up, and a probe character at the end that shows the cursor's wrap
    /// state.
    #[test]
    fn split_repeats_end_exactly_as_unsplit_ones(
        tokens in prop::collection::vec(token(), 1..20),
        columns in 2u16..10,
        rows in 1u16..5,
        budget in 1usize..300,
        piece in 1usize..64,
    ) {
        let mut input = tokens.concat();
        input.push(b'Z');
        compare(columns, rows, budget, piece, &input);
    }
}
