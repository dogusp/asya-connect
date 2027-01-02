//! What a terminal goes through beside its output: a new shell after a lost connection, a scrollback
//! shared with others or cleared, and its text read for a file.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::time::Instant;

use asya_connect_ipc::BoundedString;
use asya_connect_terminal::limits::{MAX_SCROLLBACK_CELLS, RESIZE_NOW_CELLS};
use asya_connect_terminal::wire::{
    CaseMode, CellPosition, CopyRefusal, PasteChunk, PastePart, ScrollRequest, SearchCommand,
    SearchQuery, SelectionCommand, SelectionKind, Side, TerminalCommand, TerminalOutput,
};
use asya_connect_terminal::{
    Outbox, Terminal, TerminalConfig, TerminalError, TextChanged, TextPosition,
};
use common::{FeedAll, Window, replies, run, screen, size, terminal};
use proptest::prelude::*;

/// The whole text, in pieces of `most` bytes.
fn text_in(t: &mut Terminal, most: usize) -> String {
    let mut from = TextPosition::default();
    let mut all = Vec::new();
    loop {
        let before = all.len();
        let given = t.text(&mut from, &mut all, most).unwrap();
        assert_eq!(all.len() - before, given);
        assert!(given <= most.max(4), "{given} of {most}");
        if given == 0 {
            return String::from_utf8(all).unwrap();
        }
    }
}

fn text(t: &mut Terminal) -> String {
    text_in(t, 64 * 1024)
}

/// Uses everything a shell may have set up.
const PROBE: &[u8] = b"\x1b[H\x1b[2Jplain\ttab\tstop\r\nlqqk \x0elqqk\x0f\r\n\x1b[38;5;1mred\x1b[m\
    \x1b[3bz\nfeed\r\n\x1b7\x1b8saved\x1b[?1049h\x1b8alternate\x1b[?1049l\
    \x1b[6n\x1b[?1$p\x1b[?6$p\x1b[?7$p\x1b[?25$p\x1b[?1000$p\x1b[?1002$p\x1b[?1003$p\x1b[?1004$p\
    \x1b[?1005$p\x1b[?1006$p\x1b[?1007$p\x1b[?1049$p\x1b[?2004$p\x1b[4$p\x1b[20$p\
    \x1b]4;1;?\x07\x1b]10;?\x07\x1b]11;?\x07\x1b]12;?\x07";

/// A restarted terminal and a new one of the same size do the same with [`PROBE`].
fn assert_like_new(t: &mut Terminal) {
    let grid = t.size();
    let mut new = terminal(grid.columns, grid.rows);
    assert_eq!(t.modes(), new.modes());
    assert_eq!(t.take_replies(), b"");
    let answers = replies(t, PROBE);
    assert_eq!(
        String::from_utf8_lossy(&answers),
        String::from_utf8_lossy(&replies(&mut new, PROBE))
    );
    assert_eq!(t.full_snapshot(), new.full_snapshot());
    let cursor = |t: &mut Terminal| {
        run(t, TerminalCommand::Scroll(ScrollRequest::Bottom));
        let mut window = Window::new(t);
        window.sync(t);
        // A title saved by the old shell would come back.
        t.feed_all(b"\x1b[23t");
        window.sync(t);
        let titles: Vec<_> = window.titles.iter().flatten().cloned().collect();
        (window.frame().cursor, titles)
    };
    let (ours, theirs) = (cursor(t), cursor(&mut new));
    assert_eq!(ours, theirs);
    assert_eq!(ours.1, Vec::<String>::new());
}

#[test]
fn a_new_shell_begins_below_the_old_output_and_keeps_it() {
    let mut t = terminal(20, 4);
    t.feed_all(b"one\r\ntwo\r\nthree\r\nfour\r\n$ ls");
    t.restart("Connection lost");
    t.feed_all(b"$ new");
    assert_eq!(screen(&t), ["four", "$ ls", "Connection lost", "$ new"]);
    assert_eq!(
        text(&mut t),
        "one\ntwo\nthree\nfour\n$ ls\nConnection lost\n$ new\n"
    );
}

#[test]
fn the_line_comes_right_below_the_last_one_that_holds_something() {
    // The cursor is above the last line, and below it.
    for place in ["\x1b[1;1H", "\x1b[6;3H"] {
        let mut t = terminal(20, 6);
        t.feed_all(format!("one\r\ntwo{place}").as_bytes());
        t.restart("lost");
        t.feed_all(b"$");
        assert_eq!(screen(&t), ["one", "two", "lost", "$", "", ""]);
    }
    // Nothing was there.
    let mut t = terminal(20, 3);
    t.restart("lost");
    assert_eq!(screen(&t), ["lost", "", ""]);
    // Nothing to say: no line of it.
    t.restart("");
    t.feed_all(b"$");
    assert_eq!(screen(&t), ["lost", "$", ""]);
}

#[test]
fn the_line_is_made_plain_and_is_not_joined_to_the_one_above() {
    let mut t = terminal(4, 4);
    // A line that is exactly full and went on in an empty one.
    t.feed_all(b"abcde\x08\x1b[K\x1b[D");
    t.restart("a\x1b[31mb");
    assert_eq!(text(&mut t).lines().next(), Some("abcd"));
    assert!(!text(&mut t).contains('\x1b'));
    // The colour was not taken for one.
    let mut window = Window::new(&t);
    window.sync(&mut t);
    let (above, last) = (window.model().cell(0, 0), window.model().cell(2, 2));
    assert_eq!(last.unwrap().base, 'b');
    assert_eq!(last.unwrap().style, above.unwrap().style);
}

#[test]
fn nothing_an_old_shell_set_up_is_left() {
    for old in [
        // Modes, margins, tab stops, character sets, colours, the cursor's look.
        "\x1b[?1;6;1002;1004;1006;2004h\x1b[?7;25;1007;1042l\x1b[4;20h\x1b=",
        "\x1b[2;3r\x1b[3g\x1b(0\x1b)0\x0e\x1b[5 q\x1b[?12h",
        "\x1b]4;1;rgb:00/ff/00\x07\x1b]10;#123456\x07\x1b]11;#654321\x07\x1b]12;#abcdef\x07",
        "\x1b[1;4;7;31;42m\x1b]8;;https://example.com/\x07text",
        // The alternate screen, open and left, and the cursors saved on both.
        "\x1b[3;3H\x1b[31m\x1b7\x1b[?1049h\x1b[2;2H\x1b[42m\x1b7full screen",
        "\x1b[?1049h\x1b[2;2H\x1b[42m\x1b7full screen\x1b[?1049l",
        // Titles, saved ones too.
        "\x1b]2;a\x07\x1b[22t\x1b]2;b\x07\x1b[22t\x1b]2;c\x07",
        // A synchronised update, questions, a repeat, and sequences that never ended.
        "\x1b[?2026h",
        "x\x1b[65535b",
        "\x1b[c\x1b[6n\x1b]11;?\x07",
        "\x1b",
        "\x1b[12;",
        "\x1b]2;a title without an en",
        "\x1bPq a device's string",
    ] {
        for (columns, rows) in [(30, 6), (30, 1), (2, 2)] {
            let mut t = terminal(columns, rows);
            t.feed_all(old.as_bytes());
            t.restart("");
            assert!(
                !t.output_pending() && t.sync_deadline().is_none(),
                "{old:?}"
            );
            assert_like_new(&mut t);
        }
    }
    // The first bytes of a character, whose rest will never come.
    let mut t = terminal(30, 6);
    t.feed_all(&"漢".as_bytes()[..2]);
    t.restart("");
    t.feed_all(b"ok");
    assert_eq!(screen(&t)[0], "ok");
}

#[test]
fn the_rest_of_a_paste_never_reaches_the_new_shell() {
    let paste = |part| {
        TerminalCommand::Paste(PasteChunk {
            text: BoundedString::new("rm -rf x\n".to_owned()).unwrap(),
            part,
            bracketed: false,
        })
    };
    let mut t = terminal(20, 3);
    run(&mut t, paste(PastePart::First));
    t.restart("lost");
    for part in [PastePart::Middle, PastePart::Last] {
        let mut out = Outbox::default();
        assert_eq!(
            t.handle(paste(part), &mut out),
            Err(TerminalError::PasteNotStarted)
        );
        assert_eq!(out, Outbox::default());
    }
    // A new one goes.
    assert!(!run(&mut t, paste(PastePart::Whole)).to_remote.is_empty());
}

#[test]
fn a_restart_while_the_size_changes_keeps_the_change() {
    let mut t = long(240, 9000);
    t.resize(size(100, 5));
    assert!(t.is_resizing());
    t.restart("lost");
    assert!(t.is_resizing());
    t.feed_all(b"$");
    assert!(!t.is_resizing());
    assert_eq!((t.size().columns, t.size().rows), (100, 5));
    let all = text(&mut t);
    assert!(all.starts_with("0 ") && all.ends_with("\nlost\n$\n"));
}

#[test]
fn a_view_in_the_scrollback_stays_where_it_is() {
    let mut t = terminal(10, 3);
    for number in 0..20 {
        t.feed_all(format!("{number}\r\n").as_bytes());
    }
    run(&mut t, TerminalCommand::Scroll(ScrollRequest::Lines(5)));
    let seen = screen(&t);
    t.restart("lost");
    assert_eq!(screen(&t), seen);
}

/// A terminal of this width, 5 rows high, with this many numbered lines, each as long as it is wide.
fn long(columns: u16, lines: usize) -> Terminal {
    let mut t = Terminal::new(TerminalConfig {
        size: size(columns, 5),
        scrollback_lines: 100_000,
        ..TerminalConfig::default()
    });
    let mut output = String::new();
    for number in 0..lines {
        let start = format!("{number} ");
        let rest = usize::from(columns) - start.len();
        output.push_str(&format!("{start}{}\r\n", "x".repeat(rest)));
    }
    t.feed_all(output.as_bytes());
    t
}

#[test]
fn a_smaller_share_lets_the_oldest_lines_go_in_steps() {
    let mut t = long(200, 12_000);
    let before = text(&mut t);
    // 11,996 lines of which 1,000 stay: 5,000 a step.
    t.set_cell_limit(200_000);
    assert!(t.output_pending() && !t.is_resizing());
    let mut steps = 1;
    while t.output_pending() {
        // The deadline has passed, and no output is taken before they are gone.
        let taken = t.feed(b"y", Instant::now());
        assert_eq!(taken, 0);
        steps += 1;
    }
    assert_eq!(steps, 10_996usize.div_ceil(RESIZE_NOW_CELLS / 200));
    assert_eq!(t.history_lines(), 1000);
    assert!(before.ends_with(&text(&mut t)));
    // That is the limit from now on.
    t.feed_all(b"more\r\nmore\r\n");
    assert_eq!(t.history_lines(), 1000);
    // As another one was closed: what comes is kept again.
    t.set_cell_limit(MAX_SCROLLBACK_CELLS);
    assert!(!t.output_pending());
    t.feed_all(b"more\r\nmore\r\n");
    assert_eq!(t.history_lines(), 1002);
    // The same, and more than there is: nothing to do.
    t.set_cell_limit(usize::MAX);
    assert!(!t.output_pending());
}

#[test]
fn a_share_holds_at_every_width_and_during_a_change_of_it() {
    let mut t = long(200, 12_000);
    t.resize(size(100, 5));
    assert!(t.is_resizing());
    t.set_cell_limit(200_000);
    assert!(t.is_resizing());
    t.feed_all(b"");
    assert!(!t.is_resizing());
    assert_eq!(t.history_lines(), 2000);
    t.resize(size(400, 5));
    t.feed_all(b"");
    assert!(t.history_lines() <= 500);
    t.feed_all("z\r\n".repeat(600).as_bytes());
    assert_eq!(t.history_lines(), 500);
}

#[test]
fn a_share_is_kept_by_the_primary_screen_behind_the_alternate_one() {
    let mut t = long(200, 3000);
    t.feed_all(b"\x1b[?1049h\x1b[Heditor");
    run(&mut t, TerminalCommand::Select(SelectionCommand::All));
    t.set_cell_limit(20_000);
    assert!(!t.output_pending());
    assert_eq!(screen(&t)[0], "editor");
    // The selection on the alternate screen has lost nothing.
    assert!(matches!(
        run(&mut t, TerminalCommand::Copy).messages.as_slice(),
        [TerminalOutput::Copy(chunk)] if chunk.text.as_str().starts_with("editor")
    ));
    t.feed_all(b"\x1b[?1049l");
    assert_eq!(t.history_lines(), 100);
}

fn search(pattern: &str) -> TerminalCommand {
    TerminalCommand::Search(SearchCommand::Start(SearchQuery {
        pattern: BoundedString::new(pattern.to_owned()).unwrap(),
        regex: false,
        case: CaseMode::Sensitive,
    }))
}

#[test]
fn what_was_selected_and_found_in_a_cleared_scrollback_is_let_go() {
    let mut t = terminal(10, 3);
    for number in 0..50 {
        t.feed_all(format!("line {number}\r\n").as_bytes());
    }
    let mut window = Window::new(&t);
    window.command(&mut t, search("line 7"));
    window.command(&mut t, TerminalCommand::Select(SelectionCommand::All));
    window.command(&mut t, TerminalCommand::ClearScrollback);
    window.sync(&mut t);
    assert_eq!(window.frame().viewport.history, 0);
    assert_eq!(window.frame().viewport.offset, 0);
    assert!(!window.frame().selection.active);
    window.assert_matches(&t);
    assert_eq!(text(&mut t), "line 48\nline 49\n");
    assert_eq!(
        run(&mut t, TerminalCommand::Copy).messages,
        [TerminalOutput::CopyRefused(CopyRefusal::NoSelection)]
    );
    // The search goes on with what is left.
    window.command(&mut t, TerminalCommand::Search(SearchCommand::Previous));
}

#[test]
fn a_selection_on_the_screen_outlives_a_cleared_scrollback() {
    let mut t = terminal(10, 3);
    t.feed_all("line\r\n".repeat(20).as_bytes());
    let at = CellPosition { line: 0, column: 0 };
    run(
        &mut t,
        TerminalCommand::Select(SelectionCommand::Start {
            position: at,
            side: Side::Left,
            kind: SelectionKind::Line,
        }),
    );
    run(&mut t, TerminalCommand::ClearScrollback);
    assert!(matches!(
        run(&mut t, TerminalCommand::Copy).messages.as_slice(),
        [TerminalOutput::Copy(chunk)] if chunk.text.as_str() == "line\n"
    ));
}

#[test]
fn the_scrollback_is_cleared_behind_the_alternate_screen() {
    let mut t = terminal(10, 3);
    t.feed_all("line\r\n".repeat(20).as_bytes());
    t.feed_all(b"\x1b[?1049h\x1b[Heditor");
    run(&mut t, TerminalCommand::ClearScrollback);
    assert_eq!(screen(&t)[0], "editor");
    t.feed_all(b"\x1b[?1049l");
    assert_eq!(t.history_lines(), 0);
    assert_eq!(screen(&t), ["line", "line", ""]);
}

#[test]
fn the_text_is_whole_lines_with_wrapped_ones_joined() {
    let mut t = terminal(5, 3);
    t.feed_all("abcdefg\r\n\r\n12漢字3\r\na\tb\r\n\x1b[8msecret\x1b[m  \r\n\r\n".as_bytes());
    let expected = "abcdefg\n\n12漢字3\na\tb\nsecret\n";
    for most in [0, 1, 4, 5, 7, 64, 1 << 20] {
        assert_eq!(text_in(&mut t, most), expected, "{most}");
    }
    // While a program has the screen, the same.
    t.feed_all(b"\x1b[?1049heditor");
    assert_eq!(text(&mut t), expected);
    assert!(screen(&t).concat().contains("edito"));
    assert_eq!(text(&mut terminal(5, 3)), "");
}

#[test]
fn a_text_that_changed_between_two_pieces_is_begun_again() {
    let changes: [fn(&mut Terminal); 5] = [
        |t| t.feed_all(b"x"),
        |t| t.resize(size(7, 3)),
        |t| t.restart(""),
        |t| t.set_cell_limit(10),
        |t| {
            run(t, TerminalCommand::ClearScrollback);
        },
    ];
    for (number, change) in changes.iter().enumerate() {
        let mut t = terminal(10, 3);
        t.feed_all("line\r\n".repeat(20).as_bytes());
        let (mut from, mut out) = (TextPosition::default(), Vec::new());
        assert_eq!(t.text(&mut from, &mut out, 7), Ok(7));
        // Looking and selecting change nothing.
        run(&mut t, TerminalCommand::Scroll(ScrollRequest::Top));
        run(&mut t, TerminalCommand::Select(SelectionCommand::All));
        assert_eq!(t.text(&mut from, &mut out, 7), Ok(7));
        assert_eq!(out, b"line\nline\nline");
        change(&mut t);
        assert_eq!(t.text(&mut from, &mut out, 7), Err(TextChanged), "{number}");
        assert_eq!(out.len(), 14);
        text(&mut t);
    }
}

#[test]
fn a_selection_stays_while_the_text_is_read() {
    let mut t = terminal(10, 3);
    t.feed_all(b"\x1b[?1049h\x1b[Heditor");
    run(&mut t, TerminalCommand::Select(SelectionCommand::All));
    text(&mut t);
    assert!(matches!(
        run(&mut t, TerminalCommand::Copy).messages.as_slice(),
        [TerminalOutput::Copy(_)]
    ));
}

/// Pieces of output that set something up, and some that are broken off.
fn output() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        4 => "[ -~]{0,12}".prop_map(String::into_bytes),
        2 => "[漢字あ\u{301}]{0,4}".prop_map(String::into_bytes),
        2 => Just(b"\r\n".to_vec()),
        1 => Just(b"\t".to_vec()),
        6 => "\x1b\\[[?]?[0-9;]{0,6}[@-~]".prop_map(String::into_bytes),
        2 => "\x1b[ -/]?[0-~]".prop_map(String::into_bytes),
        2 => "\x1b\\[\\?(1|6|7|25|1000|1002|1003|1004|1006|1049|2004|2026)[hl]"
            .prop_map(String::into_bytes),
        1 => "\x1b\\](2|4;1|10|11|12);[#0-9a-f]{0,8}\x07?".prop_map(String::into_bytes),
        1 => prop::collection::vec(any::<u8>(), 0..8),
    ];
    prop::collection::vec(piece, 0..40).prop_map(|pieces| pieces.concat())
}

proptest! {
    #[test]
    fn whatever_the_old_shell_did_a_restarted_terminal_is_like_a_new_one(
        output in output(),
        columns in 2u16..40,
        rows in 1u16..10,
    ) {
        let mut t = terminal(columns, rows);
        t.feed_all(&output);
        t.restart("lost");
        assert_like_new(&mut t);
    }

    #[test]
    fn the_text_is_the_same_in_pieces_of_any_size(
        output in output(),
        columns in 2u16..20,
        most in 1usize..40,
    ) {
        let mut t = terminal(columns, 4);
        t.feed_all(&output);
        let whole = text(&mut t);
        prop_assert!(whole.is_empty() || whole.ends_with('\n'));
        prop_assert_eq!(text_in(&mut t, most), whole);
    }

    #[test]
    fn a_share_is_never_passed(
        outputs in prop::collection::vec((output(), 0usize..2000, 2u16..40), 1..6),
    ) {
        let mut t = terminal(20, 4);
        for (output, cells, columns) in outputs {
            t.set_cell_limit(cells);
            t.feed_all(&output);
            t.resize(size(columns, 4));
            t.feed_all(&output);
            if t.modes().alt_screen {
                t.feed_all(b"\x18\x1b[?1049l");
            }
            let lines = t.history_lines();
            prop_assert!(lines <= cells / usize::from(columns), "{lines} of {cells} at {columns}");
        }
    }
}
