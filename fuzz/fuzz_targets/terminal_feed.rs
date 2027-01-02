//! Drives a terminal with arbitrary server output mixed with window commands, the input a hostile
//! server controls: never a panic, the limits hold, every message passes the main process's
//! checks (`TerminalSession`), and the window's grid, built only from the frames, always equals
//! the terminal's screen.
//!
//! The input is a script: two bytes choose the size, then each operation is one byte followed by
//! its arguments; most operations feed the next bytes as server output.

#![no_main]

use std::time::{Duration, Instant};

use asya_connect_ipc::{BoundedString, BoundedVec};
use asya_connect_terminal::limits::{MAX_COMBINING_MARKS, MAX_PENDING_REPLY_BYTES};
use asya_connect_terminal::wire::{
    CaseMode, CellPosition, GridModel, Key, KeyInput, Modifiers, PasteChunk, PastePart, RowPatch,
    RowsChunk, ScrollRequest, SearchCommand, SearchQuery, SelectionCommand, SelectionKind, Side,
    TerminalCommand, TerminalOutput, TerminalSession, TerminalSize,
};
use asya_connect_terminal::{Outbox, Terminal, TerminalConfig, TerminalError, TextPosition};
use libfuzzer_sys::fuzz_target;

fn size(columns: u8, rows: u8) -> TerminalSize {
    TerminalSize {
        columns: u16::from(columns),
        rows: u16::from(rows % 64),
        cell_width: 8,
        cell_height: 16,
    }
}

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let (b, rest) = self.0.split_first().map_or((0, &[][..]), |(b, r)| (*b, r));
        self.0 = rest;
        b
    }
    fn take(&mut self, n: usize) -> &[u8] {
        let n = n.min(self.0.len());
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }
}

fn apply(session: &mut TerminalSession, messages: Vec<TerminalOutput>, t: &mut Terminal) {
    for m in messages {
        let frame = match &m {
            TerminalOutput::Frame(end) => Some(end.frame),
            _ => None,
        };
        session
            .receive(m, Instant::now())
            .expect("the session accepts what the worker sends");
        if let Some(frame) = frame {
            // Through the session, as the window does: it allows the worker further frames.
            let shown = TerminalCommand::FrameShown(frame);
            session.command(&shown).expect("the session allows it");
            let mut out = Outbox::default();
            t.handle(shown, &mut out).expect("frame shown");
        }
    }
}

/// Sends a command the way the window does: through the session, then to the terminal, and
/// the answers back through the session. A paste reviewed in a mode the terminal left is the
/// one refusal the script can cause.
fn command(session: &mut TerminalSession, t: &mut Terminal, command: TerminalCommand) {
    session.command(&command).expect("the session allows it");
    let mut out = Outbox::default();
    match t.handle(command, &mut out) {
        Ok(()) | Err(TerminalError::PasteModeChanged) => {}
        Err(e) => panic!("{e}"),
    }
    apply(session, out.messages, t);
}

/// Feeds all of `bytes`, sometimes with a deadline already past, so feeding stops after a step
/// (and a repeat too large for one step is finished by later calls).
fn feed(t: &mut Terminal, bytes: &[u8], hurried: bool) {
    let mut rest = bytes;
    while !rest.is_empty() || t.output_pending() {
        let deadline = if hurried {
            Instant::now()
        } else {
            Instant::now() + Duration::from_secs(60)
        };
        let pending = t.output_pending();
        let taken = t.feed(rest, deadline);
        assert!(taken <= rest.len());
        // Every call makes progress: input taken, or the earlier repeat continued.
        assert!(taken > 0 || pending);
        rest = &rest[taken..];
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let start = size(input.byte(), input.byte());
    let mut t = Terminal::new(TerminalConfig {
        size: start,
        scrollback_lines: 200,
        ..TerminalConfig::default()
    });
    let mut session = TerminalSession::new(start);
    while !input.0.is_empty() {
        let op = input.byte();
        match op % 20 {
            0..=7 => {
                let n = usize::from(input.byte()) * 4;
                let bytes = input.take(n).to_vec();
                feed(&mut t, &bytes, op % 20 == 7);
                assert!(t.take_replies().len() <= MAX_PENDING_REPLY_BYTES);
            }
            8 | 9 => {
                let mut out = Vec::new();
                t.take_frame(&mut out);
                apply(&mut session, out, &mut t);
            }
            10 => {
                let size = size(input.byte(), input.byte());
                // The session holds a bounded number of resizes without a frame.
                if session.model().pending_resizes() < 32 {
                    command(&mut session, &mut t, TerminalCommand::Resize(size));
                }
            }
            11 => {
                let lines = match input.byte() {
                    0 => i32::MAX,
                    1 => i32::MIN,
                    b => i32::from(b as i8),
                };
                command(
                    &mut session,
                    &mut t,
                    TerminalCommand::Scroll(ScrollRequest::Lines(lines)),
                );
            }
            12 => {
                let at = CellPosition {
                    line: u16::from(input.byte()),
                    column: u16::from(input.byte()),
                };
                let kind = match input.byte() % 4 {
                    0 => SelectionKind::Cell,
                    1 => SelectionKind::Word,
                    2 => SelectionKind::Line,
                    _ => SelectionKind::Block,
                };
                command(
                    &mut session,
                    &mut t,
                    TerminalCommand::Select(SelectionCommand::Start {
                        position: at,
                        side: Side::Left,
                        kind,
                    }),
                );
                command(
                    &mut session,
                    &mut t,
                    TerminalCommand::Select(SelectionCommand::Extend {
                        position: CellPosition {
                            line: u16::from(input.byte()),
                            column: u16::from(input.byte()),
                        },
                        side: Side::Right,
                    }),
                );
                command(&mut session, &mut t, TerminalCommand::Copy);
                command(&mut session, &mut t, TerminalCommand::HyperlinkAt(at));
            }
            13 => {
                let n = usize::from(input.byte() % 8);
                let pattern = String::from_utf8_lossy(input.take(n)).into_owned();
                let regex = input.byte() % 2 == 0;
                if let Ok(pattern) = BoundedString::new(pattern) {
                    command(
                        &mut session,
                        &mut t,
                        TerminalCommand::Search(SearchCommand::Start(SearchQuery {
                            pattern,
                            regex,
                            case: CaseMode::Smart,
                        })),
                    );
                    command(
                        &mut session,
                        &mut t,
                        TerminalCommand::Search(SearchCommand::Previous),
                    );
                    command(
                        &mut session,
                        &mut t,
                        TerminalCommand::Search(SearchCommand::Next),
                    );
                }
            }
            14 => {
                let c = char::from(input.byte());
                command(
                    &mut session,
                    &mut t,
                    TerminalCommand::Key(KeyInput {
                        key: Key::Char(c),
                        modifiers: Modifiers::default(),
                    }),
                );
            }
            15 => command(&mut session, &mut t, TerminalCommand::ClearScrollback),
            16 => {
                let n = usize::from(input.byte() % 32);
                let line = String::from_utf8_lossy(input.take(n)).into_owned();
                t.restart(&line);
                // The modes of a new terminal, whatever was set.
                let modes = t.modes();
                assert!(!modes.alt_screen && !modes.bracketed_paste && !modes.focus_reporting);
            }
            17 => t.set_cell_limit(usize::from(input.byte()) * 64),
            18 => {
                let most = usize::from(input.byte());
                let (mut from, mut text) = (TextPosition::default(), Vec::new());
                while t
                    .text(&mut from, &mut text, most)
                    .expect("nothing changed between the pieces")
                    > 0
                {}
                assert!(text.is_empty() || text.ends_with(b"\n"));
                assert!(std::str::from_utf8(&text).is_ok());
            }
            _ => {
                let n = usize::from(input.byte());
                let text = String::from_utf8_lossy(input.take(n)).into_owned();
                if let Ok(text) = BoundedString::new(text) {
                    // The mode the window last saw, which may be out of date.
                    let bracketed = session
                        .model()
                        .frame()
                        .is_some_and(|f| f.modes.bracketed_paste);
                    command(
                        &mut session,
                        &mut t,
                        TerminalCommand::Paste(PasteChunk {
                            text,
                            part: PastePart::Whole,
                            bracketed,
                        }),
                    );
                }
            }
        }
        assert!(t.size().is_valid());
    }
    assert!(t.max_marks_per_cell() <= MAX_COMBINING_MARKS);
    if let Some(deadline) = t.sync_deadline() {
        t.expire_sync(deadline);
    }
    // A change of size may not be finished.
    feed(&mut t, b"", false);
    let mut out = Vec::new();
    t.take_frame(&mut out);
    apply(&mut session, out, &mut t);
    // The model built from frames equals one built from the terminal's full picture.
    let model = session.model();
    let size = t.size();
    let rows = t.full_snapshot();
    let mut fresh = GridModel::new(size);
    let patches = rows
        .into_iter()
        .enumerate()
        .map(|(line, spans)| RowPatch {
            line: line as u16,
            column: 0,
            spans: BoundedVec::new(spans).expect("a row's spans fit"),
        })
        .collect();
    fresh
        .apply_rows(&RowsChunk {
            frame: 1,
            size,
            patches: BoundedVec::new(patches).expect("the rows fit"),
        })
        .expect("the snapshot applies");
    if model.frame().is_some() && model.pending_resizes() == 0 {
        for line in 0..size.rows {
            for column in 0..size.columns {
                assert_eq!(model.cell(line, column), fresh.cell(line, column));
            }
        }
    }
});
