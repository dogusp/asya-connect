//! Measures the longest parser step for the inputs that make the emulator do the most work per
//! byte (ARCHITECTURE section 4.4, "Work per step"). Run it optimised, as the worker runs:
//!
//! ```text
//! cargo run --release -p asya-connect-terminal --example step_costs
//! ```
//!
//! First the cost of one unit of work of each kind (the fastest of seven runs, in nanoseconds),
//! which sets `REPEAT_CELL_COST`, `LINE_MOVE_COST` and `TITLE_PUSH_COST` in
//! [`asya_connect_terminal::limits`]; then each 4 KiB input fed one
//! step at a time (the deadline has always passed) on three screen sizes. The numbers depend on the
//! machine and its load: write both down with them. On a loaded machine the longest step is
//! mostly the scheduler's doing; the mean says more.
//!
//! Last, a change of width with the scrollback as large as it gets
//! ([`asya_connect_terminal::limits::MAX_SCROLLBACK_CELLS`]), step by step: the longest step has to stay far
//! below the 10 s in which a worker must answer. This takes about 2 GiB.

#![allow(clippy::print_stdout, reason = "a measurement that prints its results")]

use std::time::{Duration, Instant};

use asya_connect_terminal::limits::{
    DEFAULT_SCROLLBACK_LINES, MAX_SCROLLBACK_CELLS, MAX_SCROLLBACK_LINES, MAX_TITLE_BYTES,
};
use asya_connect_terminal::wire::TerminalSize;
use asya_connect_terminal::{Terminal, TerminalConfig};

/// The size of each input, a worker's read.
const INPUT_BYTES: usize = 4096;

/// A measurement stops after this much work, which is plenty to see the longest step.
const MAX_TOTAL: Duration = Duration::from_secs(20);

/// `head` followed by `unit` repeated to fill [`INPUT_BYTES`].
fn filled(head: &[u8], unit: &[u8]) -> Vec<u8> {
    let mut input = head.to_vec();
    while input.len() + unit.len() <= INPUT_BYTES {
        input.extend_from_slice(unit);
    }
    input
}

fn terminal(columns: u16, rows: u16) -> Terminal {
    Terminal::new(TerminalConfig {
        size: TerminalSize {
            columns,
            rows,
            cell_width: 8,
            cell_height: 16,
        },
        ..TerminalConfig::default()
    })
}

/// Sets a scroll region from the second row to the last and puts the cursor at its bottom.
fn region_bottom(rows: u16) -> Vec<u8> {
    format!("\x1b[2;{rows}r\x1b[{rows};1H").into_bytes()
}

/// Sets a title of the longest length kept.
fn title() -> Vec<u8> {
    format!("\x1b]0;{}\x07", "t".repeat(MAX_TITLE_BYTES)).into_bytes()
}

/// Feeds `input` step by step; returns the steps, the longest one and the total, and whether
/// the measurement stopped at [`MAX_TOTAL`].
fn measure(t: &mut Terminal, input: &[u8]) -> (usize, Duration, Duration, bool) {
    let mut rest = input;
    let (mut steps, mut longest, mut total) = (0, Duration::ZERO, Duration::ZERO);
    while !rest.is_empty() || t.output_pending() {
        let start = Instant::now();
        let taken = t.feed(rest, start);
        let took = start.elapsed();
        rest = &rest[taken..];
        steps += 1;
        longest = longest.max(took);
        total += took;
        if total > MAX_TOTAL {
            return (steps, longest, total, true);
        }
    }
    (steps, longest, total, false)
}

/// The fastest of `runs` timings of `work` on a fresh terminal, in nanoseconds per `units`:
/// the fastest run is the one the machine's load disturbed least.
fn unit_cost(columns: u16, rows: u16, setup: &[u8], work: &[u8], units: usize) -> f64 {
    let runs = 7;
    let mut best = Duration::MAX;
    for _ in 0..runs {
        let mut t = terminal(columns, rows);
        let _ = measure(&mut t, setup);
        let start = Instant::now();
        let mut rest = work;
        while !rest.is_empty() || t.output_pending() {
            let taken = t.feed(rest, start + MAX_TOTAL);
            rest = &rest[taken..];
        }
        best = best.min(start.elapsed());
    }
    best.as_nanos() as f64 / units as f64
}

/// Fills the longest scrollback at the first width with lines of `text`, and prints how long it takes to
/// change to each of the next ones, and the longest step of it.
fn measure_resizes(widths: &[u16], name: &str, text: &str) {
    let size = |columns| TerminalSize {
        columns,
        rows: 50,
        cell_width: 8,
        cell_height: 16,
    };
    let Some((&first, next)) = widths.split_first() else {
        return;
    };
    let mut t = Terminal::new(TerminalConfig {
        size: size(first),
        scrollback_lines: MAX_SCROLLBACK_LINES,
        ..TerminalConfig::default()
    });
    // Without a line break, so every line is full and goes on in the next.
    let line = text.repeat(usize::from(first));
    for _ in 0..MAX_SCROLLBACK_CELLS / usize::from(first) + 100 {
        let _ = measure(&mut t, line.as_bytes());
    }
    let mut from = first;
    for &columns in next {
        let start = Instant::now();
        t.resize(size(columns));
        let asked = start.elapsed();
        let (steps, longest, total, stopped) = measure(&mut t, b"");
        println!(
            "resize {from} to {columns}, {name}: asked in {asked:.1?}, {steps} steps, \
             longest {longest:.1?}, total {total:.1?}{}",
            if stopped { " (stopped)" } else { "" }
        );
        from = columns;
    }
}

fn main() {
    // What one unit of work costs: a cell of DECALN, a repeated narrow or wide character, and a
    // repeated character in insert mode per column it shifts.
    for (columns, rows) in [(80u16, 24u16), (2048, 1024)] {
        let cells = usize::from(columns) * usize::from(rows);
        let decaln = unit_cost(columns, rows, b"", &b"\x1b#8".repeat(20), 20 * cells);
        let narrow = unit_cost(columns, rows, b"x", &b"\x1b[65535b".repeat(4), 4 * 65_535);
        let wide = unit_cost(
            columns,
            rows,
            "漢".as_bytes(),
            &b"\x1b[65535b".repeat(4),
            4 * 65_535,
        );
        let insert = unit_cost(
            columns,
            rows,
            b"\x1b[4hx",
            b"\x1b[2000b",
            2000 * usize::from(columns),
        );
        println!(
            "{columns}x{rows} ns per unit: DECALN cell {decaln:.2}, narrow repeat {narrow:.2}, \
             wide repeat {wide:.2}, insert-mode repeat per column {insert:.2}"
        );
    }
    // A line moved in a scroll region, and a title pushed on a full stack. In cells, they are
    // these over the cost of a DECALN cell above.
    for (columns, rows) in [(80u16, 24u16), (200, 50), (2048, 1024)] {
        let moved = unit_cost(
            columns,
            rows,
            &region_bottom(rows),
            &[b'\n'; INPUT_BYTES],
            INPUT_BYTES * (usize::from(rows) - 2),
        );
        println!("{columns}x{rows} ns per line moved by a line feed: {moved:.2}");
    }
    let mut full_stack = title();
    full_stack.extend_from_slice(&b"\x1b[22t".repeat(4096));
    let push = unit_cost(80, 24, &full_stack, &b"\x1b[22t".repeat(1000), 1000);
    println!("ns per title pushed on a full stack: {push:.0}");
    // The one operation no budget can split: freeing the longest scrollback.
    for (columns, rows) in [(200u16, 50u16), (2048, 1024)] {
        for (name, sequence) in [("RIS", &b"\x1bc"[..]), ("CSI 3 J", b"\x1b[3J")] {
            let mut t = terminal(columns, rows);
            let lines = usize::try_from(DEFAULT_SCROLLBACK_LINES).unwrap_or(usize::MAX);
            let _ = measure(&mut t, &b"x\r\n".repeat(lines + usize::from(rows)));
            let (_, longest, _, _) = measure(&mut t, sequence);
            println!("{columns}x{rows} {name} with {lines} lines of scrollback: {longest:.1?}");
        }
    }
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("REP narrow", filled(b"x", b"\x1b[65535b")),
        ("REP wide", filled("漢".as_bytes(), b"\x1b[65535b")),
        ("REP insert mode", filled(b"\x1b[4hx", b"\x1b[65535b")),
        (
            "REP insert mode, wide",
            filled("\x1b[4h漢".as_bytes(), b"\x1b[65535b"),
        ),
        ("text insert mode", filled(b"\x1b[4h", b"x")),
        ("DECALN", filled(b"", b"\x1b#8")),
        ("LF, whole screen", filled(b"\x1b[9999H", b"\n")),
        (
            "ordinary lines",
            filled(b"", b"an ordinary line of output\r\n"),
        ),
        ("tabs without stops", filled(b"\x1b[3g", b"\r\t")),
        (
            "CBT without stops",
            filled(b"\x1b[3g\x1b[9999G", b"\x1b[65535Z"),
        ),
        ("DECCOLM", filled(b"", b"\x1b[41m\x1b[?3h\x1b[m\x1b[?3h")),
        (
            "DECCOLM, lists of 32",
            filled(
                b"",
                format!("\x1b[41m\x1b[?{0}h\x1b[m\x1b[?{0}h", ["3"; 32].join(";")).as_bytes(),
            ),
        ),
        (
            "alternate screen",
            filled(
                b"",
                b"\x1b[41m\x1b[?1049h\x1b[?1049l\x1b[m\x1b[?1049h\x1b[?1049l",
            ),
        ),
        ("title pushes", filled(&title(), b"\x1b[22t")),
    ];
    for (columns, rows) in [(80u16, 24u16), (200, 50), (2048, 1024)] {
        // The same in a scroll region below the top row, with the cursor at its bottom.
        let bottom = region_bottom(rows);
        let corner = [bottom.as_slice(), b"\x1b[9999Gx\x1b7"].concat();
        let region = [
            ("LF, region", filled(&bottom, b"\n")),
            (
                "LF inside a sequence, region",
                filled(&[bottom.as_slice(), b"\x1b["].concat(), b"\n"),
            ),
            ("wraps after ESC 8, region", filled(&corner, b"\x1b8x")),
            (
                "REP, region",
                filled(&[bottom.as_slice(), b"x"].concat(), b"\x1b[65535b"),
            ),
            (
                "RI, region",
                filled(&[bottom.as_slice(), b"\x1b[2H"].concat(), b"\x1bM"),
            ),
            ("SU, region", filled(&bottom, b"\x1b[S")),
        ];
        for (name, input) in inputs.iter().chain(&region) {
            let mut t = terminal(columns, rows);
            let (steps, longest, total, stopped) = measure(&mut t, input);
            let mean = total / u32::try_from(steps.max(1)).unwrap_or(u32::MAX);
            println!(
                "{columns}x{rows} {name}: {steps} steps, mean {mean:.1?}, longest {longest:.1?}, \
                 total {total:.1?}{}",
                if stopped { " (stopped)" } else { "" }
            );
        }
    }
    for (name, text) in [("narrow characters", "x"), ("wide characters", "漢")] {
        measure_resizes(&[2048, 80, 2048], name, text);
        measure_resizes(&[240, 2048, 239], name, text);
    }
}
