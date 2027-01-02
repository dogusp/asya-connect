//! What a terminal takes in memory, counted by the allocator, against `memory_estimate`.
//!
//! One test in a program of its own, as the allocator counts for the whole process. It fills the
//! longest scrollback, so it takes about 2 GiB for a moment.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

use asya_connect_terminal::limits::{MAX_COLUMNS, MAX_SCROLLBACK_LINES};
use asya_connect_terminal::wire::TerminalOutput;
use asya_connect_terminal::{Terminal, TerminalConfig, memory_estimate};
use common::{FeedAll, size};

static NOW: AtomicU64 = AtomicU64::new(0);
static MOST: AtomicU64 = AtomicU64::new(0);

/// The system's allocator, and how many bytes are taken from it.
struct Counting;

fn taken(bytes: usize) {
    let now = NOW.fetch_add(bytes as u64, Ordering::Relaxed) + bytes as u64;
    MOST.fetch_max(now, Ordering::Relaxed);
}

fn given_back(bytes: usize) {
    NOW.fetch_sub(bytes as u64, Ordering::Relaxed);
}

// SAFETY: every call goes to the system's allocator as it came; beside that, numbers are counted.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        taken(layout.size());
        // SAFETY: the caller's promises are the same.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        given_back(layout.size());
        // SAFETY: the caller's promises are the same, and the memory came from `System`.
        unsafe { System.dealloc(memory, layout) }
    }

    // The default `realloc` takes the new piece before it gives the old one back, through the two
    // above, so both are counted, as they may be there at the same time.
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Sets the most that was taken back to what is taken now.
fn begin() {
    MOST.store(NOW.load(Ordering::Relaxed), Ordering::Relaxed);
}

/// How many lines of scrollback the next frame says there are.
fn history(terminal: &mut Terminal) -> u32 {
    let mut out = Vec::new();
    terminal.take_frame(&mut out);
    out.iter()
        .find_map(|message| match message {
            TerminalOutput::Frame(end) => Some(end.viewport.history),
            _ => None,
        })
        .unwrap()
}

#[test]
fn the_longest_scrollback_stays_within_the_estimate() {
    const ROWS: u16 = 50;
    // Each width and how many lines it keeps.
    for (columns, lines) in [
        (480u16, 50_000u32),
        (960, 25_000),
        (1565, 15_335),
        (MAX_COLUMNS, 11_718),
    ] {
        let before = NOW.load(Ordering::Relaxed);
        begin();
        let mut terminal = Terminal::new(TerminalConfig {
            size: size(columns, ROWS),
            scrollback_lines: MAX_SCROLLBACK_LINES,
            ..TerminalConfig::default()
        });
        let estimate = memory_estimate(terminal.size(), MAX_SCROLLBACK_LINES);
        // One text without an end, of characters two columns wide: every line is full and wrapped,
        // and the buffers grow the most.
        let line = "漢".repeat(usize::from(columns) / 2);
        for _ in 0..lines + u32::from(ROWS) + 100 {
            terminal.feed_all(line.as_bytes());
        }
        let most = MOST.load(Ordering::Relaxed) - before;
        assert!(most <= estimate.typical, "{columns} filled: {most}");
        assert_eq!(history(&mut terminal), lines, "{columns}");

        // A little narrower, much narrower, as wide as can be, and back.
        for next in [columns - 1, columns / 3, MAX_COLUMNS, columns] {
            begin();
            terminal.resize(size(next, ROWS));
            // All the steps of it.
            terminal.feed_all(b"");
            let most = MOST.load(Ordering::Relaxed) - before;
            assert!(
                most <= estimate.resizing,
                "{columns} to {next}: {most} of {}",
                estimate.resizing
            );
            let held = NOW.load(Ordering::Relaxed) - before;
            let allowed = memory_estimate(terminal.size(), MAX_SCROLLBACK_LINES).typical;
            assert!(held <= allowed, "{columns} at {next}: {held} of {allowed}");
        }
        assert!(history(&mut terminal) <= lines, "{columns}");
    }
}
