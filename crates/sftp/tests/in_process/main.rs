//! The client against servers in the same process: an honest one with its files in memory, the same one
//! with a fault built in, and bare bytes. No network, no child process, and a clock that is wound on, so
//! that waiting 30 seconds takes none.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unreachable_pub,
    reason = "test helpers outside `#[test]` functions stop at the line that failed"
)]

mod cancel;
mod changes;
mod fake;
mod folders;
mod going_on;
mod hostile;
mod properties;
mod time;
mod transfers;
