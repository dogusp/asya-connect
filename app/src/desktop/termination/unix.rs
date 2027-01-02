//! Linux and macOS: signals.

use std::io;

use tokio::signal::unix::{Signal, SignalKind, signal};

use super::Asked;

pub(super) struct Requests {
    terminate: Signal,
    interrupt: Signal,
}

impl Requests {
    /// Inside a runtime.
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    pub(super) async fn next(&mut self) -> Option<Asked> {
        // A shell gives a program that a signal ended 128 and its number.
        let (name, number) = tokio::select! {
            Some(()) = self.terminate.recv() => ("SIGTERM", libc::SIGTERM),
            Some(()) = self.interrupt.recv() => ("SIGINT", libc::SIGINT),
            else => return None,
        };
        Some(Asked {
            name,
            status: 128 + number,
        })
    }
}
