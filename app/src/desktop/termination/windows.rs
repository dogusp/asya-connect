//! Windows: the console's events (`SetConsoleCtrlHandler`, through tokio). Only a build with a console
//! gets them; a released Asya Connect has none, and is asked to end by messages to its window, through
//! Qt.
//!
//! After its console is closed Windows gives the process some seconds to end by itself, and then ends it.

use std::io;

use tokio::signal::windows::{CtrlBreak, CtrlC, CtrlClose, ctrl_break, ctrl_c, ctrl_close};

use super::Asked;

/// `STATUS_CONTROL_C_EXIT`: what Windows' own handler ends a process with.
const CONTROL_C_EXIT: i32 = 0xc000_013a_u32.cast_signed();

pub(super) struct Requests {
    interrupt: CtrlC,
    stop: CtrlBreak,
    close: CtrlClose,
}

impl Requests {
    /// Inside a runtime.
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            interrupt: ctrl_c()?,
            stop: ctrl_break()?,
            close: ctrl_close()?,
        })
    }

    pub(super) async fn next(&mut self) -> Option<Asked> {
        let name = tokio::select! {
            Some(()) = self.interrupt.recv() => "Ctrl+C",
            Some(()) = self.stop.recv() => "Ctrl+Break",
            Some(()) = self.close.recv() => "the closed console",
            else => return None,
        };
        Some(Asked {
            name,
            status: CONTROL_C_EXIT,
        })
    }
}
