//! Linux and macOS: signals.

use std::process::{Child, Command};

use rustix::process::{Pid, Signal, kill_process};

pub(super) const WAYS: [Signal; 2] = [Signal::TERM, Signal::INT];

/// 128 and the number of `SIGTERM`, as a shell has it.
pub(super) const ENDED_AT_ONCE: i32 = 128 + 15;

pub(super) fn prepare(_child: &mut Command) {}

pub(super) fn ask(child: &Child, way: Signal) {
    kill_process(Pid::from_child(child), way).expect("the signal");
}
