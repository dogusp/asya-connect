//! macOS: who runs is settled in the program's own folder, which the test's `HOME` moves.

use std::process::Command;

use super::AnyResult;

pub(super) struct Apart;

impl Apart {
    pub(super) fn start() -> AnyResult<Self> {
        Ok(Self)
    }

    pub(super) fn place(&self, _command: &mut Command) {}
}
