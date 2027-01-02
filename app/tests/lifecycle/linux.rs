//! Linux: a session bus of its own says who runs.

use std::process::Command;

use super::AnyResult;
use crate::common::PrivateBus;

pub(super) struct Apart(PrivateBus);

impl Apart {
    pub(super) fn start() -> AnyResult<Self> {
        PrivateBus::start().map(Self)
    }

    pub(super) fn place(&self, command: &mut Command) {
        command.env("DBUS_SESSION_BUS_ADDRESS", self.0.address());
    }
}
