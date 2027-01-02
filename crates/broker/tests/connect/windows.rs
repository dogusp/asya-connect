//! Windows: nobody outside the broker can reach its socket.

use asya_connect_broker::BrokeredSocket;

use crate::common::{Scenario, TestResult};

/// The loopback interface, as a zone.
pub(crate) const LOOPBACK_ZONE: &str = "loopback_0";

/// Nothing that only this system has.
pub(crate) const SCENARIOS: &[Scenario] = &[];

/// The socket cannot be asked from outside the broker here; `sys/windows.rs` tests its options, and that
/// no process inherits it.
pub(crate) fn check_options(_socket: &BrokeredSocket) -> TestResult {
    eprintln!("connect: not looked at here: the socket's options (sys/windows.rs does)");
    Ok(())
}

/// A lookup here leaves no process behind.
pub(crate) fn check_nothing_is_left() -> TestResult {
    Ok(())
}
