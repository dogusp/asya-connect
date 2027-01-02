//! macOS and Windows: names are looked up in this process, and no other is started for them.

use std::process::ExitCode;

use asya_connect_broker::SystemResolver;

/// Names as the application looks them up.
pub(crate) fn resolver() -> Result<SystemResolver, Box<dyn std::error::Error>> {
    Ok(SystemResolver::new())
}

/// There are no roles here.
pub(crate) fn play_a_role(_args: &[String]) -> Option<ExitCode> {
    None
}
