//! The portal helper as a process of its own (`portal_helper/linux.rs`). Only Linux has portals, and a
//! test without libtest needs a `main` on every system.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
#[path = "portal_helper/linux.rs"]
mod linux;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    return linux::main();
    #[cfg(not(target_os = "linux"))]
    ExitCode::SUCCESS
}
