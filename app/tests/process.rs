//! The process's own protection (`asya_connect::process`), in a test process of its own, as nothing of
//! it is ever taken back.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "a test stops at the line that failed; a child process reports on stdout"
)]

#[cfg_attr(target_os = "linux", path = "process/linux.rs")]
#[cfg_attr(target_os = "macos", path = "process/macos.rs")]
#[cfg_attr(windows, path = "process/windows.rs")]
mod sys;
