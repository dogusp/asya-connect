//! What the integration tests share.

#![allow(dead_code, unreachable_pub, unused_imports, missing_docs)]

#[cfg(target_os = "linux")]
mod bus;
pub mod screen;
pub mod window;

#[cfg(target_os = "linux")]
pub use bus::PrivateBus;

pub type TestResult = Result<(), Box<dyn std::error::Error>>;
