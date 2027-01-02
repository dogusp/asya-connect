//! The names this crate uses for an owned and a borrowed descriptor (Linux, macOS) or handle
//! (Windows): the standard library's own types, the same ones as in `sandbox`. Chosen once, here.

#[cfg(unix)]
mod system {
    /// An owned descriptor.
    pub type OwnedRaw = std::os::fd::OwnedFd;
    /// A borrowed descriptor.
    pub type BorrowedRaw<'a> = std::os::fd::BorrowedFd<'a>;
}

#[cfg(windows)]
mod system {
    /// An owned handle.
    pub type OwnedRaw = std::os::windows::io::OwnedHandle;
    /// A borrowed handle.
    pub type BorrowedRaw<'a> = std::os::windows::io::BorrowedHandle<'a>;
}

pub use system::{BorrowedRaw, OwnedRaw};
