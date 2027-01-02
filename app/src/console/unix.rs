//! Linux and macOS: every program has its standard streams. Started from the desktop they go to its
//! log.

pub(super) fn prepare() -> bool {
    true
}

/// Never asked for, as [`prepare`] always finds the streams.
pub(super) fn show(_text: &str) {}
