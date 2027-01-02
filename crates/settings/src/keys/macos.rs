//! macOS. Apple's keyboards have neither a right Ctrl nor Scroll Lock nor Pause.

use super::ReleaseKey;

pub(super) const DEFAULT: ReleaseKey = ReleaseKey::RightCommand;
pub(super) const OFFERED: &[ReleaseKey] = &[DEFAULT, ReleaseKey::ControlOption];
