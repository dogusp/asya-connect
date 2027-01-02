//! Linux and Windows, on a PC keyboard.

use super::ReleaseKey;

pub(super) const DEFAULT: ReleaseKey = ReleaseKey::RightCtrl;
pub(super) const OFFERED: &[ReleaseKey] = &[
    DEFAULT,
    ReleaseKey::CtrlAlt,
    ReleaseKey::ScrollLock,
    ReleaseKey::Pause,
];
