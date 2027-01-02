//! The key that gives the keyboard back from a remote screen. Which ones there are, and the one at
//! first, is the system's.

use toml_edit::{Item, Value};

use crate::error::ProblemKind;
use crate::values::{Setting, word};

#[cfg_attr(target_os = "macos", path = "keys/macos.rs")]
#[cfg_attr(not(target_os = "macos"), path = "keys/pc.rs")]
mod sys;

/// A key that, pressed and released alone, lets go of the keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReleaseKey {
    /// Right Ctrl (Linux and Windows).
    RightCtrl,
    /// Ctrl and Alt together (Linux and Windows).
    CtrlAlt,
    /// Scroll Lock (Linux and Windows).
    ScrollLock,
    /// Pause (Linux and Windows).
    Pause,
    /// The right ⌘ (macOS).
    RightCommand,
    /// ⌃ and ⌥ together (macOS).
    ControlOption,
}

impl ReleaseKey {
    /// The keys to choose from on this system, the default first.
    pub const OFFERED: &'static [Self] = sys::OFFERED;

    const ALL: [Self; 6] = [
        Self::RightCtrl,
        Self::CtrlAlt,
        Self::ScrollLock,
        Self::Pause,
        Self::RightCommand,
        Self::ControlOption,
    ];

    /// Its word in the file.
    pub const fn word(self) -> &'static str {
        match self {
            Self::RightCtrl => "right-ctrl",
            Self::CtrlAlt => "ctrl-alt",
            Self::ScrollLock => "scroll-lock",
            Self::Pause => "pause",
            Self::RightCommand => "right-command",
            Self::ControlOption => "control-option",
        }
    }
}

impl Default for ReleaseKey {
    /// Right Ctrl; on macOS the right ⌘.
    fn default() -> Self {
        sys::DEFAULT
    }
}

impl Setting for ReleaseKey {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        if let Ok(key) = word(item, Self::OFFERED, Self::word) {
            return Ok(key);
        }
        // A file brought from a computer with another system.
        match word(item, &Self::ALL, Self::word) {
            Ok(_) => Err(ProblemKind::OtherSystem),
            Err(_) => word(item, Self::OFFERED, Self::word),
        }
    }

    fn write(&self) -> Option<Value> {
        Self::OFFERED
            .contains(self)
            .then(|| Value::from(self.word()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_of_another_system_is_named_as_one() {
        for key in ReleaseKey::ALL {
            let read = ReleaseKey::read(&toml_edit::value(key.word()));
            if ReleaseKey::OFFERED.contains(&key) {
                assert_eq!(read, Ok(key));
                assert!(key.write().is_some());
            } else {
                assert_eq!(read, Err(ProblemKind::OtherSystem));
                assert!(key.write().is_none());
            }
        }
        assert!(matches!(
            ReleaseKey::read(&toml_edit::value("escape")),
            Err(ProblemKind::UnknownWord { .. })
        ));
        assert_eq!(ReleaseKey::OFFERED.first(), Some(&ReleaseKey::default()));
    }
}
