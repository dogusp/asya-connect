//! macOS: the system's three buttons at the left end, its menu bar, and ⌘ for our shortcuts.

use super::Traits;

pub(super) const TRAITS: Traits = Traits {
    name: "macos",
    system_frame: true,
    buttons_at_left: true,
    menu_bar: true,
    shortcut_prefix: "Ctrl+",
    shortcut_text: "⌘",
};

/// Nothing hides them: what is installed here is no sandbox of another's.
pub(super) fn security_keys_need() -> Option<&'static str> {
    None
}

/// The system has no setting for it that the user would be told to change.
pub(super) fn programs_look_into_each_other() -> bool {
    false
}
