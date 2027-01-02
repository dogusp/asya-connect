//! Windows: the system's buttons at the right end, for its snap layouts and contrast themes.

use super::Traits;

pub(super) const TRAITS: Traits = Traits {
    name: "windows",
    system_frame: true,
    buttons_at_left: false,
    menu_bar: false,
    shortcut_prefix: "Ctrl+Shift+",
    shortcut_text: "Ctrl+Shift+",
};

/// Nothing hides them: what is installed here is no sandbox of another's.
pub(super) fn security_keys_need() -> Option<&'static str> {
    None
}

/// The system has no setting for it that the user would be told to change.
pub(super) fn programs_look_into_each_other() -> bool {
    false
}
