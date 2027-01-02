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
