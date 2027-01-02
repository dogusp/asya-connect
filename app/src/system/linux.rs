//! Linux: all of the window is ours, the same on every desktop.

use super::Traits;

pub(super) const TRAITS: Traits = Traits {
    name: "linux",
    system_frame: false,
    buttons_at_left: false,
    menu_bar: false,
    shortcut_prefix: "Ctrl+Shift+",
    shortcut_text: "Ctrl+Shift+",
};
