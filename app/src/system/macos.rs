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
