//! What differs in the window from system to system, as plain values: the interface reads them
//! (`Shell`'s properties) and asks for no system by itself. DESIGN's "The window on Windows and macOS"
//! has the reasons.

#[cfg_attr(target_os = "linux", path = "system/linux.rs")]
#[cfg_attr(target_os = "macos", path = "system/macos.rs")]
#[cfg_attr(windows, path = "system/windows.rs")]
mod sys;

/// How the window is made on a system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Traits {
    /// `linux`, `windows` or `macos`.
    pub name: &'static str,
    /// Whether the system draws the window's buttons and its corners, edge and shadow. Else we do.
    pub system_frame: bool,
    /// Whether the window's buttons are at the left end of the title bar.
    pub buttons_at_left: bool,
    /// Whether the menu is the system's, above every window. Else it is a button in the title bar.
    pub menu_bar: bool,
    /// What our shortcuts start with, as Qt's key sequences write it. On a Mac Qt's `Ctrl` is the ⌘ key.
    pub shortcut_prefix: &'static str,
    /// The same as the user reads it.
    pub shortcut_text: &'static str,
}

/// This system.
pub const HERE: Traits = sys::TRAITS;

/// The command with which the user lets Asya Connect see security keys, once, where the way it was
/// installed hides them. `None` where nothing does. As it was when this was first asked: a right that is
/// given counts from the next start.
#[must_use]
pub fn security_keys_need() -> Option<&'static str> {
    static NEED: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    *NEED.get_or_init(sys::security_keys_need)
}

/// Whether the programs of this user can read each other's memory, although the system could stop that with a
/// setting. Asya Connect keeps others out of its own all the same (`crate::process`). As it was when this was
/// first asked.
#[must_use]
pub fn programs_look_into_each_other() -> bool {
    static OPEN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OPEN.get_or_init(sys::programs_look_into_each_other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_system_is_the_one_it_was_built_for() {
        assert_eq!(HERE.name, std::env::consts::OS);
        assert_eq!(HERE.menu_bar, cfg!(target_os = "macos"));
        assert_eq!(HERE.system_frame, !cfg!(target_os = "linux"));
    }

    /// A terminal needs Ctrl with a letter for itself, so that alone is never ours.
    #[test]
    fn our_shortcuts_leave_ctrl_to_the_terminal() {
        let only_ctrl = HERE.shortcut_prefix == "Ctrl+";
        assert_eq!(only_ctrl, cfg!(target_os = "macos"));
        assert!(HERE.shortcut_prefix.ends_with('+'));
    }
}
