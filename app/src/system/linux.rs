//! Linux: all of the window is ours, the same on every desktop.

use std::path::Path;

use super::Traits;

/// What Flatpak tells the program about its sandbox; it is in no other place.
const FLATPAK_INFO: &str = "/.flatpak-info";

/// The name is [`crate::APP_ID`].
const ALLOW_DEVICES: &str = "flatpak override --user --device=all io.github.dogusp.AsyaConnect";

pub(super) const TRAITS: Traits = Traits {
    name: "linux",
    system_frame: false,
    buttons_at_left: false,
    menu_bar: false,
    shortcut_prefix: "Ctrl+Shift+",
    shortcut_text: "Ctrl+Shift+",
};

/// A Flatpak sees `/dev/hidraw*` only with the right to all devices, which the package does not ask for:
/// most users have no security key, and the user gives it alone.
pub(super) fn security_keys_need() -> Option<&'static str> {
    need_by(Path::new(FLATPAK_INFO))
}

/// Yama's switch: 0 lets every program of the user's attach to every other. Where there is no Yama nothing
/// is said, as nothing could be set.
pub(super) fn programs_look_into_each_other() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").is_ok_and(|scope| is_open(&scope))
}

fn is_open(scope: &str) -> bool {
    scope.trim() == "0"
}

fn need_by(info: &Path) -> Option<&'static str> {
    match std::fs::read(info) {
        Ok(info) => (!has_all_devices(&String::from_utf8_lossy(&info))).then_some(ALLOW_DEVICES),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            tracing::warn!("what Flatpak allows could not be read: {error}");
            Some(ALLOW_DEVICES)
        }
    }
}

/// Whether the sandbox has `--device=all`: `devices=` in the group `[Context]`, with `;` between them
/// (flatpak-metadata(5)).
fn has_all_devices(info: &str) -> bool {
    let mut group = "";
    info.lines().map(str::trim).any(|line| {
        if line.starts_with('[') {
            group = line;
            return false;
        }
        let devices = line
            .split_once('=')
            .filter(|(key, _)| group == "[Context]" && key.trim() == "devices");
        devices.is_some_and(|(_, devices)| devices.split(';').any(|device| device.trim() == "all"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_switch_at_zero_is_open() {
        assert!(is_open("0\n"));
        for closed in ["1\n", "2\n", "3\n", "", "00"] {
            assert!(!is_open(closed), "{closed}");
        }
    }

    #[test]
    fn the_command_names_this_application() {
        assert!(ALLOW_DEVICES.ends_with(crate::APP_ID));
    }

    #[test]
    fn a_flatpak_needs_the_right_to_devices_for_security_keys() {
        let dir = tempfile::tempdir().unwrap();
        let info = dir.path().join(".flatpak-info");
        assert_eq!(need_by(&info), None, "not in a Flatpak");

        let head = "[Application]\nname=io.github.dogusp.AsyaConnect\n\n";
        for (context, hidden) in [
            ("[Context]\nshared=network;ipc;\ndevices=dri;\n", true),
            ("[Context]\nshared=network;\n", true),
            ("", true),
            // Of another group.
            ("[Instance]\ndevices=all;\n", true),
            ("[Context]\nsockets=wayland;\ndevices=dri;all;\n", false),
            ("[Context]\ndevices=all\n\n[Instance]\nextra=1\n", false),
        ] {
            std::fs::write(&info, format!("{head}{context}")).unwrap();
            let need = hidden.then_some(ALLOW_DEVICES);
            assert_eq!(need_by(&info), need, "{context}");
        }
    }
}
