//! `asya-connect-dialogs`: shows one file dialog, or opens one link, and ends. Windows only.
//!
//! Both load other makers' code (shell extensions) into the process that asks for them. That code must
//! not sit beside the open vault, so Asya Connect starts this program for it. It holds no secret, and
//! the main process believes nothing it says without checking it (`asya_connect_platform::dialogs`).
//!
//! It is not for people to start: without `--channel=` from Asya Connect it ends with 64.

// No console window.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

use std::process::ExitCode;

#[cfg(windows)]
mod shell;

#[cfg(windows)]
fn main() -> ExitCode {
    use asya_connect_ipc::{Channel, ChannelStart};
    use asya_connect_platform::dialogs::{exit_code, serve};

    let Some(number) = channel_number(std::env::args_os().skip(1)) else {
        return exit_code::USAGE.into();
    };
    let Ok(channel) = Channel::take(ChannelStart::Named(number)) else {
        return exit_code::USAGE.into();
    };
    // There is nobody to tell why: the main process sees that it ended.
    match serve(channel, shell::show) {
        Ok(()) => exit_code::SUCCESS.into(),
        Err(_) => exit_code::FAILED.into(),
    }
}

/// Linux has the portal's file chooser, and macOS draws its panel in a process of its own.
#[cfg(not(windows))]
fn main() -> ExitCode {
    // `EX_USAGE`, as on Windows for a start that is not Asya Connect's.
    ExitCode::from(64)
}

/// The number in `--channel=<decimal>`, which must be the only argument.
#[cfg(any(windows, test))]
fn channel_number(arguments: impl IntoIterator<Item = std::ffi::OsString>) -> Option<u64> {
    let mut arguments = arguments.into_iter();
    let only = arguments.next()?;
    if arguments.next().is_some() {
        return None;
    }
    let digits = only.to_str()?.strip_prefix("--channel=")?;
    // `parse` would take a `+` too.
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::channel_number;

    fn number(arguments: &[&str]) -> Option<u64> {
        channel_number(arguments.iter().map(Into::into))
    }

    #[test]
    fn only_a_plain_number_is_a_channel() {
        assert_eq!(number(&["--channel=264"]), Some(264));
        for wrong in [
            &[][..],
            &["--channel="],
            &["--channel=+3"],
            &["--channel=-3"],
            &["--channel=0x10"],
            &["--channel=99999999999999999999999"],
            &["264"],
            &["--channel=264", "more"],
        ] {
            assert_eq!(number(wrong), None, "{wrong:?}");
        }
    }
}
