//! Windows: the channel is a handle whose number the sandbox put at the end of the command line.

use std::ffi::OsString;
use std::io;

use asya_connect_ipc::ChannelStart;
use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

/// What stands before the number.
const CHANNEL: &str = "--channel=";

/// `LOCALE_NAME_MAX_LENGTH`.
const LOCALE_NAME: usize = 85;

/// Takes the channel's argument off the end. `None` if it is not there or no number: then there is no
/// channel either.
pub(crate) fn channel_start(args: &mut Vec<OsString>) -> Option<ChannelStart> {
    let number = args.last()?.to_str()?.strip_prefix(CHANNEL)?;
    // `parse` would take a sign too.
    if !number.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let number = number.parse().ok()?;
    args.pop();
    Some(ChannelStart::Named(number))
}

/// Ends the process at once, without running any more of its code: `ExitProcess` would call every
/// library first.
pub(crate) fn exit_now(code: u8) -> ! {
    // SAFETY: the handle stands for this process and needs no closing. The call ends the process; it
    // has every right on itself.
    unsafe { TerminateProcess(GetCurrentProcess(), u32::from(code)) };
    // Only if the system refused that.
    std::process::abort()
}

/// The user's language comes from a service that the lock cuts off; the system keeps the answer.
/// Chromium asks for it before its lock for the same reason.
pub(crate) fn warm_up() -> io::Result<()> {
    let mut name = [0u16; LOCALE_NAME];
    let len = i32::try_from(name.len()).unwrap_or_default();
    // SAFETY: the buffer is writable and `len` units long, as the call is told.
    if unsafe { GetUserDefaultLocaleName(name.as_mut_ptr(), len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(all: &[&str]) -> Vec<OsString> {
        all.iter().map(OsString::from).collect()
    }

    #[test]
    fn the_channel_is_taken_off_the_end_and_only_there() {
        let mut given = args(&["session", "--channel=264"]);
        assert_eq!(channel_start(&mut given), Some(ChannelStart::Named(264)));
        assert_eq!(given, args(&["session"]));
        for none in [
            &[][..],
            &["session"],
            &["--channel=264", "session"],
            &["session", "--channel="],
            &["session", "--channel=+4"],
            &["session", "--channel=-4"],
            &["session", "--channel=0x10"],
            &["session", "--channel=99999999999999999999"],
        ] {
            let mut given = args(none);
            assert_eq!(channel_start(&mut given), None, "{none:?}");
            assert_eq!(given, args(none));
        }
    }

    #[test]
    fn the_language_is_known() {
        warm_up().unwrap();
    }
}
