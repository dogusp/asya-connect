//! Windows: what the user and the computer are called, and where Windows is.

use std::io;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA};
use windows_sys::Win32::Security::Authentication::Identity::{GetUserNameExW, NameSamCompatible};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, ComputerNameNetBIOS, GetComputerNameExW, GetSystemDirectoryW,
};

/// The room tried first, in UTF-16 units: more than any of these names usually takes.
const FIRST: usize = 512;
/// The most room given to one name (the longest path of Windows).
const MOST: usize = 32_768;

/// Who this process runs as, `DOMAIN\user`; the domain of an account of this computer is the
/// computer's own name ([`computer_name`]).
pub(crate) fn user_name() -> io::Result<String> {
    named(|room, length| {
        // SAFETY: `room` has `*length` writable units and both outlive the call, which writes at
        // most that many and the length.
        unsafe { GetUserNameExW(NameSamCompatible, room, length) }
    })
}

/// The name accounts of this computer have as their domain.
pub(crate) fn computer_name() -> io::Result<String> {
    named(|room, length| {
        // SAFETY: as in `user_name`.
        unsafe { GetComputerNameExW(ComputerNameNetBIOS, room, length) != 0 }
    })
}

/// The computer's name as `gethostname` gives it.
pub(crate) fn host_name() -> io::Result<String> {
    named(|room, length| {
        // SAFETY: as in `user_name`.
        unsafe { GetComputerNameExW(ComputerNameDnsHostname, room, length) != 0 }
    })
}

/// The folder `System32`.
pub(crate) fn system_folder() -> io::Result<String> {
    let mut room = vec![0u16; MOST];
    let size = u32::try_from(room.len()).unwrap_or(u32::MAX);
    // SAFETY: `room` has `size` writable units and outlives the call.
    let length = unsafe { GetSystemDirectoryW(room.as_mut_ptr(), size) };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    text(&room, length)
}

/// Asks for a name, with more room as long as Windows says there is too little.
fn named(ask: impl Fn(*mut u16, *mut u32) -> bool) -> io::Result<String> {
    let mut size = FIRST;
    loop {
        let mut room = vec![0u16; size];
        let mut length = u32::try_from(size).unwrap_or(u32::MAX);
        if ask(room.as_mut_ptr(), &raw mut length) {
            return text(&room, length);
        }
        let error = io::Error::last_os_error();
        let too_small = [ERROR_MORE_DATA, ERROR_INSUFFICIENT_BUFFER]
            .iter()
            .any(|code| error.raw_os_error() == Some(code.cast_signed()));
        if !too_small || size >= MOST {
            return Err(error);
        }
        size = size.saturating_mul(4).min(MOST);
    }
}

/// The first `length` units as text. One that is no Unicode is an error, never a name that only
/// looks like it.
fn text(room: &[u16], length: u32) -> io::Result<String> {
    usize::try_from(length)
        .ok()
        .and_then(|length| room.get(..length))
        .and_then(|name| String::from_utf16(name).ok())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a name that is not text"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_computer_and_its_user_have_names() {
        let user = user_name().unwrap();
        let (domain, name) = user.split_once('\\').unwrap();
        assert!(!domain.is_empty() && !name.is_empty(), "{user}");
        let variable = std::env::var("USERNAME").unwrap();
        assert!(name.eq_ignore_ascii_case(&variable), "{user}");
        let computer = computer_name().unwrap();
        // The short name is the long one, cut and in capitals.
        let host = host_name().unwrap();
        assert!(
            host.to_uppercase().starts_with(&computer.to_uppercase()),
            "{host} {computer}"
        );
        assert!(
            system_folder()
                .unwrap()
                .to_lowercase()
                .ends_with("system32")
        );
    }

    #[test]
    fn a_name_that_does_not_fit_is_asked_for_again() {
        let long = "x".repeat(FIRST * 5);
        let asked = std::cell::Cell::new(0);
        let found = named(|room, length| {
            asked.set(asked.get() + 1);
            // SAFETY: `named` gives room for `*length` units.
            let room = unsafe { std::slice::from_raw_parts_mut(room, *length as usize) };
            if room.len() < long.len() {
                // SAFETY: only sets this thread's last error.
                unsafe { windows_sys::Win32::Foundation::SetLastError(ERROR_MORE_DATA) };
                return false;
            }
            for (to, from) in room.iter_mut().zip(long.encode_utf16()) {
                *to = from;
            }
            // SAFETY: `length` is `named`'s own variable.
            unsafe { *length = u32::try_from(long.len()).unwrap() };
            true
        });
        assert_eq!(found.unwrap(), long);
        assert_eq!(asked.get(), 3);
    }
}
