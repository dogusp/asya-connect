//! The value of macOS' mark for what was downloaded, `com.apple.quarantine`, as text. Plain bytes, so
//! that it is tested on every system.
//!
//! Apple documents what the mark does and not how it is written. It is `flags;time;program;number`,
//! the first two hexadecimal, as every browser's download shows (`xattr -p com.apple.quarantine`).

use std::time::{SystemTime, UNIX_EPOCH};

/// The file was downloaded: macOS asks before it opens it for the first time.
const DOWNLOADED: u32 = 0x0001;
/// The user was asked and said yes.
const APPROVED: u32 = 0x0040;

/// The mark of a file that a server is behind. The flags are those that downloads get (`0081`); the
/// number of an entry in the user's list of downloads is left out, as there is none.
pub(super) fn mark(now: SystemTime) -> String {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    format!("0081;{seconds:08x};Asya Connect;")
}

/// Whether a file with this mark is asked about: downloaded, and not approved yet. What the user
/// approved was another content than the one that comes now.
pub(super) fn asks(mark: &[u8]) -> bool {
    mark.split(|byte| *byte == b';')
        .next()
        .and_then(|flags| std::str::from_utf8(flags).ok())
        .and_then(|flags| u32::from_str_radix(flags, 16).ok())
        .is_some_and(|flags| flags & DOWNLOADED != 0 && flags & APPROVED == 0)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_new_mark_is_one_that_asks() {
        let mark = mark(UNIX_EPOCH + Duration::from_secs(0x6000_0000));
        assert_eq!(mark, "0081;60000000;Asya Connect;");
        assert!(asks(mark.as_bytes()));
        // A clock before 1970 is no reason for a file without one.
        let early = super::mark(UNIX_EPOCH - Duration::from_secs(1));
        assert!(asks(early.as_bytes()));
    }

    #[test]
    fn a_mark_that_asks_no_more_is_told_from_one_that_does() {
        for there in [
            "0081;5f0a1b2c;Safari;01234567-89AB-CDEF-0123-456789ABCDEF",
            "0181;00000000;Chrome;",
            "0001",
        ] {
            assert!(asks(there.as_bytes()), "{there}");
        }
        for there in [
            "",
            ";",
            "00c1;5f0a1b2c;Safari;",
            "0082;0;x;",
            "zz;0;x;",
            "-1;0;x;",
        ] {
            assert!(!asks(there.as_bytes()), "{there}");
        }
        assert!(!asks(b"\xff\xfe;0"));
    }
}
