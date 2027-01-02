//! The mark of a file from the internet, `Zone.Identifier`, as text: what is written, and what one that is
//! there already says. Plain bytes, so that it is tested on every system. It is read from the user's disk
//! or from a share's server, which is as untrusted as any.

/// What browsers write for a file from the internet.
pub(super) const MARK: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// Whether a mark says of itself that the file is from the internet (zone 3) or from a place that is
/// not to be trusted (zone 4), so that Windows warns about it at least as loudly as with [`MARK`].
///
/// Read as Windows does (`GetPrivateProfileString`): the first `ZoneId` in the first `[ZoneTransfer]`,
/// in any case, with blanks around it. Everything else is no such mark: another zone, a number that is
/// no zone of Windows', text in another encoding. That one is replaced.
pub(super) fn warns(mark: &[u8]) -> bool {
    let mut lines = mark
        .split(|byte| matches!(byte, b'\r' | b'\n'))
        .map(<[u8]>::trim_ascii);
    if !lines.any(|line| line.eq_ignore_ascii_case(b"[ZoneTransfer]")) {
        return false;
    }
    lines
        .take_while(|line| !line.starts_with(b"["))
        .find_map(|line| {
            let equals = line.iter().position(|byte| *byte == b'=')?;
            let (key, value) = line.split_at(equals);
            key.trim_ascii_end()
                .eq_ignore_ascii_case(b"ZoneId")
                .then(|| value[1..].trim_ascii_start())
        })
        .is_some_and(|zone| zone == b"3" || zone == b"4")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_that_warns_is_known() {
        for mark in [
            MARK,
            b"[ZoneTransfer]\r\nZoneId=4\r\n",
            b"[ZoneTransfer]\nZoneId=3",
            b"[ZoneTransfer]\r\nReferrerUrl=https://example.org/\r\nHostUrl=https://example.org/a.exe?ZoneId=0\r\nZoneId=3\r\n",
            b"[other]\r\nZoneId=0\r\n\r\n [zonetransfer] \r\n zoneid = 3 \r\n",
        ] {
            assert!(warns(mark), "{}", String::from_utf8_lossy(mark));
        }
    }

    #[test]
    fn any_other_is_replaced() {
        for mark in [
            &b""[..],
            b"ZoneId=3",
            b"[ZoneTransfer]",
            b"[ZoneTransfer]\r\nZoneId=",
            b"[ZoneTransfer]\r\nZoneId=0\r\n",
            b"[ZoneTransfer]\r\nZoneId=2\r\n",
            // Windows has no such zones, and nobody knows what it makes of them.
            b"[ZoneTransfer]\r\nZoneId=5\r\n",
            b"[ZoneTransfer]\r\nZoneId=33\r\n",
            b"[ZoneTransfer]\r\nZoneId=-3\r\n",
            b"[ZoneTransfer]\r\nZoneId=3x\r\n",
            // The first one counts.
            b"[ZoneTransfer]\r\nZoneId=0\r\nZoneId=3\r\n",
            b"[ZoneTransfer]\r\n[other]\r\nZoneId=3\r\n",
            b"[ZoneTransfer]\r\n[ZoneTransfer]\r\nZoneId=3\r\n",
            b"[ZoneTransfer]\r\nHostUrl=ZoneId=3\r\n",
            b"[\0Z\0o\0n\0e\0T\0r\0a\0n\0s\0f\0e\0r\0]\0",
            b"\xff\xfe[\0",
        ] {
            assert!(!warns(mark), "{}", String::from_utf8_lossy(mark));
        }
    }
}
