//! What Windows notes beside a root certificate when Microsoft withdraws its trust, and what the user
//! distrusts. Nothing here depends on Windows, which reads them ([`super::sys`]), so it is tested
//! everywhere.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// From 1601, where a `FILETIME` begins, to 1970.
const FILETIME_TO_UNIX: Duration = Duration::from_secs(11_644_473_600);
/// `1.3.6.1.5.5.7.3.1`, "identify a server" (RFC 5280 section 4.2.1.12), as its bytes.
const SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
/// `2.5.29.37.0`, every purpose.
const ANY_PURPOSE: &[u8] = &[0x55, 0x1d, 0x25, 0];

/// One note.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) enum Mark {
    #[default]
    Absent,
    Is(Vec<u8>),
    /// It is there, and the system did not give it.
    Unreadable,
}

/// The notes of one certificate, by their names in `wincrypt.h`.
#[derive(Debug, Clone, Default)]
pub(super) struct Marks {
    /// `CERT_DISALLOWED_FILETIME_PROP_ID`: from when on it is distrusted.
    pub(super) disallowed_from: Mark,
    /// `CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID`: for what it is distrusted.
    pub(super) disallowed_for: Mark,
    /// `CERT_NOT_BEFORE_FILETIME_PROP_ID`: what it signed after this day is distrusted.
    pub(super) not_before: Mark,
    /// `CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID`: for what that day counts.
    pub(super) not_before_for: Mark,
}

/// Whether Microsoft withdrew its trust in the certificate as an authority for servers. What is there
/// and cannot be understood counts as withdrawn.
///
/// An authority that is trusted only for what it signed up to a day is left out whole: the helper's TLS
/// library knows no such day, and would trust what it signed later as well.
pub(super) fn is_withdrawn(marks: &Marks, now: SystemTime) -> bool {
    let disallowed = match &marks.disallowed_from {
        Mark::Absent => false,
        Mark::Is(time) => filetime(time).is_none_or(|from| from <= since_1601(now)),
        Mark::Unreadable => true,
    };
    let for_servers = |mark: &Mark| match mark {
        Mark::Absent => None,
        Mark::Is(purposes) => Some(names_servers(purposes).unwrap_or(true)),
        Mark::Unreadable => Some(true),
    };
    disallowed
        || for_servers(&marks.disallowed_for).unwrap_or(false)
        || (marks.not_before != Mark::Absent && for_servers(&marks.not_before_for).unwrap_or(true))
}

/// Hundreds of nanoseconds.
fn since_1601(time: SystemTime) -> u128 {
    let since_1970 = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    (since_1970 + FILETIME_TO_UNIX).as_nanos() / 100
}

fn filetime(bytes: &[u8]) -> Option<u128> {
    let bytes: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_le_bytes(bytes).into())
}

/// Whether an encoded list of purposes (`ExtKeyUsageSyntax`, RFC 5280 section 4.2.1.12) has servers
/// among them; `None` when it is no such list.
fn names_servers(encoded: &[u8]) -> Option<bool> {
    let (mut purposes, []) = element(encoded, 0x30)? else {
        return None;
    };
    let mut servers = false;
    while !purposes.is_empty() {
        let (purpose, rest) = element(purposes, 6)?;
        servers |= purpose == SERVER_AUTH || purpose == ANY_PURPOSE;
        purposes = rest;
    }
    Some(servers)
}

/// The contents of the first DER element, which must have this `tag`, and what follows it. Lists of
/// purposes are short: a length of more than one byte after the first is not taken.
fn element(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (len, rest) = match bytes {
        [first, 0x81, len @ 0x80..=0xff, rest @ ..] if *first == tag => (len, rest),
        [first, len @ 0..=0x7f, rest @ ..] if *first == tag => (len, rest),
        _ => return None,
    };
    rest.split_at_checked(usize::from(*len))
}

/// The `trusted` ones without the `refused`.
pub(super) fn without(
    mut trusted: BTreeSet<Vec<u8>>,
    refused: &BTreeSet<Vec<u8>>,
) -> BTreeSet<Vec<u8>> {
    trusted.retain(|certificate| !refused.contains(certificate));
    trusted
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-01-01 and a `FILETIME` of the same moment.
    const NOW: u64 = 1_767_225_600;
    const NOW_FILETIME: u64 = (NOW + 11_644_473_600) * 10_000_000;

    const SERVERS: &[u8] = &[0x30, 10, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1];
    const MAIL: &[u8] = &[0x30, 10, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 4];

    fn is(bytes: &[u8]) -> Mark {
        Mark::Is(bytes.to_vec())
    }

    fn withdrawn(marks: &Marks) -> bool {
        is_withdrawn(marks, UNIX_EPOCH + Duration::from_secs(NOW))
    }

    #[test]
    fn a_root_without_marks_is_not_withdrawn() {
        assert!(!withdrawn(&Marks::default()));
    }

    #[test]
    fn a_root_is_withdrawn_from_its_day_on() {
        for (mark, gone) in [
            (is(&(NOW_FILETIME - 1).to_le_bytes()), true),
            (is(&NOW_FILETIME.to_le_bytes()), true),
            (is(&(NOW_FILETIME + 1).to_le_bytes()), false),
            (is(&[]), true),
            (is(&[0; 7]), true),
            (Mark::Unreadable, true),
        ] {
            let marks = Marks {
                disallowed_from: mark,
                ..Marks::default()
            };
            assert_eq!(withdrawn(&marks), gone, "{marks:?}");
        }
    }

    #[test]
    fn a_root_withdrawn_for_servers_is_withdrawn() {
        for (mark, gone) in [
            (is(SERVERS), true),
            (is(MAIL), false),
            (is(b"no list"), true),
            (Mark::Unreadable, true),
        ] {
            let marks = Marks {
                disallowed_for: mark,
                ..Marks::default()
            };
            assert_eq!(withdrawn(&marks), gone, "{marks:?}");
        }
    }

    #[test]
    fn a_root_trusted_up_to_a_day_is_left_out_unless_that_is_not_about_servers() {
        for (purposes, gone) in [
            (Mark::Absent, true),
            (is(SERVERS), true),
            (is(MAIL), false),
            (is(b"no list"), true),
            (Mark::Unreadable, true),
        ] {
            for day in [is(&NOW_FILETIME.to_le_bytes()), Mark::Unreadable] {
                let marks = Marks {
                    not_before: day,
                    not_before_for: purposes.clone(),
                    ..Marks::default()
                };
                assert_eq!(withdrawn(&marks), gone, "{marks:?}");
            }
        }
        // Purposes without a day say nothing.
        assert!(!withdrawn(&Marks {
            not_before_for: is(SERVERS),
            ..Marks::default()
        }));
    }

    #[test]
    fn a_list_of_purposes_is_read_whole_or_not_at_all() {
        let mut both = vec![0x30, 20];
        both.extend_from_slice(&MAIL[2..]);
        both.extend_from_slice(&SERVERS[2..]);
        assert_eq!(names_servers(&both), Some(true));
        assert_eq!(names_servers(&[0x30, 0]), Some(false));
        assert_eq!(
            names_servers(&[0x30, 6, 6, 4, 0x55, 0x1d, 0x25, 0]),
            Some(true)
        );
        // Thirteen of them take the longer form of a length.
        let mut long = vec![0x30, 0x81, 130];
        for _ in 0..12 {
            long.extend_from_slice(&MAIL[2..]);
        }
        long.extend_from_slice(&SERVERS[2..]);
        assert_eq!(names_servers(&long), Some(true));
        for cut in 0..both.len() {
            assert_eq!(names_servers(&both[..cut]), None, "{cut}");
        }
        both.push(0);
        assert_eq!(names_servers(&both), None);
    }

    #[test]
    fn what_is_refused_is_taken_out() {
        let set = |names: &[&str]| -> BTreeSet<Vec<u8>> {
            names.iter().map(|name| name.as_bytes().to_vec()).collect()
        };
        let left = without(set(&["a", "b", "c"]), &set(&["b", "d"]));
        assert_eq!(left, set(&["a", "c"]));
        assert_eq!(without(set(&["a"]), &set(&["a"])), set(&[]));
    }
}
