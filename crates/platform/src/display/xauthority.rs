//! The user's cookies for their X servers (`.Xauthority`, Xau(3), libXau's `AuRead.c` and
//! `AuGetBest.c`). Each entry is five fields: a family in two bytes, and address, display number, name of the
//! method and data, each behind its length in two bytes; every number has its high byte first.

use std::net::IpAddr;

use zeroize::Zeroizing;

/// The only method used: X servers have no other that works over this kind of connection and still is
/// one.
pub(super) const METHOD: &[u8] = b"MIT-MAGIC-COOKIE-1";
/// The largest file read.
pub(super) const MAX_FILE: u64 = 1024 * 1024;
/// The longest cookie used. Those of X servers have 16 bytes.
pub(super) const MAX_COOKIE: usize = 256;

/// `FamilyInternet`, `FamilyInternet6`, `FamilyLocal` and `FamilyWild` of `Xauth.h` and `X.h`.
const INTERNET: u16 = 0;
const INTERNET_6: u16 = 6;
const LOCAL: u16 = 256;
const WILD: u16 = 65535;

/// The server a cookie is looked up for, by what is known of the connection to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Server {
    /// Whether it is on this computer.
    pub(super) here: bool,
    /// Its address, over TCP.
    pub(super) address: Option<IpAddr>,
}

/// An entry of the file.
struct Entry<'a> {
    family: u16,
    address: &'a [u8],
    number: &'a [u8],
    method: &'a [u8],
    data: &'a [u8],
}

/// The user's cookie for display `number` of this server, from the contents of their file; `host` is the
/// name of this computer. The first entry that fits counts, as in libXau. One that is cut short ends the
/// file.
///
/// Stricter than libXau in two points. An entry for every server (`FamilyWild`), which a desktop writes for its
/// own display, is used only for one on this computer and never sent to another. And at a port of this computer,
/// where any of its users may listen, an entry counts only if it names this very display: one without a
/// number, which fits every display, would open the user's real one to whoever listens at another.
pub(super) fn cookie(
    file: &[u8],
    server: Server,
    number: u16,
    host: Option<&[u8]>,
) -> Option<Zeroizing<Vec<u8>>> {
    let number = number.to_string();
    let takes_any_number = !(server.here && server.address.is_some());
    let mut rest = file;
    while let Some(entry) = entry(&mut rest) {
        let is_server = match entry.family {
            WILD => server.here,
            // The names of computers are the same in capitals, and Windows writes its own so.
            LOCAL => {
                server.here && host.is_some_and(|host| host.eq_ignore_ascii_case(entry.address))
            }
            INTERNET | INTERNET_6 => server
                .address
                .is_some_and(|address| is_address(address, entry.family, entry.address)),
            _ => false,
        };
        if is_server
            && (entry.number == number.as_bytes() || (takes_any_number && entry.number.is_empty()))
            && entry.method == METHOD
            && (1..=MAX_COOKIE).contains(&entry.data.len())
        {
            return Some(Zeroizing::new(entry.data.to_vec()));
        }
    }
    None
}

fn is_address(address: IpAddr, family: u16, bytes: &[u8]) -> bool {
    match (address.to_canonical(), family) {
        (IpAddr::V4(address), INTERNET) => address.octets() == bytes,
        (IpAddr::V6(address), INTERNET_6) => address.octets() == bytes,
        _ => false,
    }
}

fn entry<'a>(rest: &mut &'a [u8]) -> Option<Entry<'a>> {
    let (family, after) = rest.split_first_chunk::<2>()?;
    *rest = after;
    Some(Entry {
        family: u16::from_be_bytes(*family),
        address: counted(rest)?,
        number: counted(rest)?,
        method: counted(rest)?,
        data: counted(rest)?,
    })
}

fn counted<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, after) = rest.split_first_chunk::<2>()?;
    let (value, after) = after.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    *rest = after;
    Some(value)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn line(family: u16, address: &[u8], number: &str, method: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = family.to_be_bytes().to_vec();
        for field in [address, number.as_bytes(), method, data] {
            let length = u16::try_from(field.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    const HERE: Server = Server {
        here: true,
        address: None,
    };

    fn at(address: impl Into<IpAddr>, here: bool) -> Server {
        Server {
            here,
            address: Some(address.into()),
        }
    }

    fn found(file: &[u8], server: Server, number: u16) -> Option<Vec<u8>> {
        cookie(file, server, number, Some(b"desk")).map(|cookie| cookie.to_vec())
    }

    #[test]
    fn the_entry_of_the_display_is_found() {
        let file = [
            line(LOCAL, b"other", "0", METHOD, b"1"),
            line(LOCAL, b"desk", "1", METHOD, b"2"),
            line(LOCAL, b"desk", "0", b"XDM-AUTHORIZATION-1", b"3"),
            line(LOCAL, b"desk", "0", METHOD, b"4"),
            line(LOCAL, b"desk", "0", METHOD, b"5"),
            line(WILD, b"", "", METHOD, b"6"),
        ]
        .concat();
        assert_eq!(found(&file, HERE, 0), Some(b"4".to_vec()));
        assert_eq!(found(&file, HERE, 1), Some(b"2".to_vec()));
        assert_eq!(found(&file, HERE, 2), Some(b"6".to_vec()));
        assert_eq!(found(b"", HERE, 0), None);
        // Without a name of our own, the one for every server is left.
        let nameless = cookie(&file, HERE, 0, None).map(|cookie| cookie.to_vec());
        assert_eq!(nameless, Some(b"6".to_vec()));
        // Capitals make no other computer.
        let file = line(LOCAL, b"DESK", "0", METHOD, b"7");
        assert_eq!(found(&file, HERE, 0), Some(b"7".to_vec()));
    }

    #[test]
    fn another_computer_gets_only_what_is_kept_for_its_address() {
        let there = Ipv4Addr::new(192, 0, 2, 7);
        let other = Ipv4Addr::new(192, 0, 2, 8);
        let there_6: Ipv6Addr = "2001:db8::7".parse().unwrap_or(Ipv6Addr::UNSPECIFIED);
        let file = [
            line(WILD, b"", "", METHOD, b"ours"),
            line(LOCAL, b"desk", "0", METHOD, b"ours too"),
            line(INTERNET, &there.octets(), "0", METHOD, b"theirs"),
            line(INTERNET_6, &there_6.octets(), "0", METHOD, b"theirs 6"),
        ]
        .concat();
        assert_eq!(found(&file, at(there, false), 0), Some(b"theirs".to_vec()));
        assert_eq!(
            found(&file, at(there.to_ipv6_mapped(), false), 0),
            Some(b"theirs".to_vec())
        );
        assert_eq!(
            found(&file, at(there_6, false), 0),
            Some(b"theirs 6".to_vec())
        );
        assert_eq!(found(&file, at(other, false), 0), None);
        assert_eq!(found(&file, at(there, false), 1), None);
        // An entry for its address may leave the display open.
        let file = line(INTERNET, &there.octets(), "", METHOD, b"theirs");
        assert_eq!(found(&file, at(there, false), 3), Some(b"theirs".to_vec()));
    }

    #[test]
    fn a_port_of_this_computer_gets_only_what_names_its_display() {
        let loop_4 = Ipv4Addr::LOCALHOST;
        let ports = [
            at(loop_4, true),
            at(loop_4.to_ipv6_mapped(), true),
            at(Ipv6Addr::LOCALHOST, true),
            // Its own address in the network.
            at(Ipv4Addr::new(192, 0, 2, 7), true),
        ];
        let any = [
            line(WILD, b"", "", METHOD, b"1"),
            line(LOCAL, b"desk", "", METHOD, b"2"),
            line(INTERNET, &loop_4.octets(), "", METHOD, b"3"),
            line(INTERNET_6, &Ipv6Addr::LOCALHOST.octets(), "", METHOD, b"4"),
            line(INTERNET, &[192, 0, 2, 7], "", METHOD, b"7"),
        ]
        .concat();
        for server in ports {
            assert_eq!(found(&any, server, 10), None, "{server:?}");
            // One that fits stands behind those that do not.
            for (family, address) in [(WILD, &b""[..]), (LOCAL, b"desk")] {
                let file = [any.clone(), line(family, address, "10", METHOD, b"5")].concat();
                assert_eq!(found(&file, server, 10), Some(b"5".to_vec()), "{server:?}");
                assert_eq!(found(&file, server, 1), None, "{server:?}");
            }
        }
        let file = line(INTERNET, &loop_4.octets(), "10", METHOD, b"6");
        assert_eq!(found(&file, ports[0], 10), Some(b"6".to_vec()));
        assert_eq!(found(&file, ports[1], 10), Some(b"6".to_vec()));
        assert_eq!(found(&file, ports[2], 10), None);
        assert_eq!(found(&file, ports[3], 10), None);
        // `xauth` keeps an entry for the computer's name under its address.
        let file = line(INTERNET, &[192, 0, 2, 7], "10", METHOD, b"8");
        assert_eq!(found(&file, ports[3], 10), Some(b"8".to_vec()));
        // A socket's owner was asked, so there it is as in libXau.
        assert_eq!(found(&any, HERE, 10), Some(b"1".to_vec()));
    }

    #[test]
    fn what_is_cut_short_or_too_long_is_not_used() {
        let whole = line(WILD, b"", "0", METHOD, &[7; 16]);
        for end in 0..whole.len() {
            assert_eq!(found(&whole[..end], HERE, 0), None, "{end}");
        }
        assert_eq!(found(&whole, HERE, 0), Some(vec![7; 16]));
        // What stands before the cut counts.
        let file = [whole.as_slice(), &whole[..9]].concat();
        assert_eq!(found(&file, HERE, 0), Some(vec![7; 16]));
        for length in [0, MAX_COOKIE + 1] {
            let file = line(WILD, b"", "0", METHOD, &vec![7; length]);
            assert_eq!(found(&file, HERE, 0), None, "{length}");
        }
    }
}
