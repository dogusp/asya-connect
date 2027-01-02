//! What `DISPLAY` says (X(7), "DISPLAY NAMES"): `:0`, `unix:0.1`, `host:10.0`, `tcp/host:0`, or the path of a
//! socket, as launchd makes it for XQuartz and as libxcb reads it on every system.

use std::net::IpAddr;
use std::path::PathBuf;

use super::DisplayError;

/// The TCP port of display 0.
const FIRST_PORT: u16 = 6000;
/// The longest name of a computer (DNS).
const MAX_HOST: usize = 253;
/// The longest value looked at.
const MAX_VALUE: usize = 1024;

/// Where an X server is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Place {
    /// On this computer, where the system keeps its X servers.
    Here,
    /// At this socket.
    Socket(PathBuf),
    /// On this computer or another one, over TCP.
    Tcp(String),
}

/// An X server and the number of its display. The screen plays no part: programs choose theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Address {
    pub(super) place: Place,
    pub(super) number: u16,
}

impl Address {
    pub(super) fn parse(value: &str) -> Result<Self, DisplayError> {
        if value.len() > MAX_VALUE {
            return Err(DisplayError::BadAddress);
        }
        let (before, number) = value.rsplit_once(':').ok_or(DisplayError::BadAddress)?;
        let (number, screen) = match number.split_once('.') {
            Some((number, screen)) => (number, Some(screen)),
            None => (number, None),
        };
        let digits =
            |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        if !digits(number) || screen.is_some_and(|screen| !digits(screen)) {
            return Err(DisplayError::BadAddress);
        }
        let shown = number;
        let number: u16 = number.parse().map_err(|_| DisplayError::BadAddress)?;
        if number > u16::MAX - FIRST_PORT {
            return Err(DisplayError::BadAddress);
        }

        if before.starts_with('/') {
            // The number belongs to the socket's name, and the screen does not.
            return Ok(Self {
                place: Place::Socket(PathBuf::from(format!("{before}:{shown}"))),
                number,
            });
        }
        let (protocol, host) = match before.split_once('/') {
            Some((protocol, host)) => (Some(protocol), host),
            None => (None, before),
        };
        let place = match (protocol, host) {
            (None | Some("unix"), "" | "unix") => Place::Here,
            (None | Some("tcp" | "inet" | "inet6"), host) => {
                let host = host
                    .strip_prefix('[')
                    .and_then(|host| host.strip_suffix(']'))
                    .unwrap_or(host);
                if !is_host(host) {
                    return Err(DisplayError::BadAddress);
                }
                Place::Tcp(host.to_owned())
            }
            _ => return Err(DisplayError::BadAddress),
        };
        Ok(Self { place, number })
    }

    /// The port of the display over TCP. [`parse`](Self::parse) took no number that has none.
    pub(super) fn port(&self) -> u16 {
        FIRST_PORT.saturating_add(self.number)
    }
}

/// A name of a computer or an address. `host::0` was DECnet's form, and `host:` is no name.
fn is_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || (!host.is_empty()
            && host.len() <= MAX_HOST
            && !host.starts_with('-')
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(value: &str) -> Option<(Place, u16)> {
        Address::parse(value)
            .ok()
            .map(|address| (address.place, address.number))
    }

    #[test]
    fn every_form_of_a_display_is_read() {
        let tcp = |host: &str| Place::Tcp(host.to_owned());
        let socket = |path: &str| Place::Socket(PathBuf::from(path));
        for (value, place, number) in [
            (":0", Place::Here, 0),
            (":1.0", Place::Here, 1),
            ("unix:0", Place::Here, 0),
            ("unix/:12.3", Place::Here, 12),
            (":99.0", Place::Here, 99),
            ("localhost:10.0", tcp("localhost"), 10),
            ("127.0.0.1:0", tcp("127.0.0.1"), 0),
            ("tcp/x.example.org:2", tcp("x.example.org"), 2),
            ("[2001:db8::1]:0", tcp("2001:db8::1"), 0),
            ("::1:0", tcp("::1"), 0),
            (":59535", Place::Here, 59535),
            (
                "/private/tmp/com.apple.launchd.AbCdEf/org.xquartz:0",
                socket("/private/tmp/com.apple.launchd.AbCdEf/org.xquartz:0"),
                0,
            ),
            (
                "/run/x/org.xquartz:01.2",
                socket("/run/x/org.xquartz:01"),
                1,
            ),
        ] {
            assert_eq!(parsed(value), Some((place, number)), "{value}");
        }
        assert_eq!(Address::parse(":10").map(|a| a.port()).ok(), Some(6010));
        assert_eq!(Address::parse(":59535").map(|a| a.port()).ok(), Some(65535));
    }

    #[test]
    fn what_is_no_display_is_refused() {
        for value in [
            "",
            "0",
            ":",
            ":x",
            ":-1",
            ":+1",
            ":0.",
            ":0.x",
            ":.0",
            ":0.0.0",
            ":59536",
            ":65536",
            ":99999999999999999999",
            "host::0",
            "host name:0",
            "-host:0",
            "host/evil/x:0",
            "udp/host:0",
            "tcp/:0",
            "h\u{f6}st:0",
            "host\n:0",
            "/only/a/path",
        ] {
            assert_eq!(parsed(value), None, "{value:?}");
        }
        assert_eq!(parsed(&format!("{}:0", "a".repeat(254))), None);
        assert_eq!(parsed(&format!("/{}:0", "a".repeat(1024))), None);
    }
}
