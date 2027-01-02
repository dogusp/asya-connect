//! Linux: the socket of the X server that `DISPLAY` names, under Wayland Xwayland's. In the Flatpak there is one
//! only where the desktop itself is X11 (`--socket=fallback-x11`).
//!
//! `DISPLAY` may also name a port of this computer (`localhost:10`, as `sshd` sets it, or its own name). The
//! kernel lists whose the listening sockets are (proc_net_tcp(5)), so nothing is sent to one of another user.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use super::address::{Address, Place};
use super::{DisplayError, Link, connect_tcp, socket};

pub(super) use socket::{cookie_file, own_name};

pub(super) const NO_SERVER: &str = "no X server answers where DISPLAY says";

/// What a connection is for. Every one goes to the same place here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    /// As the user, with their own cookie.
    User,
    /// With the cookie of an untrusted program.
    Program,
}

pub(super) fn without_variable() -> Result<Address, DisplayError> {
    Err(if Path::new("/.flatpak-info").exists() {
        DisplayError::NotInThisPackage
    } else {
        DisplayError::NoDisplay
    })
}

pub(super) async fn connect(address: &Address, _use: Use) -> Result<Link, DisplayError> {
    match &address.place {
        Place::Here => socket::connect(&socket::path(address.number)).await,
        Place::Socket(path) => socket::connect(path).await,
        Place::Tcp(host) => connect_tcp(host, address.port()).await,
    }
}

/// The sockets of this network namespace, over IPv4 and over IPv6. Without IPv6 the second is missing.
const TABLES: [&str; 2] = ["/proc/self/net/tcp", "/proc/self/net/tcp6"];
/// `TCP_LISTEN` of `tcp_states.h`, as the tables write it.
const LISTENS: &str = "0A";

/// Whether the program at the other end of a connection within this computer may be our user's X server:
/// `server` is its end and `ours` the other.
///
/// # Errors
///
/// [`DisplayError::NotTrusted`] when it is another user's, or nobody is known to listen there.
pub(super) async fn check_listener(
    server: SocketAddr,
    ours: SocketAddr,
) -> Result<(), DisplayError> {
    let user = rustix::process::geteuid().as_raw();
    let read = tokio::task::spawn_blocking(move || -> io::Result<Vec<Row>> {
        let mut rows = Vec::new();
        for table in TABLES {
            match std::fs::read_to_string(table) {
                Ok(table) => rows.extend(rows_of(&table, server, ours)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(rows)
    });
    let rows = read
        .await
        .map_err(|_| DisplayError::Io(io::Error::other("the reading thread ended")))?
        .map_err(DisplayError::Io)?;
    if is_trusted(&rows, user) {
        Ok(())
    } else {
        Err(DisplayError::NotTrusted)
    }
}

/// A socket at the server's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    listens: bool,
    user: u32,
}

/// Somebody has to listen there, and everybody who does, or who has our connection already, must be the user or
/// root. The connection alone says nothing: until a program takes it, the kernel may list it as root's.
/// A user that a Flatpak's namespace hides is neither.
fn is_trusted(rows: &[Row], user: u32) -> bool {
    rows.iter().any(|row| row.listens) && rows.iter().all(|row| row.user == user || row.user == 0)
}

/// The sockets of a table that may have taken the connection from `ours` to `server`: those that listen at
/// the address or at every address, and the connection's own. A line that is no such socket is passed over,
/// the heading too.
fn rows_of(table: &str, server: SocketAddr, ours: SocketAddr) -> impl Iterator<Item = Row> {
    let canonical = |address: SocketAddr| (address.ip().to_canonical(), address.port());
    let (server, ours) = (canonical(server), canonical(ours));
    table.lines().filter_map(move |line| {
        // Number, both ends, state, queues, timer, timeouts, user.
        let mut fields = line.split_ascii_whitespace().skip(1);
        let (ip, port) = end(fields.next()?)?;
        let other = end(fields.next()?)?;
        let listens = fields.next()? == LISTENS;
        let user = fields.nth(3)?.parse().ok()?;
        // `::` takes connections over IPv4 too, unless its program said otherwise, which is not listed.
        let takes = ip == server.0 || (ip.is_unspecified() && (ip.is_ipv6() || server.0.is_ipv4()));
        let is_it = if listens {
            takes
        } else {
            ip == server.0 && other == ours
        };
        (port == server.1 && is_it).then_some(Row { listens, user })
    })
}

/// One end of a connection, as `0100007F:1770`: the address in words of 32 bits, each written as the number
/// this computer's processor reads in it, and the port.
fn end(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |at: usize| {
        let word = address.get(at * 8..at * 8 + 8)?;
        Some(u32::from_str_radix(word, 16).ok()?.to_ne_bytes())
    };
    let ip = match address.len() {
        8 => IpAddr::from(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut bytes = [0; 16];
            for (at, piece) in bytes.chunks_exact_mut(4).enumerate() {
                piece.copy_from_slice(&word(at)?);
            }
            IpAddr::from(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some((ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const USER: u32 = 1000;
    const OTHER: u32 = 1001;

    /// An end as the kernel writes it on this computer.
    fn written(address: SocketAddr) -> String {
        let words = |bytes: &[u8]| -> String {
            bytes
                .chunks_exact(4)
                .map(|word| {
                    let word = [word[0], word[1], word[2], word[3]];
                    format!("{:08X}", u32::from_ne_bytes(word))
                })
                .collect()
        };
        let ip = match address.ip() {
            IpAddr::V4(ip) => words(&ip.octets()),
            IpAddr::V6(ip) => words(&ip.octets()),
        };
        format!("{ip}:{:04X}", address.port())
    }

    fn row(
        local: &str,
        other: &str,
        state: &str,
        user: u32,
    ) -> Result<String, std::net::AddrParseError> {
        Ok(format!(
            "   0: {} {} {state} 00000000:00000000 00:00000000 00000000  {user}        0 12345 1 \
             0000000000000000 100 0 0 10 0\n",
            written(local.parse()?),
            written(other.parse()?),
        ))
    }

    const HEADING: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   \
                           uid  timeout inode\n";

    /// Whether a connection to `server` would be trusted with these sockets.
    fn trusted(
        server: &str,
        rows: &[(&str, &str, &str, u32)],
    ) -> Result<bool, std::net::AddrParseError> {
        let server: SocketAddr = server.parse()?;
        // The system gives our end the same address.
        let ours = SocketAddr::new(server.ip(), 40000);
        let mut table = HEADING.to_owned();
        for (local, other, state, user) in rows {
            table.push_str(&row(local, other, state, *user)?);
        }
        let rows: Vec<Row> = rows_of(&table, server, ours).collect();
        Ok(is_trusted(&rows, USER))
    }

    #[test]
    fn a_line_of_the_kernels_table_is_read() -> TestResult {
        if cfg!(target_endian = "little") {
            assert_eq!(end("0100007F:177A"), Some(("127.0.0.1".parse()?, 6010)));
            let loop_6 = "00000000000000000000000001000000:177A";
            assert_eq!(end(loop_6), Some(("::1".parse()?, 6010)));
            let mapped = "0000000000000000FFFF00000100007F:177A";
            assert_eq!(end(mapped), Some(("127.0.0.1".parse()?, 6010)));
        }
        for bad in [
            "",
            ":",
            "local_address",
            "0100007F",
            "0100007F:",
            "010000:1",
            "0100007\u{e9}:1",
        ] {
            assert_eq!(end(bad), None, "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn only_a_port_of_the_user_or_root_is_trusted() -> TestResult {
        const NONE: &str = "0.0.0.0:0";
        const NONE_6: &str = "[::]:0";
        let here = "127.0.0.1:6010";
        for (user, expected) in [(USER, true), (0, true), (OTHER, false), (65534, false)] {
            for (server, local, other) in [
                (here, here, NONE),
                (here, "0.0.0.0:6010", NONE),
                (here, "[::]:6010", NONE_6),
                (here, "[::ffff:127.0.0.1]:6010", NONE_6),
                ("[::ffff:127.0.0.1]:6010", here, NONE),
                ("[::1]:6010", "[::1]:6010", NONE_6),
                ("[::1]:6010", "[::]:6010", NONE_6),
            ] {
                let result = trusted(server, &[(local, other, LISTENS, user)])?;
                assert_eq!(result, expected, "{server} {local} {user}");
            }
        }
        // This computer's own address in the network: who listens there or at every address counts.
        let (own, own_6) = ("192.0.2.7:6010", "[2001:db8::7]:6010");
        for (user, expected) in [(USER, true), (0, true), (OTHER, false)] {
            for (server, local, other) in [
                (own, own, NONE),
                (own, "0.0.0.0:6010", NONE),
                (own, "[::]:6010", NONE_6),
                (own, "[::ffff:192.0.2.7]:6010", NONE_6),
                (own_6, own_6, NONE_6),
                (own_6, "[::]:6010", NONE_6),
            ] {
                let result = trusted(server, &[(local, other, LISTENS, user)])?;
                assert_eq!(result, expected, "{server} {local} {user}");
            }
        }
        // The user's own at the loopback address is another one.
        assert!(!trusted(own, &[(here, NONE, LISTENS, USER)])?);
        // Nobody listens: at another port, at another address, over the other protocol.
        for local in ["127.0.0.1:6011", "127.0.0.2:6010", "[::1]:6010"] {
            assert!(
                !trusted(here, &[(local, NONE_6, LISTENS, USER)])?,
                "{local}"
            );
        }
        assert!(!trusted(
            "[::1]:6010",
            &[("0.0.0.0:6010", NONE, LISTENS, USER)]
        )?);
        assert!(!trusted(here, &[])?);
        // One of two is another user's.
        let two = [
            (here, NONE, LISTENS, USER),
            ("[::]:6010", NONE_6, LISTENS, OTHER),
        ];
        assert!(!trusted(here, &two)?);
        Ok(())
    }

    /// A connection that nobody took yet may be listed as root's.
    #[test]
    fn a_connection_alone_is_no_proof() -> TestResult {
        let here = "127.0.0.1:6010";
        let listener = (here, "0.0.0.0:0", LISTENS, USER);
        let taken = |user| (here, "127.0.0.1:40000", "01", user);
        assert!(!trusted(here, &[taken(0)])?);
        assert!(!trusted(here, &[taken(USER)])?);
        assert!(trusted(here, &[listener, taken(0)])?);
        assert!(trusted(here, &[listener, taken(USER)])?);
        assert!(!trusted(here, &[listener, taken(OTHER)])?);
        // Our own end, and a connection of somebody else to the same port.
        let own_end = ("127.0.0.1:40000", here, "01", OTHER);
        let others = (here, "127.0.0.1:40001", "01", OTHER);
        assert!(trusted(here, &[listener, own_end, others])?);
        Ok(())
    }

    /// The address this computer has in its network. Nothing is sent: connecting a UDP socket only chooses.
    fn own_address() -> Option<IpAddr> {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.connect("192.0.2.1:9").ok()?;
        Some(socket.local_addr().ok()?.ip())
    }

    /// As with this computer's own name in `DISPLAY`. Without a network it is the loopback address again.
    #[tokio::test]
    async fn a_port_at_our_own_address_is_asked_about() -> TestResult {
        let own = own_address().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let listener = tokio::net::TcpListener::bind((own, 0)).await?;
        let port = listener.local_addr()?.port();
        let link = connect_tcp(&own.to_string(), port).await?;
        assert!(link.server.here);
        assert_eq!(link.server.address, Some(own));
        Ok(())
    }

    #[tokio::test]
    async fn the_kernel_says_that_our_own_port_is_ours() -> TestResult {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (server, ours) = (stream.peer_addr()?, stream.local_addr()?);
        check_listener(server, ours).await?;
        let _taken = listener.accept().await?;
        check_listener(server, ours).await?;
        // Nobody listens any more.
        drop(listener);
        let result = check_listener(server, ours).await;
        assert!(matches!(result, Err(DisplayError::NotTrusted)));
        Ok(())
    }
}
