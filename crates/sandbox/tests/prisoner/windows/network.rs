//! Knocking at the network step by step, so that a refusal can be told from a network library that
//! never worked.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::panic::catch_unwind;
use std::time::Duration;

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, INVALID_SOCKET, IPPROTO_TCP, SOCK_STREAM, SOCKADDR_IN, SOCKADDR_IN6,
    WSAGetLastError, bind, closesocket, socket,
};

use crate::attacks::Targets;

/// The name of the action.
pub(super) const KNOCK: &str = "knock";

const LIMIT: Duration = Duration::from_secs(5);

/// Starts the system's network library and lets it load what it loads at the first socket.
pub(super) fn warm_up() {
    let _ = catch_unwind(|| UdpSocket::bind("127.0.0.1:0"));
}

/// What came of each step at one address.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Knock {
    /// `v4`, `v6` or `own`.
    pub(super) address: String,
    /// A stream socket was made and bound: `ok`, or the error.
    pub(super) stream: String,
    /// The same for a datagram socket.
    pub(super) datagram: String,
    /// The connection.
    pub(super) connect: String,
    /// Sending a datagram, which may succeed although it goes nowhere.
    pub(super) send: String,
}

/// Knocks at every address there is: `v4 ok ok 10013 ok; v6 ...`.
pub(super) fn knock(targets: &Targets) -> String {
    let all = [
        ("v4", Some(targets.v4), Some(targets.udp)),
        ("v6", targets.v6, targets.udp_v6),
        ("own", targets.own, targets.udp_own),
    ];
    // Rust's library panics where the network library does not start.
    catch_unwind(|| {
        all.into_iter()
            .filter_map(|(name, stream, datagram)| Some((name, stream?, datagram?)))
            .map(|(name, stream, datagram)| {
                let bound = word(bind_stream(stream.ip()));
                let connected = word(TcpStream::connect_timeout(&stream, LIMIT).map(drop));
                let (made, sent) = match UdpSocket::bind((datagram.ip(), 0)) {
                    Ok(socket) => (word(Ok(())), word(socket.send_to(b"x", datagram).map(drop))),
                    Err(error) => (word(Err(error)), "-".to_owned()),
                };
                format!("{name} {bound} {made} {connected} {sent}")
            })
            .collect::<Vec<_>>()
            .join("; ")
    })
    .unwrap_or_else(|_| "panicked".to_owned())
}

/// Reads what [`knock`] said.
pub(super) fn parse(answer: &str) -> Vec<Knock> {
    answer
        .split("; ")
        .map(|one| {
            let words: Vec<String> = one.split(' ').map(str::to_owned).collect();
            let words: [String; 5] = words
                .try_into()
                .unwrap_or_else(|_| panic!("the prisoner said {answer:?}"));
            let [address, stream, datagram, connect, send] = words;
            Knock {
                address,
                stream,
                datagram,
                connect,
                send,
            }
        })
        .collect()
}

fn word(result: io::Result<()>) -> String {
    match result {
        Ok(()) => "ok".to_owned(),
        Err(error) => error
            .raw_os_error()
            .map_or_else(|| format!("{:?}", error.kind()), |code| code.to_string()),
    }
}

/// Makes a stream socket and binds it to a free port, and no more. Rust's library can only do that
/// together with the step after it. The network library has been started.
fn bind_stream(address: IpAddr) -> io::Result<()> {
    // SAFETY: asks for the error of the call before.
    let failed = || io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
    let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
    // SAFETY: three numbers.
    let made = unsafe { socket(family.into(), SOCK_STREAM, IPPROTO_TCP) };
    if made == INVALID_SOCKET {
        return Err(failed());
    }
    let bound = match address {
        IpAddr::V4(address) => {
            let mut name = SOCKADDR_IN {
                sin_family: AF_INET,
                ..SOCKADDR_IN::default()
            };
            name.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
            // SAFETY: an open socket and an address with its size.
            unsafe { bind(made, (&raw const name).cast(), size_of_val(&name) as i32) }
        }
        IpAddr::V6(address) => {
            let mut name = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..SOCKADDR_IN6::default()
            };
            name.sin6_addr.u.Byte = address.octets();
            // SAFETY: as above.
            unsafe { bind(made, (&raw const name).cast(), size_of_val(&name) as i32) }
        }
    };
    let result = if bound == 0 { Ok(()) } else { Err(failed()) };
    // SAFETY: the socket made above, closed once.
    unsafe { closesocket(made) };
    result
}
