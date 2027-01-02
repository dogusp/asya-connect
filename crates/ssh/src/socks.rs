//! SOCKS, as the programs on this computer speak it to a tunnel that goes wherever they say: versions 4
//! and 4a (OpenSSH's `PROTOCOL` names their papers) and 5 (RFC 1928), with CONNECT only and without a user
//! or a password (docs/SSH.md section 10.3).
//!
//! [`Talk`] is the parser, over bytes alone. A name is passed on to the server as it is and never looked up
//! here, which would tell the network where the user goes.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use asya_connect_ssh_wire::ChannelRefused;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// How long a program may take to say where it wants to go.
const GREETING: Duration = Duration::from_secs(10);

/// How much it may say until then.
const MOST: usize = 512;

/// How long a program that gets no connection may take to hear so.
const PARTING: Duration = Duration::from_secs(1);

/// What such a program still sends and is thrown away, so that the system does not cut off our answer.
const IGNORED: u64 = 64 * 1024;

const CONNECT: u8 = 1;

/// "No authentication required", and "no acceptable methods" (RFC 1928 section 3).
const NO_SIGN_IN: &[u8] = &[5, 0];
const NO_METHOD: &[u8] = &[5, 0xFF];

/// For a browser that takes this for an HTTP proxy.
const NOT_HTTP: &[u8] = b"HTTP/1.0 400 Bad Request\r\n\
    Content-Type: text/plain\r\nConnection: close\r\n\r\n\
    This is a SOCKS proxy, not an HTTP proxy.\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    Four,
    Five,
}

/// Where a program wants to go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    version: Version,
    /// A name, or an address as text.
    pub(crate) host: String,
    pub(crate) port: u16,
}

/// What comes next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Next {
    /// More bytes have to come.
    More,
    /// Say this; the program goes on then.
    Answer(&'static [u8]),
    Connect(Target),
    /// Say this, and nothing more.
    Refuse(Vec<u8>),
}

/// An answer of version 5 (RFC 1928 section 6). The address is none: the server does not say from where it
/// connected.
fn five(code: u8) -> Vec<u8> {
    vec![5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// An answer of version 4: 90 is yes, 91 is no.
fn four(code: u8) -> Vec<u8> {
    vec![0, code, 0, 0, 0, 0, 0, 0]
}

impl Target {
    /// The channel is open.
    fn granted(&self) -> Vec<u8> {
        match self.version {
            Version::Four => four(90),
            Version::Five => five(0),
        }
    }

    fn refused(&self, why: ChannelRefused) -> Vec<u8> {
        match (self.version, why) {
            (Version::Four, _) => four(91),
            (Version::Five, ChannelRefused::Prohibited) => five(2),
            (Version::Five, ChannelRefused::ConnectFailed) => five(5),
            (Version::Five, _) => five(1),
        }
    }
}

/// A name as the server gets it: text that can stand in one line, not empty.
fn name(bytes: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(bytes).ok()?;
    let odd = |c: char| c.is_control() || c.is_whitespace();
    (!name.is_empty() && name.len() <= 255 && !name.contains(odd)).then(|| name.to_owned())
}

/// Takes bytes from the front.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(count)?;
        self.rest = rest;
        Some(taken)
    }

    fn array<const COUNT: usize>(&mut self) -> Option<[u8; COUNT]> {
        self.take(COUNT)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    /// Up to a NUL, which is taken too.
    fn text(&mut self) -> Option<&'a [u8]> {
        let end = self.rest.iter().position(|byte| *byte == 0)?;
        let text = self.take(end)?;
        self.take(1)?;
        Some(text)
    }
}

/// What a program said until now.
#[derive(Default)]
pub(crate) struct Talk {
    bytes: Vec<u8>,
    /// How many came in all.
    came: usize,
    /// The methods of version 5 are agreed on.
    greeted: bool,
}

impl Talk {
    /// How many bytes may still come.
    pub(crate) fn room(&self) -> usize {
        MOST.saturating_sub(self.came)
    }

    /// Takes what came. What goes beyond [`room`](Self::room) is not taken.
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        let bytes = bytes.get(..self.room()).unwrap_or(bytes);
        self.came += bytes.len();
        self.bytes.extend_from_slice(bytes);
    }

    /// What the program sent after its request, which is for the server.
    pub(crate) fn rest(self) -> Vec<u8> {
        self.bytes
    }

    /// What is to be done now. After [`Next::Connect`] and [`Next::Refuse`] the talk is over.
    pub(crate) fn next(&mut self) -> Next {
        let mut reader = Reader { rest: &self.bytes };
        let next = match (self.bytes.first(), self.greeted) {
            (None, _) => None,
            (Some(4), false) => request_of_four(&mut reader),
            (Some(5), false) => methods(&mut reader),
            (Some(5), true) => request_of_five(&mut reader),
            (Some(b'A'..=b'Z'), false) => Some(Next::Refuse(NOT_HTTP.to_vec())),
            (Some(_), true) => Some(Next::Refuse(five(1))),
            // Nothing that it could understand.
            (Some(_), false) => Some(Next::Refuse(Vec::new())),
        };
        let Some(next) = next else {
            return if self.room() == 0 {
                Next::Refuse(Vec::new())
            } else {
                Next::More
            };
        };
        let left = reader.rest.len();
        self.bytes.drain(..self.bytes.len() - left);
        self.greeted |= matches!(next, Next::Answer(_));
        next
    }
}

/// The ways to sign in that the program has. None of them is wanted.
fn methods(reader: &mut Reader<'_>) -> Option<Next> {
    reader.byte()?;
    let count = reader.byte()?;
    let methods = reader.take(usize::from(count))?;
    Some(if methods.contains(&0) {
        Next::Answer(NO_SIGN_IN)
    } else {
        Next::Refuse(NO_METHOD.to_vec())
    })
}

fn request_of_five(reader: &mut Reader<'_>) -> Option<Next> {
    let [_, command, _, kind] = reader.array()?;
    let host = match kind {
        1 => Some(Ipv4Addr::from(reader.array::<4>()?).to_string()),
        3 => {
            let length = reader.byte()?;
            name(reader.take(usize::from(length))?)
        }
        4 => Some(Ipv6Addr::from(reader.array::<16>()?).to_string()),
        // "Address type not supported". How long it is, nobody knows.
        _ => return Some(Next::Refuse(five(8))),
    };
    let port = u16::from_be_bytes(reader.array()?);
    Some(match host {
        // "Command not supported": BIND, and UDP.
        _ if command != CONNECT => Next::Refuse(five(7)),
        None => Next::Refuse(five(1)),
        Some(host) => Next::Connect(Target {
            version: Version::Five,
            host,
            port,
        }),
    })
}

fn request_of_four(reader: &mut Reader<'_>) -> Option<Next> {
    let [_, command] = reader.array()?;
    let port = u16::from_be_bytes(reader.array()?);
    let address = reader.array::<4>()?;
    // Who the program says the user is. Nobody asks.
    reader.text()?;
    let host = match address {
        // Version 4a: the name follows.
        [0, 0, 0, 1..=255] => name(reader.text()?),
        _ => Some(Ipv4Addr::from(address).to_string()),
    };
    Some(match host {
        Some(host) if command == CONNECT => Next::Connect(Target {
            version: Version::Four,
            host,
            port,
        }),
        _ => Next::Refuse(four(91)),
    })
}

/// Hears where the program at the other end of `stream` wants to go, and what it sent after that already.
/// `None` if it wants nothing that there is; it was told then.
pub(crate) async fn hear<S>(stream: &mut S) -> Option<(Target, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let hearing = async {
        let mut talk = Talk::default();
        let mut piece = [0; MOST];
        loop {
            match talk.next() {
                Next::More => {
                    let room = talk.room().min(piece.len());
                    let read = stream.read(piece.get_mut(..room)?).await.ok()?;
                    if read == 0 {
                        return None;
                    }
                    talk.push(piece.get(..read)?);
                }
                Next::Answer(answer) => stream.write_all(answer).await.ok()?,
                Next::Connect(target) => return Some(Ok((target, talk.rest()))),
                Next::Refuse(answer) => return Some(Err(answer)),
            }
        }
    };
    match timeout(GREETING, hearing).await {
        Ok(Some(Ok(heard))) => Some(heard),
        Ok(Some(Err(answer))) => {
            part(stream, &answer).await;
            None
        }
        Ok(None) | Err(_) => None,
    }
}

/// Says that the way is open. Only now: a browser that heard it too early would show an empty page where the
/// server refused.
pub(crate) async fn grant<S: AsyncWrite + Unpin>(
    stream: &mut S,
    target: &Target,
) -> std::io::Result<()> {
    stream.write_all(&target.granted()).await
}

/// Says that there is no way, and why as far as SOCKS has words for it.
pub(crate) async fn refuse<S>(stream: &mut S, target: &Target, why: ChannelRefused)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    part(stream, &target.refused(why)).await;
}

/// Says the last thing, and reads on for a moment: closed with something unread, a connection is reset, and
/// the answer may be lost with it.
async fn part<S>(stream: &mut S, answer: &[u8])
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let parting = async {
        stream.write_all(answer).await?;
        stream.shutdown().await?;
        tokio::io::copy(&mut stream.take(IGNORED), &mut tokio::io::sink()).await
    };
    let _ = timeout(PARTING, parting).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;
    use tokio::io::duplex;

    use super::*;

    /// Everything that is said to `bytes`, and how it ends.
    fn talk(bytes: &[u8]) -> (Vec<u8>, Next, Vec<u8>) {
        let mut talk = Talk::default();
        talk.push(bytes);
        let mut said = Vec::new();
        loop {
            match talk.next() {
                Next::Answer(answer) => said.extend_from_slice(answer),
                next => return (said, next, talk.rest()),
            }
        }
    }

    fn to(version: Version, host: &str, port: u16) -> Next {
        Next::Connect(Target {
            version,
            host: host.to_owned(),
            port,
        })
    }

    fn request_of_five(kind: u8, address: &[u8]) -> Vec<u8> {
        [&[5, 1, 0, 5, 1, 0, kind][..], address, &[0x1F, 0x90]].concat()
    }

    #[test]
    fn version_five_goes_to_names_and_addresses() {
        for (kind, address, host) in [
            (1, vec![192, 0, 2, 7], "192.0.2.7"),
            (3, b"\x0cdb.internal.".to_vec(), "db.internal."),
            (
                4,
                [&[0x20, 1, 0x0d, 0xb8][..], &[0; 11], &[1]].concat(),
                "2001:db8::1",
            ),
        ] {
            let (said, next, rest) = talk(&request_of_five(kind, &address));
            assert_eq!(said, NO_SIGN_IN);
            assert_eq!(next, to(Version::Five, host, 8080));
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn version_four_goes_to_addresses_and_with_a_to_names() {
        let (_, next, _) = talk(b"\x04\x01\x00\x50\xc0\x00\x02\x07someone\0");
        assert_eq!(next, to(Version::Four, "192.0.2.7", 80));
        let (_, next, rest) = talk(b"\x04\x01\x00\x50\0\0\0\x01\0web.example\0GET /");
        assert_eq!(next, to(Version::Four, "web.example", 80));
        // What it did not wait with is the server's.
        assert_eq!(rest, b"GET /");
        // 0.0.0.0 is an address.
        let (_, next, _) = talk(b"\x04\x01\x00\x50\0\0\0\0\0");
        assert_eq!(next, to(Version::Four, "0.0.0.0", 80));
    }

    #[test]
    fn what_there_is_not_is_refused_in_the_programs_own_words() {
        for (asked, answer) in [
            // Only with a password.
            (b"\x05\x01\x02".to_vec(), NO_METHOD.to_vec()),
            (b"\x05\x00".to_vec(), NO_METHOD.to_vec()),
            // BIND, in both.
            (
                b"\x05\x01\0\x05\x02\0\x01\xc0\0\x02\x07\0\x50".to_vec(),
                five(7),
            ),
            (b"\x04\x02\0\x50\xc0\0\x02\x07\0".to_vec(), four(91)),
            (request_of_five(9, b""), five(8)),
            // Names that are none.
            (request_of_five(3, b"\0"), five(1)),
            (request_of_five(3, b"\x03a\nb"), five(1)),
            (request_of_five(3, b"\x02\xff\xff"), five(1)),
            // Another version after the first was agreed on.
            (b"\x05\x01\0\x04\x01".to_vec(), five(1)),
            (b"GET / HTTP/1.1\r\n".to_vec(), NOT_HTTP.to_vec()),
            (b"CONNECT web.example:443".to_vec(), NOT_HTTP.to_vec()),
            (b"\x16\x03\x01".to_vec(), Vec::new()),
        ] {
            assert_eq!(talk(&asked).1, Next::Refuse(answer), "{asked:?}");
        }
    }

    #[test]
    fn a_program_that_never_comes_to_the_point_is_given_up() {
        let mut talk = Talk::default();
        talk.push(b"\x04\x01\x00\x50\xc0\x00\x02\x07");
        while talk.room() > 0 {
            assert_eq!(talk.next(), Next::More);
            talk.push(b"endless user ");
        }
        assert_eq!(talk.next(), Next::Refuse(Vec::new()));
        assert_eq!(talk.rest().len(), MOST);
    }

    #[test]
    fn the_answer_says_why() {
        let target = |version| Target {
            version,
            host: "web.example".to_owned(),
            port: 80,
        };
        for (why, code) in [
            (ChannelRefused::ConnectFailed, 5),
            (ChannelRefused::Prohibited, 2),
            (ChannelRefused::TooSlow, 1),
        ] {
            assert_eq!(target(Version::Five).refused(why)[1], code);
            assert_eq!(target(Version::Four).refused(why)[1], 91);
        }
        assert_eq!(target(Version::Five).granted()[1], 0);
        assert_eq!(target(Version::Four).granted()[1], 90);
    }

    #[tokio::test(start_paused = true)]
    async fn a_program_that_says_nothing_is_not_waited_for() {
        let (mut near, mut far) = duplex(64);
        far.write_all(&[5, 1, 0]).await.unwrap();
        assert!(hear(&mut near).await.is_none());
        let mut answer = [0; 2];
        far.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, NO_SIGN_IN);
    }

    #[tokio::test(start_paused = true)]
    async fn a_browser_reads_what_this_is() {
        let (mut near, mut far) = duplex(1024);
        far.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(hear(&mut near).await.is_none());
        drop(near);
        let mut answer = String::new();
        far.read_to_string(&mut answer).await.unwrap();
        assert!(answer.contains("SOCKS proxy"));
    }

    proptest! {
        /// In whatever pieces it comes, it means the same, and nothing is lost or made up.
        #[test]
        fn pieces_change_nothing(
            bytes in prop_oneof![
                prop::collection::vec(any::<u8>(), 0..600),
                prop::collection::vec(any::<u8>(), 0..300).prop_map(|end| [&[5, 1, 0, 5, 1, 0, 3][..], &end].concat()),
                prop::collection::vec(any::<u8>(), 0..300).prop_map(|end| [&[4, 1][..], &end].concat()),
            ],
            step in 1_usize..40,
        ) {
            let whole = talk(&bytes);
            let mut talk = Talk::default();
            let mut said = Vec::new();
            let mut pieces = bytes.chunks(step);
            let next = loop {
                match talk.next() {
                    Next::Answer(answer) => said.extend_from_slice(answer),
                    Next::More => match pieces.next() {
                        Some(piece) => talk.push(piece),
                        None => break Next::More,
                    },
                    next => break next,
                }
            };
            prop_assert_eq!(&said, &whole.0);
            prop_assert_eq!(&next, &whole.1);
            if let Next::Connect(target) = &next {
                prop_assert!(!target.host.is_empty() && target.host.len() <= 255);
                let rest = talk.rest();
                prop_assert!(whole.2.starts_with(&rest));
            }
        }
    }
}
