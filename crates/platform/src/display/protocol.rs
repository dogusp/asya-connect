//! The little of the X protocol that the main process speaks itself: connection setup (X11 protocol, chapter
//! 8 and appendix B) and, on a connection of its own, asking for an authorization of an untrusted client (the
//! SECURITY extension 7.1, `securproto.h`). What an X server sends is read with limits all the same: whoever
//! has the port is taken for one.
//!
//! The extension's specification, in "Request Encoding", writes the value mask of
//! `SecurityGenerateAuthorization` behind the method's name. `securproto.h`, which every server and
//! libXext are built with, has it in front, and that is what is sent. They differ about the padding
//! between name and data too; no data is sent, as the server makes the cookie.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroizing;

use super::xauthority::{MAX_COOKIE, METHOD};
use super::{DisplayError, SetupAs};
use crate::text::escape;

/// What an X server answers a setup request with first: whether it agrees, its version, and how much follows.
pub(super) const HEAD: usize = 8;
/// How long an authorization stays valid while no client uses it. Only the two connections made right after
/// it do.
pub(super) const UNUSED_FOR: Duration = Duration::from_secs(60);

/// Our own connections speak as this computer does: X servers refuse the other byte order unless they are told
/// not to.
pub(super) const OURS: SetupAs = SetupAs {
    big_endian: cfg!(target_endian = "big"),
    major: 11,
    minor: 0,
};

/// The longest reason of a refusal that is kept.
const MAX_REASON: usize = 200;
/// A new client is told of nothing but a change of the keyboard. More messages than this before an
/// answer are no X server's.
const MAX_EVENTS: usize = 64;
/// The most that follows the first 32 bytes of an answer to our requests, or of an event.
const MAX_EXTRA: usize = 4096;
/// The shortest cookie that is as good as none.
const MIN_COOKIE: usize = 16;

const SECURITY: &[u8; 8] = b"SECURITY";
const QUERY_EXTENSION: u8 = 98;
const SECURITY_QUERY_VERSION: u8 = 0;
const SECURITY_GENERATE_AUTHORIZATION: u8 = 1;
const VALUE_TIMEOUT: u32 = 1;
const VALUE_TRUST_LEVEL: u32 = 2;
const UNTRUSTED: u32 = 1;

fn u16_bytes(value: u16, big_endian: bool) -> [u8; 2] {
    if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn read_u16(bytes: [u8; 2], big_endian: bool) -> u16 {
    if big_endian {
        u16::from_be_bytes(bytes)
    } else {
        u16::from_le_bytes(bytes)
    }
}

/// The request every connection begins with, with this cookie or none.
pub(super) fn setup_request(
    setup: SetupAs,
    cookie: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, DisplayError> {
    let (method, data) = cookie.map_or((&[][..], &[][..]), |cookie| (METHOD, cookie));
    let length = |bytes: &[u8]| u16::try_from(bytes.len()).map_err(|_| DisplayError::Malformed);
    let word = |value| u16_bytes(value, setup.big_endian);
    // The whole size at once: a vector that grew would leave pieces of the cookie behind.
    let size = 12 + padded(method.len()) + padded(data.len());
    let mut request = Zeroizing::new(Vec::with_capacity(size));
    request.extend_from_slice(&[if setup.big_endian { b'B' } else { b'l' }, 0]);
    request.extend_from_slice(&word(setup.major));
    request.extend_from_slice(&word(setup.minor));
    request.extend_from_slice(&word(length(method)?));
    request.extend_from_slice(&word(length(data)?));
    request.extend_from_slice(&[0; 2]);
    for field in [method, data] {
        request.extend_from_slice(field);
        request.resize(padded(request.len()), 0);
    }
    Ok(request)
}

/// The next multiple of four.
const fn padded(length: usize) -> usize {
    length.next_multiple_of(4)
}

/// Reads the beginning of the server's answer to a setup request. When it agrees, that is given back: the client
/// has to see it too. Otherwise its reason is the error.
pub(super) async fn read_head(
    stream: &mut (impl AsyncRead + Unpin),
    big_endian: bool,
) -> Result<[u8; HEAD], DisplayError> {
    let mut head = [0; HEAD];
    stream.read_exact(&mut head).await.map_err(broken_off)?;
    let [answer, reason_length, .., six, seven] = head;
    let words = read_u16([six, seven], big_endian);
    let following = usize::from(words) * 4;
    let reason_length = match answer {
        1 => return Ok(head),
        0 => usize::from(reason_length).min(following),
        // "Authenticate": no method that is used asks for more.
        2 => following,
        _ => return Err(DisplayError::Malformed),
    };
    let mut reason = vec![0; reason_length.min(MAX_REASON)];
    stream.read_exact(&mut reason).await.map_err(broken_off)?;
    let reason = String::from_utf8_lossy(&reason);
    Err(DisplayError::Refused {
        reason: escape(reason.trim_end_matches(['\0', '\n', ' ']), MAX_REASON),
    })
}

fn broken_off(error: std::io::Error) -> DisplayError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        DisplayError::Malformed
    } else {
        DisplayError::Io(error)
    }
}

/// What came of a request.
enum Answer {
    /// The first 32 bytes, and what followed them.
    Reply([u8; 32], Zeroizing<Vec<u8>>),
    /// An error of the X protocol.
    Error,
}

/// A connection of our own.
pub(super) struct Client<S> {
    stream: S,
    /// Of the last request.
    sequence: u16,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Sets up a connection with this cookie or none.
    pub(super) async fn start(mut stream: S, cookie: Option<&[u8]>) -> Result<Self, DisplayError> {
        let request = setup_request(OURS, cookie)?;
        stream.write_all(&request).await.map_err(DisplayError::Io)?;
        stream.flush().await.map_err(DisplayError::Io)?;
        let [_, _, two, three, _, _, six, seven] = read_head(&mut stream, OURS.big_endian).await?;
        if read_u16([two, three], OURS.big_endian) != OURS.major {
            return Err(DisplayError::Malformed);
        }
        // The server's screens and so on, which nobody here needs: 262,140 bytes at most.
        let mut left = usize::from(read_u16([six, seven], OURS.big_endian)) * 4;
        let mut nowhere = [0; 1024];
        while left > 0 {
            let piece = left.min(nowhere.len());
            stream
                .read_exact(&mut nowhere[..piece])
                .await
                .map_err(broken_off)?;
            left -= piece;
        }
        Ok(Self {
            stream,
            sequence: 0,
        })
    }

    /// Asks for an authorization whose clients are untrusted; `None` when the server cannot tell such clients
    /// from others, or does not give one.
    pub(super) async fn untrusted_authorization(
        &mut self,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, DisplayError> {
        let Some(major) = self.security().await? else {
            return Ok(None);
        };
        // The protocol's version is 1.0, whatever X.Org release its document is of.
        let version = [major, SECURITY_QUERY_VERSION];
        match self.ask(version, &[u16s(1, 0)]).await? {
            Answer::Reply(reply, _) if u16_at(&reply, 8) == 1 => {}
            Answer::Reply(..) | Answer::Error => return Ok(None),
        }

        let mut name = [0; METHOD.len().next_multiple_of(4)];
        name[..METHOD.len()].copy_from_slice(METHOD);
        let mut words = vec![
            // The method's length, and no data.
            u16s(u16::try_from(METHOD.len()).unwrap_or(u16::MAX), 0),
            (VALUE_TIMEOUT | VALUE_TRUST_LEVEL).to_ne_bytes(),
        ];
        words.extend_from_slice(name.as_chunks::<4>().0);
        let unused_for = u32::try_from(UNUSED_FOR.as_secs()).unwrap_or(u32::MAX);
        words.push(unused_for.to_ne_bytes());
        words.push(UNTRUSTED.to_ne_bytes());
        let generate = [major, SECURITY_GENERATE_AUTHORIZATION];
        let Answer::Reply(reply, mut cookie) = self.ask(generate, &words).await? else {
            return Ok(None);
        };
        let length = usize::from(u16_at(&reply, 12));
        if !(MIN_COOKIE..=MAX_COOKIE).contains(&length) || length > cookie.len() {
            return Err(DisplayError::Malformed);
        }
        cookie.truncate(length);
        Ok(Some(cookie))
    }

    /// The major opcode of SECURITY; `None` when this client is not shown such an extension. X servers
    /// hide it, as nearly all extensions, from untrusted clients (`SecurityExtension` in `security.c`), so this
    /// says too which kind of client the connection is.
    pub(super) async fn security(&mut self) -> Result<Option<u8>, DisplayError> {
        let [a, b, c, d, e, f, g, h] = *SECURITY;
        let words = [
            u16s(u16::try_from(SECURITY.len()).unwrap_or(u16::MAX), 0),
            [a, b, c, d],
            [e, f, g, h],
        ];
        match self.ask([QUERY_EXTENSION, 0], &words).await? {
            Answer::Reply(reply, _) => Ok((reply[8] != 0).then_some(reply[9])),
            // No server answers this with an error.
            Answer::Error => Err(DisplayError::Malformed),
        }
    }

    /// Sends a request and waits for what comes of it.
    async fn ask(&mut self, opcodes: [u8; 2], words: &[[u8; 4]]) -> Result<Answer, DisplayError> {
        let length = u16::try_from(words.len() + 1).map_err(|_| DisplayError::Malformed)?;
        let [low, high] = length.to_ne_bytes();
        let [major, minor] = opcodes;
        let request = [&[[major, minor, low, high]][..], words].concat().concat();
        self.stream
            .write_all(&request)
            .await
            .map_err(DisplayError::Io)?;
        self.stream.flush().await.map_err(DisplayError::Io)?;
        self.sequence = self.sequence.wrapping_add(1);

        for _ in 0..MAX_EVENTS {
            let mut first = [0; 32];
            self.stream
                .read_exact(&mut first)
                .await
                .map_err(broken_off)?;
            // The highest bit says that another client sent the event.
            let kind = first[0] & 0x7f;
            let mut extra = Zeroizing::new(Vec::new());
            // A reply, and the one event that is longer than 32 bytes (`GenericEvent`).
            if matches!(kind, 1 | 35) {
                let length = u32::from_ne_bytes([first[4], first[5], first[6], first[7]]);
                let length = usize::try_from(length)
                    .ok()
                    .and_then(|length| length.checked_mul(4))
                    .filter(|length| *length <= MAX_EXTRA)
                    .ok_or(DisplayError::Malformed)?;
                extra.resize(length, 0);
                self.stream
                    .read_exact(&mut extra)
                    .await
                    .map_err(broken_off)?;
            }
            if kind > 1 {
                continue;
            }
            if u16_at(&first, 2) != self.sequence {
                return Err(DisplayError::Malformed);
            }
            return Ok(if kind == 1 {
                Answer::Reply(first, extra)
            } else {
                Answer::Error
            });
        }
        Err(DisplayError::Malformed)
    }
}

/// Two numbers of 16 bits in one word, as this computer writes them.
fn u16s(one: u16, other: u16) -> [u8; 4] {
    let ([a, b], [c, d]) = (one.to_ne_bytes(), other.to_ne_bytes());
    [a, b, c, d]
}

/// A number of a reply; `at` is a constant within it.
fn u16_at(reply: &[u8; 32], at: usize) -> u16 {
    u16::from_ne_bytes([reply[at], reply[at + 1]])
}

#[cfg(test)]
mod tests {
    use tokio::io::{DuplexStream, duplex, join, sink};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn the_setup_request_is_written_in_the_programs_order() -> TestResult {
        let cookie = [0xab; 16];
        let big = SetupAs {
            big_endian: true,
            major: 11,
            minor: 0,
        };
        let wanted = [
            b"B\0\0\x0b\0\0\0\x12\0\x10\0\0MIT-MAGIC-COOKIE-1\0\0".as_slice(),
            &cookie,
        ]
        .concat();
        assert_eq!(*setup_request(big, Some(&cookie))?, wanted);
        let little = SetupAs {
            big_endian: false,
            major: 11,
            minor: 3,
        };
        let wanted = [
            b"l\0\x0b\0\x03\0\x12\0\x05\0\0\0MIT-MAGIC-COOKIE-1\0\0".as_slice(),
            b"12345\0\0\0",
        ]
        .concat();
        assert_eq!(*setup_request(little, Some(b"12345"))?, wanted);
        assert_eq!(
            *setup_request(little, None)?,
            b"l\0\x0b\0\x03\0\0\0\0\0\0\0"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_answer_to_a_setup_is_read_in_either_order() -> TestResult {
        for (bytes, big_endian) in [
            (&b"\x01\0\x0b\0\0\0\x02\0and more"[..], false),
            (b"\x01\0\0\x0b\0\0\0\x02and more", true),
        ] {
            let mut stream = bytes;
            assert_eq!(read_head(&mut stream, big_endian).await?, bytes[..8]);
            // Nothing of what follows is taken from the client.
            assert_eq!(stream, b"and more");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_refusal_says_why_and_no_more() {
        let long = [b"\0\xff\0\x0b\0\0\0\x40".as_slice(), &[b'x'; 256]].concat();
        for (bytes, wanted) in [
            (
                &b"\0\x0b\0\x0b\0\0\0\x03No such key\0"[..],
                Some("No such key".to_owned()),
            ),
            (
                b"\0\x04\0\x0b\0\0\0\x01a\x1b[2",
                Some("a\\u{1b}[2".to_owned()),
            ),
            (b"\0\0\0\x0b\0\0\0\0", Some(String::new())),
            (b"\x02\0\0\x0b\0\0\0\x01More", Some("More".to_owned())),
            // It says more than it sends.
            (b"\0\xff\0\x0b\0\0\0\x01More", Some("More".to_owned())),
            (&long, Some("x".repeat(200))),
            (b"\0\x08\0\x0b\0\0\0\x02Mor", None),
            (b"\x03\0\0\x0b\0\0\0\0", None),
            (b"SSH-2.0-", None),
            (b"", None),
        ] {
            let mut stream = bytes;
            match (read_head(&mut stream, true).await, wanted) {
                (Err(DisplayError::Refused { reason }), Some(wanted)) => {
                    assert_eq!(reason, wanted);
                }
                (Err(DisplayError::Malformed), None) => {}
                (other, wanted) => panic!("{other:?} for {wanted:?}"),
            }
        }
    }

    /// What a server sends, read as the answers to our questions.
    async fn told(
        after_setup: &[u8],
    ) -> Result<Result<Option<Zeroizing<Vec<u8>>>, DisplayError>, DisplayError> {
        let setup = [&[1, 0][..], &u16s(11, 0), &u16s(1, 0)[..2], b"junk"].concat();
        let bytes = [setup.as_slice(), after_setup].concat();
        let mut client = Client::start(join(bytes.as_slice(), sink()), None).await?;
        Ok(client.untrusted_authorization().await)
    }

    fn reply(sequence: u16, words: u32, rest: &[u8]) -> Vec<u8> {
        let mut out = vec![1, 0];
        out.extend_from_slice(&sequence.to_ne_bytes());
        out.extend_from_slice(&words.to_ne_bytes());
        out.extend_from_slice(rest);
        out.resize(32, 0);
        out
    }

    fn generated(sequence: u16, length: u16, words: u32, data: &[u8]) -> Vec<u8> {
        let mut rest = vec![9, 9, 9, 9];
        rest.extend_from_slice(&length.to_ne_bytes());
        [reply(sequence, words, &rest), data.to_vec()].concat()
    }

    #[tokio::test]
    async fn an_authorization_is_read_between_other_messages() -> TestResult {
        let present = reply(1, 0, &[1, 140]);
        let version = reply(2, 0, &u16s(1, 0));
        let cookie = [7; 16];
        let mut event = [0; 32];
        event[0] = 34;
        let mut long_event = reply(0, 2, &[]);
        long_event[0] = 35 | 0x80;
        long_event.extend_from_slice(&[5; 8]);
        let whole = [
            &event[..],
            &present,
            &long_event,
            &version,
            &event,
            &generated(3, 16, 4, &cookie),
        ]
        .concat();
        let read = told(&whole).await??.ok_or("no authorization")?;
        assert_eq!(*read, cookie);

        // A cookie whose length is no multiple of four.
        let odd = [&present[..], &version, &generated(3, 17, 5, &[8; 20])].concat();
        let read = told(&odd).await??.ok_or("no authorization")?;
        assert_eq!(*read, [8; 17]);
        Ok(())
    }

    #[tokio::test]
    async fn a_server_that_cannot_or_will_not_gives_none() -> TestResult {
        let present = reply(1, 0, &[1, 140]);
        let version = reply(2, 0, &u16s(1, 0));
        let mut error = reply(3, 0, &[]);
        error[0] = 0;
        for bytes in [
            reply(1, 0, &[0, 0]),
            [&present[..], &reply(2, 0, &u16s(2, 0))].concat(),
            [&present[..], &version, &error].concat(),
        ] {
            assert!(told(&bytes).await??.is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn what_no_server_sends_ends_it() -> TestResult {
        let present = reply(1, 0, &[1, 140]);
        let version = reply(2, 0, &u16s(1, 0));
        let mut event = [0; 32];
        event[0] = 34;
        for last in [
            // Too short, too long, longer than what follows, longer than is read.
            generated(3, 15, 4, &[7; 16]),
            generated(3, 257, 65, &[7; 260]),
            generated(3, 20, 4, &[7; 16]),
            generated(3, 16, 1025, &[7; 4100]),
            generated(3, 16, u32::MAX, &[7; 16]),
            // An answer to another question.
            generated(2, 16, 4, &[7; 16]),
            // Nothing but events, and the end.
            event.repeat(MAX_EVENTS + 1),
            Vec::new(),
            vec![1; 31],
        ] {
            let bytes = [&present[..], &version, &last].concat();
            let result = told(&bytes).await?;
            assert!(
                matches!(result, Err(DisplayError::Malformed)),
                "{:02x?}",
                &last[..last.len().min(16)]
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_setup_of_another_version_is_no_x_server() {
        let other = [&[1, 0][..], &u16s(12, 0), &[0, 0]].concat();
        let result = Client::start(join(other.as_slice(), sink()), None).await;
        assert!(matches!(result, Err(DisplayError::Malformed)));
    }

    /// The very bytes, as `securproto.h` has them.
    #[tokio::test]
    async fn the_requests_are_those_of_the_extension() -> TestResult {
        async fn server(mut stream: DuplexStream) -> std::io::Result<Vec<u8>> {
            let mut setup = [0; 12];
            stream.read_exact(&mut setup).await?;
            let agreed = [&[1, 0][..], &u16s(11, 0), &[0, 0]].concat();
            stream.write_all(&agreed).await?;
            let mut asked = Vec::new();
            for (length, answer) in [
                (16, reply(1, 0, &[1, 140])),
                (8, reply(2, 0, &u16s(1, 0))),
                (40, generated(3, 16, 4, &[7; 16])),
            ] {
                let mut request = vec![0; length];
                stream.read_exact(&mut request).await?;
                asked.extend_from_slice(&request);
                stream.write_all(&answer).await?;
            }
            Ok(asked)
        }

        let (ours, theirs) = duplex(4096);
        let server = tokio::spawn(server(theirs));
        let mut client = Client::start(ours, None).await?;
        assert!(client.untrusted_authorization().await?.is_some());
        let asked = server.await??;
        let words = |major: u8, minor: u8, length: u16| {
            let [low, high] = length.to_ne_bytes();
            [major, minor, low, high]
        };
        let wanted = [
            &words(98, 0, 4)[..],
            &u16s(8, 0),
            b"SECURITY",
            &words(140, 0, 2),
            &u16s(1, 0),
            &words(140, 1, 10),
            &u16s(18, 0),
            &3_u32.to_ne_bytes(),
            b"MIT-MAGIC-COOKIE-1\0\0",
            &60_u32.to_ne_bytes(),
            &1_u32.to_ne_bytes(),
        ]
        .concat();
        assert_eq!(asked, wanted);
        Ok(())
    }
}
