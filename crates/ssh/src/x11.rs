//! Programs on the server that open windows here (RFC 4254 section 6.3, docs/SSH.md section 10.6).
//!
//! The server was given a cookie that we made up. Each connection begins with it, and one that does not is
//! closed: not a byte of it goes on, and the main process never hears of it. Of the others the beginning is
//! cut off, as the main process writes its own with the cookie that the X server knows. So that one is
//! never here.

use std::sync::Arc;
use std::time::Duration;

use asya_connect_ssh_wire::{ChannelKind, ChannelRefused, NoteCode, SshEvent, Wanted};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, copy_bidirectional_with_sizes};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::Out;
use crate::asks::Asks;
use crate::channels::{Pumped, Reply};
use crate::lent::Lent;

/// The name of the one way to sign in that is used.
pub(crate) const METHOD: &str = "MIT-MAGIC-COOKIE-1";

/// The most connections at once.
const MAX_CONNECTIONS: usize = 32;

/// The most questions for the X server that are open. Others wait for their turn.
pub(crate) const MAX_ASKS: usize = 16;

/// How long a program may take for its beginning.
const BEGINNING: Duration = Duration::from_secs(10);

/// How long the main process may take. It gives the X server 15 s.
const ANSWER: Duration = Duration::from_secs(30);

/// What is copied at once, each way.
const PIECE: usize = 32 * 1024;

/// How long the beginning is without its two fields.
pub(crate) const HEAD: usize = 12;

/// The longest that each of the two may be.
const MAX_FIELD: usize = 64;

/// The first bytes of a connection (X protocol, "Connection Setup").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) big_endian: bool,
    pub(crate) major: u16,
    pub(crate) minor: u16,
    /// How long the name of the way to sign in is, and the cookie.
    name: usize,
    cookie: usize,
}

fn padded(length: usize) -> usize {
    length.next_multiple_of(4)
}

impl Head {
    /// `None` if it is no X11, or wants fields that are longer than any of ours.
    pub(crate) fn read(head: [u8; HEAD]) -> Option<Self> {
        let [
            order,
            _,
            major0,
            major1,
            minor0,
            minor1,
            name0,
            name1,
            cookie0,
            cookie1,
            _,
            _,
        ] = head;
        let big_endian = match order {
            b'B' => true,
            b'l' => false,
            _ => return None,
        };
        let number = |bytes: [u8; 2]| {
            if big_endian {
                u16::from_be_bytes(bytes)
            } else {
                u16::from_le_bytes(bytes)
            }
        };
        let head = Self {
            big_endian,
            major: number([major0, major1]),
            minor: number([minor0, minor1]),
            name: usize::from(number([name0, name1])),
            cookie: usize::from(number([cookie0, cookie1])),
        };
        (head.name <= MAX_FIELD && head.cookie <= MAX_FIELD).then_some(head)
    }

    /// How many bytes follow that belong to the beginning.
    pub(crate) fn rest(&self) -> usize {
        padded(self.name) + padded(self.cookie)
    }

    /// The cookie in those bytes, if it is one of the way that is used.
    pub(crate) fn cookie<'a>(&self, rest: &'a [u8]) -> Option<&'a [u8]> {
        let name = rest.get(..self.name)?;
        let cookie = rest.get(padded(self.name)..)?.get(..self.cookie)?;
        (name == METHOD.as_bytes()).then_some(cookie)
    }
}

/// Reads the beginning of a connection, and nothing after it. `None` if it is not to go on.
async fn begin<S: AsyncRead + Unpin>(channel: &mut S, lent: &Lent) -> Option<Head> {
    let mut head = [0; HEAD];
    channel.read_exact(&mut head).await.ok()?;
    let head = Head::read(head)?;
    let mut rest = [0; 2 * MAX_FIELD];
    let rest = rest.get_mut(..head.rest())?;
    channel.read_exact(rest).await.ok()?;
    lent.is_cookie(head.cookie(rest)?).then_some(head)
}

/// The connections to the X server of this computer.
pub(crate) struct Displays<S> {
    out: Out,
    lent: Lent,
    /// Streams to the X server.
    asks: Asks<Option<S>>,
    turns: Arc<Semaphore>,
    running: JoinSet<()>,
}

impl<S> Displays<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub(crate) fn new(out: Out, lent: Lent, asks: Asks<Option<S>>) -> Self {
        Self {
            out,
            lent,
            asks,
            turns: Arc::new(Semaphore::new(MAX_ASKS)),
            running: JoinSet::new(),
        }
    }

    /// A program on the server connects.
    ///
    /// # Errors
    ///
    /// What the log is to say of a channel that was refused.
    pub(crate) fn offered(&mut self, reply: Reply) -> Result<(), NoteCode> {
        while self.running.try_join_next().is_some() {}
        let why = if !self.lent.has_display() {
            ChannelRefused::Prohibited
        } else if self.running.len() >= MAX_CONNECTIONS {
            ChannelRefused::Shortage
        } else {
            let (out, lent, asks) = (self.out.clone(), self.lent.clone(), self.asks.clone());
            let turns = Arc::clone(&self.turns);
            self.running.spawn(async move {
                // Accepted at once: the program says nothing before.
                if let Ok(channel) = reply.accept().await {
                    connection(channel, &lent, &asks, &turns, &out).await;
                }
            });
            return Ok(());
        };
        reply.reject(why);
        Err(NoteCode::ChannelRefusedByUs(ChannelKind::X11))
    }
}

/// One program. Whenever this returns, its channel closes.
async fn connection<S>(
    mut channel: Pumped,
    lent: &Lent,
    asks: &Asks<Option<S>>,
    turns: &Semaphore,
    out: &Out,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(Some(head)) = timeout(BEGINNING, begin(&mut channel, lent)).await else {
        return;
    };
    let given = {
        let Ok(_turn) = turns.acquire().await else {
            return;
        };
        let Some((request, given)) = asks.open() else {
            // Questions of programs that went away are still to be answered.
            return;
        };
        let what = Wanted::Display {
            big_endian: head.big_endian,
            major: head.major,
            minor: head.minor,
        };
        if out.send(SshEvent::Wants { request, what }).await.is_err() {
            return;
        }
        timeout(ANSWER, given).await
    };
    let Ok(Ok(Some(mut display))) = given else {
        return;
    };
    let over = channel.over();
    tokio::select! {
        _ = copy_bidirectional_with_sizes(&mut channel, &mut display, PIECE, PIECE) => {}
        () = over.past() => {}
    }
}

/// The cookie as `x11-req` has it.
pub(crate) fn hex(cookie: &[u8]) -> String {
    cookie.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A beginning with this cookie, for tests.
#[cfg(test)]
pub(crate) fn beginning(big_endian: bool, name: &[u8], cookie: &[u8]) -> Vec<u8> {
    let number = |value: usize| {
        let value = u16::try_from(value).unwrap_or(u16::MAX);
        if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let mut bytes = vec![if big_endian { b'B' } else { b'l' }, 0];
    for value in [11, 0, name.len(), cookie.len(), 0] {
        bytes.extend(number(value));
    }
    for field in [name, cookie] {
        bytes.extend_from_slice(field);
        bytes.resize(padded(bytes.len()), 0);
    }
    bytes
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const COOKIE: [u8; 16] = *b"made up just now";

    async fn begins(mut bytes: &[u8]) -> (Option<Head>, usize) {
        let lent = Lent::default();
        let _loan = lent.lend_display(COOKIE);
        let head = begin(&mut bytes, &lent).await;
        (head, bytes.len())
    }

    #[tokio::test]
    async fn a_program_with_our_cookie_goes_on_in_both_orders() {
        for big_endian in [true, false] {
            let mut bytes = beginning(big_endian, METHOD.as_bytes(), &COOKIE);
            assert_eq!(bytes.len(), HEAD + 20 + 16);
            bytes.extend_from_slice(b"what follows");
            let (head, left) = begins(&bytes).await;
            let head = head.unwrap();
            assert_eq!(
                (head.big_endian, head.major, head.minor),
                (big_endian, 11, 0)
            );
            // Only the beginning was taken.
            assert_eq!(left, b"what follows".len());
        }
    }

    #[tokio::test]
    async fn every_other_program_does_not() {
        let method = METHOD.as_bytes();
        let mut other = COOKIE;
        other[15] ^= 1;
        let mut order = beginning(false, method, &COOKIE);
        order[0] = b'x';
        for bytes in [
            beginning(false, method, &other),
            beginning(false, method, &COOKIE[..15]),
            beginning(false, method, b""),
            beginning(false, b"", b""),
            beginning(false, b"XDM-AUTHORIZATION-1", &COOKIE),
            beginning(false, method, &[0; 65]),
            beginning(false, &[b'M'; 65], &COOKIE),
            beginning(false, method, &COOKIE)[..40].to_vec(),
            order,
            Vec::new(),
        ] {
            assert_eq!(begins(&bytes).await.0, None, "{bytes:?}");
        }
    }

    #[test]
    fn the_cookie_is_written_in_hex() {
        assert_eq!(hex(&[0, 0x0a, 0xff]), "000aff");
    }

    proptest! {
        #[test]
        fn a_beginning_is_never_long(head: [u8; HEAD], rest: Vec<u8>) {
            if let Some(head) = Head::read(head) {
                prop_assert!(head.rest() <= 2 * MAX_FIELD);
                if let Some(cookie) = head.cookie(&rest) {
                    prop_assert!(cookie.len() <= MAX_FIELD);
                }
            }
        }
    }
}
