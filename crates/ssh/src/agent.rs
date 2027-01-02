//! The user's SSH agent, lent to the server (docs/SSH.md section 10.5).
//!
//! What the server sends is taken apart here (RFC 9987, and `session-bind@openssh.com` of OpenSSH's
//! `PROTOCOL.agent`), and only three questions of it reach the main process, as plain data: which keys there
//! are, a signature, and the session of a next hop. Everything else, such as adding or removing keys, is
//! answered with a failure and goes nowhere. What may be signed is decided in the main process.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asya_connect_ipc::BoundedBytes;
use asya_connect_ssh_wire::{
    AgentAnswer, AgentAsk, Binding, ChannelKind, ChannelRefused, KeyBlob, NoteCode, SESSION_ID,
    SignatureBlob, SshEvent,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::Out;
use crate::asks::Asks;
use crate::channels::Reply;
use crate::connection::put_string;
use crate::lent::Lent;

/// The most channels to the agent at once, and so the most questions: each asks one thing after the other.
pub(crate) const MAX_CHANNELS: usize = 8;

/// The longest message of a server.
pub(crate) const MAX_MESSAGE: usize = 64 * 1024;

/// What is read at once.
const PIECE: usize = 16 * 1024;

/// How long the rest of a message may take after its beginning.
const MESSAGE: Duration = Duration::from_secs(30);

/// How long the main process may take. The user has 30 s for a question, and five may wait before it.
const ANSWER: Duration = Duration::from_secs(300);

/// The most signatures of a session in [`MINUTE`].
const SIGNATURES: usize = 32;
const MINUTE: Duration = Duration::from_secs(60);

// RFC 9987 section 6.1.
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// What is in front of a message: its length.
const LENGTH: usize = 4;

/// Reads the data types of RFC 4251 section 5 from the front of some bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn number(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.number()?).ok()?;
        self.take(length)
    }

    /// A `string` that is not empty, as no key and no signature is.
    fn blob<const MAX: usize>(&mut self) -> Option<BoundedBytes<MAX>> {
        let bytes = self.string()?;
        (!bytes.is_empty())
            .then(|| BoundedBytes::copy_from(bytes).ok())
            .flatten()
    }

    fn end(self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// The question in a message, without its length in front. `None` for everything that is not passed on:
/// other questions, ones that are not whole or have something left over, and ones that are larger than we
/// pass on.
pub(crate) fn question(message: &[u8]) -> Option<AgentAsk> {
    let (kind, rest) = message.split_first()?;
    let mut rest = Reader(rest);
    let ask = match *kind {
        REQUEST_IDENTITIES => AgentAsk::List,
        SIGN_REQUEST => AgentAsk::Sign {
            key: rest.blob()?,
            data: BoundedBytes::copy_from(rest.string()?).ok()?,
            flags: rest.number()?,
        },
        EXTENSION if rest.string()? == SESSION_BIND => {
            let host_key: KeyBlob = rest.blob()?;
            let session_id: BoundedBytes<64> = rest.blob()?;
            let signature: SignatureBlob = rest.blob()?;
            // RFC 4251 section 5: every value but 0 is true.
            let is_forwarding = rest.take(1)? != [0];
            if !SESSION_ID.contains(&session_id.len()) {
                return None;
            }
            let binding = Binding {
                host_key,
                session_id,
                signature,
            };
            AgentAsk::Bind(binding, is_forwarding)
        }
        _ => return None,
    };
    rest.end()?;
    Some(ask)
}

/// What the server gets for an answer, with its length in front. One that does not belong to the question is
/// a failure.
pub(crate) fn answered(ask: &AgentAsk, answer: &AgentAnswer) -> Vec<u8> {
    let mut message = vec![0; LENGTH];
    match (ask, answer) {
        (AgentAsk::List, AgentAnswer::Keys(keys)) => {
            message.push(IDENTITIES_ANSWER);
            // At most 128.
            let count = u32::try_from(keys.len()).unwrap_or(0);
            message.extend_from_slice(&count.to_be_bytes());
            for line in keys.iter() {
                put_string(&mut message, &line.key);
                put_string(&mut message, line.comment.as_bytes());
            }
        }
        (AgentAsk::Sign { .. }, AgentAnswer::Signature(signature)) => {
            message.push(SIGN_RESPONSE);
            put_string(&mut message, signature);
        }
        (AgentAsk::Bind(..), AgentAnswer::Done) => message.push(SUCCESS),
        _ => message.push(FAILURE),
    }
    // An answer fits one message of the main process, so its length fits here.
    let length = u32::try_from(message.len() - LENGTH).unwrap_or(0);
    if let Some(front) = message.first_chunk_mut::<LENGTH>() {
        *front = length.to_be_bytes();
    }
    message
}

fn failure() -> Vec<u8> {
    vec![0, 0, 0, 1, FAILURE]
}

/// What a server sent and nobody has looked at yet.
#[derive(Default)]
pub(crate) struct Inbox(Vec<u8>);

/// A message of no bytes, or over [`MAX_MESSAGE`]: what follows cannot be told apart from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Broken {
    Empty,
    TooLong,
}

impl Inbox {
    /// How many bytes may still come before something is taken out.
    pub(crate) fn room(&self) -> usize {
        (LENGTH + MAX_MESSAGE).saturating_sub(self.0.len())
    }

    /// Takes what came, at most [`room`](Self::room).
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Whether a message has begun.
    fn has_begun(&self) -> bool {
        !self.0.is_empty()
    }

    /// The next message, without its length; `None` if it is not whole yet.
    pub(crate) fn message(&mut self) -> Result<Option<Vec<u8>>, Broken> {
        let Some((length, rest)) = self.0.split_first_chunk::<LENGTH>() else {
            return Ok(None);
        };
        // What no usize can have is too long as well.
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        if length == 0 {
            return Err(Broken::Empty);
        }
        if length > MAX_MESSAGE {
            return Err(Broken::TooLong);
        }
        let Some(message) = rest.get(..length).map(<[u8]>::to_vec) else {
            return Ok(None);
        };
        self.0.drain(..LENGTH + length);
        Ok(Some(message))
    }
}

/// What all channels of a session share.
#[derive(Default)]
struct Shared {
    /// The numbers of the channels that are open.
    channels: BTreeSet<u16>,
    last: u16,
    /// When the latest signatures were asked for.
    signed: VecDeque<Instant>,
}

impl Shared {
    /// A number that no open channel has, and the last ones had not either.
    fn number(&mut self) -> u16 {
        loop {
            // There are far more numbers than channels.
            self.last = self.last.wrapping_add(1);
            if self.channels.insert(self.last) {
                return self.last;
            }
        }
    }

    /// Whether one more signature may be asked for now.
    fn may_sign(&mut self, now: Instant) -> bool {
        while self
            .signed
            .front()
            .is_some_and(|at| now.duration_since(*at) >= MINUTE)
        {
            self.signed.pop_front();
        }
        let may = self.signed.len() < SIGNATURES;
        if may {
            self.signed.push_back(now);
        }
        may
    }
}

fn locked(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The channels to the user's agent.
pub(crate) struct Agents {
    out: Out,
    lent: Lent,
    asks: Asks<AgentAnswer>,
    shared: Arc<Mutex<Shared>>,
    running: JoinSet<()>,
}

impl Agents {
    pub(crate) fn new(out: Out, lent: Lent, asks: Asks<AgentAnswer>) -> Self {
        Self {
            out,
            lent,
            asks,
            shared: Arc::default(),
            running: JoinSet::new(),
        }
    }

    /// The server wants to speak with the agent.
    ///
    /// # Errors
    ///
    /// What the log is to say of a channel that was refused.
    pub(crate) fn offered(&mut self, reply: Reply) -> Result<(), NoteCode> {
        while self.running.try_join_next().is_some() {}
        let why = if !self.lent.has_agent() {
            ChannelRefused::Prohibited
        } else if self.running.len() >= MAX_CHANNELS {
            ChannelRefused::Shortage
        } else {
            let mut channel = Channel {
                number: locked(&self.shared).number(),
                has_asked: false,
                out: self.out.clone(),
                asks: self.asks.clone(),
                shared: Arc::clone(&self.shared),
            };
            self.running.spawn(async move {
                if let Ok(mut stream) = reply.accept().await {
                    channel.serve(&mut stream).await;
                }
                channel.close().await;
            });
            return Ok(());
        };
        reply.reject(why);
        Err(NoteCode::ChannelRefusedByUs(ChannelKind::Agent))
    }
}

/// One channel.
struct Channel {
    number: u16,
    /// The main process knows of it.
    has_asked: bool,
    out: Out,
    asks: Asks<AgentAnswer>,
    shared: Arc<Mutex<Shared>>,
}

/// The server is gone, or is to be.
struct Over;

/// Reads once into `inbox`.
async fn fill(
    stream: &mut (impl AsyncRead + Unpin),
    piece: &mut [u8],
    inbox: &mut Inbox,
) -> Result<(), Over> {
    let room = inbox.room().min(piece.len());
    let piece = piece.get_mut(..room).ok_or(Over)?;
    match stream.read(piece).await {
        Ok(read @ 1..) => {
            inbox.push(piece.get(..read).unwrap_or_default());
            Ok(())
        }
        Ok(0) | Err(_) => Err(Over),
    }
}

impl Channel {
    /// Answers one message after the other, until the server closes the channel or breaks the rules.
    async fn serve(&mut self, stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
        let mut inbox = Inbox::default();
        let mut piece = vec![0; PIECE];
        loop {
            let Ok(message) = self.next(stream, &mut piece, &mut inbox).await else {
                return;
            };
            let Ok(answer) = self.answer(&message, stream, &mut piece, &mut inbox).await else {
                return;
            };
            if stream.write_all(&answer).await.is_err() {
                return;
            }
        }
    }

    async fn next(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        piece: &mut [u8],
        inbox: &mut Inbox,
    ) -> Result<Vec<u8>, Over> {
        loop {
            match inbox.message() {
                Ok(Some(message)) => return Ok(message),
                Ok(None) => {}
                Err(Broken::Empty) => return Err(Over),
                Err(Broken::TooLong) => {
                    let code = NoteCode::MessageTooLong;
                    let _ = self.out.send(SshEvent::Note { code }).await;
                    return Err(Over);
                }
            }
            if inbox.has_begun() {
                timeout(MESSAGE, fill(stream, piece, inbox))
                    .await
                    .unwrap_or(Err(Over))?;
            } else {
                // The server may say nothing for as long as it likes.
                fill(stream, piece, inbox).await?;
            }
        }
    }

    /// The answer to one message. Meanwhile it is seen when the server goes, so that the user is not asked
    /// for nobody.
    async fn answer(
        &mut self,
        message: &[u8],
        stream: &mut (impl AsyncRead + Unpin),
        piece: &mut [u8],
        inbox: &mut Inbox,
    ) -> Result<Vec<u8>, Over> {
        let Some(ask) = question(message) else {
            return Ok(failure());
        };
        if matches!(ask, AgentAsk::Sign { .. }) && !locked(&self.shared).may_sign(Instant::now()) {
            return Ok(failure());
        }
        // None: channels that are closed by now have asked, and the answers are still to come.
        let Some((request, answer)) = self.asks.open() else {
            return Ok(failure());
        };
        self.has_asked = true;
        let asked = SshEvent::AgentAsked {
            request,
            channel: self.number,
            ask: ask.clone(),
        };
        self.out.send(asked).await.map_err(|_| Over)?;
        let answer = wait(answer, stream, piece, inbox).await?;
        Ok(answer.map_or_else(failure, |answer| answered(&ask, &answer)))
    }

    /// Tells the main process that this channel is over, which drops what it was asked.
    async fn close(self) {
        locked(&self.shared).channels.remove(&self.number);
        if self.has_asked {
            let closed = SshEvent::AgentAsked {
                request: self.asks.number(),
                channel: self.number,
                ask: AgentAsk::Closed,
            };
            let _ = self.out.send(closed).await;
        }
    }
}

/// Waits for the main process, and hears the server meanwhile. `None` if there was no answer.
async fn wait(
    mut answer: oneshot::Receiver<AgentAnswer>,
    stream: &mut (impl AsyncRead + Unpin),
    piece: &mut [u8],
    inbox: &mut Inbox,
) -> Result<Option<AgentAnswer>, Over> {
    let waiting = async {
        loop {
            let has_room = inbox.room() > 0;
            tokio::select! {
                biased;
                answer = &mut answer => return Ok(answer.ok()),
                // What it asks next waits for its turn. With no room left it is not read.
                filled = fill(stream, piece, inbox), if has_room => filled?,
            }
        }
    };
    timeout(ANSWER, waiting).await.unwrap_or(Ok(None))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use asya_connect_ipc::BoundedVec;
    use asya_connect_ssh_wire::{AgentKeyLine, Plain};
    use proptest::prelude::*;

    use super::*;

    fn message(kind: u8, strings: &[&[u8]], end: &[u8]) -> Vec<u8> {
        let mut message = vec![kind];
        for string in strings {
            put_string(&mut message, string);
        }
        message.extend_from_slice(end);
        message
    }

    #[test]
    fn three_questions_are_understood() {
        assert_eq!(question(&[REQUEST_IDENTITIES]), Some(AgentAsk::List));
        let sign = message(SIGN_REQUEST, &[b"key", b"data"], &[0, 0, 0, 4]);
        assert_eq!(
            question(&sign),
            Some(AgentAsk::Sign {
                key: KeyBlob::copy_from(b"key").unwrap(),
                data: BoundedBytes::copy_from(b"data").unwrap(),
                flags: 4,
            })
        );
        let bind = message(
            EXTENSION,
            &[SESSION_BIND, b"host key", &[7; 32], b"signature"],
            &[1],
        );
        let binding = Binding {
            host_key: KeyBlob::copy_from(b"host key").unwrap(),
            session_id: BoundedBytes::copy_from(&[7; 32]).unwrap(),
            signature: SignatureBlob::copy_from(b"signature").unwrap(),
        };
        assert_eq!(question(&bind), Some(AgentAsk::Bind(binding, true)));
    }

    #[test]
    fn everything_else_goes_nowhere() {
        let key = [1_u8; 32 * 1024 + 1];
        let data = [1_u8; 24 * 1024 + 1];
        for asked in [
            Vec::new(),
            // Something left over, and something missing.
            vec![REQUEST_IDENTITIES, 0],
            message(SIGN_REQUEST, &[b"key", b"data"], &[0, 0, 0]),
            message(SIGN_REQUEST, &[b"key", b"data"], &[0; 5]),
            // No key at all, and ones that are too large.
            message(SIGN_REQUEST, &[b"", b"data"], &[0; 4]),
            message(SIGN_REQUEST, &[&key, b"data"], &[0; 4]),
            message(SIGN_REQUEST, &[b"key", &data], &[0; 4]),
            // A length that is a lie.
            vec![SIGN_REQUEST, 0xFF, 0xFF, 0xFF, 0xFF, 1],
            // Sessions that no SSH has, and a signature that is none.
            message(EXTENSION, &[SESSION_BIND, b"key", &[7; 19], b"s"], &[1]),
            message(EXTENSION, &[SESSION_BIND, b"key", &[7; 65], b"s"], &[1]),
            message(EXTENSION, &[SESSION_BIND, b"key", &[7; 32], b""], &[1]),
            message(EXTENSION, &[b"restrict-destination-v00@openssh.com"], &[]),
            message(EXTENSION, &[b"query"], &[]),
            // Keys of version 1, adding, removing, locking, unlocking, security keys.
            vec![1],
            vec![9],
            message(17, &[b"ssh-ed25519", b"a", b"b", b"c"], &[]),
            message(18, &[b"key"], &[]),
            vec![19],
            message(20, &[b"/usr/lib/made-up.so", b"1234"], &[]),
            message(22, &[b"hunter2"], &[]),
            message(23, &[b"hunter2"], &[]),
            message(25, &[b"ssh-ed25519"], &[]),
        ] {
            assert_eq!(question(&asked), None, "{:?}", asked.first());
        }
    }

    #[test]
    fn answers_are_the_agents_and_belong_to_their_question() {
        let list = AgentAsk::List;
        let sign = question(&message(SIGN_REQUEST, &[b"key", b"data"], &[0; 4])).unwrap();
        let keys = AgentAnswer::Keys(
            BoundedVec::new(vec![AgentKeyLine {
                key: KeyBlob::copy_from(b"key").unwrap(),
                comment: Plain::new("mine"),
            }])
            .unwrap(),
        );
        assert_eq!(
            answered(&list, &keys),
            b"\0\0\0\x14\x0c\0\0\0\x01\0\0\0\x03key\0\0\0\x04mine"
        );
        let signature = AgentAnswer::Signature(SignatureBlob::copy_from(b"sig").unwrap());
        assert_eq!(answered(&sign, &signature), b"\0\0\0\x08\x0e\0\0\0\x03sig");
        for (ask, answer) in [
            (&list, &signature),
            (&sign, &keys),
            (&list, &AgentAnswer::Done),
            (&sign, &AgentAnswer::Failed),
        ] {
            assert_eq!(answered(ask, answer), failure());
        }
    }

    #[test]
    fn a_message_has_its_bounds() {
        let mut inbox = Inbox::default();
        inbox.push(&[0, 1, 0, 1]);
        assert_eq!(inbox.message(), Err(Broken::TooLong));
        let mut inbox = Inbox::default();
        inbox.push(&[0, 0, 0, 0]);
        assert_eq!(inbox.message(), Err(Broken::Empty));
        // The largest one just fits.
        let mut inbox = Inbox::default();
        inbox.push(&[0, 1, 0, 0]);
        assert_eq!(inbox.room(), MAX_MESSAGE);
        inbox.push(&vec![9; MAX_MESSAGE]);
        assert_eq!(inbox.room(), 0);
        assert_eq!(inbox.message().unwrap().unwrap().len(), MAX_MESSAGE);
        assert!(!inbox.has_begun());
    }

    #[tokio::test(start_paused = true)]
    async fn signatures_are_counted_by_the_minute() {
        let mut shared = Shared::default();
        let start = Instant::now();
        for _ in 0..SIGNATURES {
            assert!(shared.may_sign(start));
        }
        assert!(!shared.may_sign(start + MINUTE - Duration::from_millis(1)));
        assert!(shared.may_sign(start + MINUTE));
    }

    #[test]
    fn numbers_of_open_channels_are_not_given_again() {
        let mut shared = Shared {
            last: u16::MAX - 1,
            ..Shared::default()
        };
        shared.channels.insert(0);
        assert_eq!(shared.number(), u16::MAX);
        assert_eq!(shared.number(), 1);
    }

    proptest! {
        /// Messages come out as they went in, in whatever pieces.
        #[test]
        fn messages_come_out_whole(
            messages in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..50), 0..10),
            step in 1_usize..70,
        ) {
            let mut bytes = Vec::new();
            for message in &messages {
                put_string(&mut bytes, message);
            }
            let mut inbox = Inbox::default();
            let mut came = Vec::new();
            for piece in bytes.chunks(step) {
                inbox.push(piece);
                while let Some(message) = inbox.message().unwrap() {
                    came.push(message);
                }
            }
            prop_assert_eq!(came, messages);
        }

        #[test]
        fn no_message_does_harm(message: Vec<u8>) {
            if let Some(ask) = question(&message) {
                let event = SshEvent::AgentAsked { request: 1, channel: 1, ask };
                prop_assert!(event.encode().is_ok());
            }
        }
    }
}
