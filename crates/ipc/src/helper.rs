//! Typed channels to the main process's long-lived helpers (ARCHITECTURE section 2.3), such as
//! the portal helper: the same packets, bounds and handshake as a session worker's channel, for a
//! message pair the helper's crate defines.
//!
//! A helper's protocol is two message types, one per direction, that implement
//! [`HelperMessage`]: `serde` types whose every variable-length field is bounded while it is
//! decoded ([`crate::BoundedString`], [`crate::BoundedVec`], or a type of the helper's crate
//! that checks itself the same way). This module adds what every such channel needs:
//!
//! - **the handshake**, frozen like a session worker's: the main process sends a hello packet
//!   holding `0` and its protocol version (two `postcard` varints); the helper answers with
//!   `0` and its own version, also when they differ, and each side refuses a different version
//!   with [`Error::VersionMismatch`]. Anything appended to a hello by a later version is
//!   ignored, so two builds always report a mismatch, never a decoding error. The hello is not a
//!   message: messages start after it;
//! - **handles counted by type, and only to the helper**: each message to the helper states how
//!   many handles travel with it ([`HelperMessage::handle_count`], none unless the protocol says
//!   otherwise); a packet that brings any other number is refused ([`Error::HandleCount`]) and its
//!   handles are closed. Most protocols carry none and use `send` and `recv`; the vault-client
//!   helper's ([`crate::vault`]) uses [`AsyncHelperClient::send_with_handles`] and
//!   `recv_with_handles`, which hands them over owned, to be checked by the receiver for what its
//!   message says they are. A helper sends none: the channel itself refuses them;
//! - **one message per packet**, decoded whole ([`Error::TrailingBytes`] otherwise), at most
//!   [`crate::MAX_PACKET_BYTES`];
//! - on the main side, **sends that never wait** ([`Error::PeerBacklogged`] when the helper is
//!   not reading) and a deadline on the handshake: the main process never waits on a helper.
//!
//! What the messages mean, and their order, is the business of whoever defines them; it treats every
//! message from a helper as it treats a worker's: as written by someone else. For the vault-client
//! helper this crate does it, with [`crate::vault::AsyncVaultClient`].
//!
//! As with a session worker's endpoints, any error ends the channel's use, and a receive is kept
//! waiting: on macOS and Windows it also writes what a send could not write at once. A helper's
//! last message goes with [`AsyncHelperEndpoint::send_last`].

use std::marker::PhantomData;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::channel::{AsyncChannel, Channel, LastWords, Packet};
use crate::endpoint::{LAST_MESSAGE_LIMIT, SEND_LIMIT, check_count};
use crate::error::{CodecError, Error};
use crate::handle::{BorrowedRaw, OwnedRaw};
use crate::message::hello_version;

/// A message type of a helper's protocol: one direction's `enum`.
pub trait HelperMessage: Serialize + DeserializeOwned {
    /// The variant's name, for errors and logs (never its contents).
    fn name(&self) -> &'static str;

    /// How many handles travel with this message: none unless the protocol's message says so, and
    /// never any from a helper. A packet with any other number is refused and its handles closed.
    fn handle_count(&self) -> usize {
        0
    }

    /// Encodes the message into one packet's bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Encode`], or [`Error::PacketSize`] when it does not fit in one packet.
    fn encode(&self) -> Result<Vec<u8>, Error> {
        crate::message::encode(self)
    }

    /// Decodes one packet's bytes; the whole packet must be exactly one message.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`] or [`Error::TrailingBytes`].
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        crate::message::decode(bytes)
    }
}

/// The hello packet: `0`, then the version.
fn hello(version: u32) -> Result<Vec<u8>, Error> {
    postcard::to_allocvec(&(0_u32, version)).map_err(|e| Error::Encode(CodecError(e)))
}

/// Checks a hello packet against `ours`.
fn check_hello(packet: &Packet, ours: u32, expected: &'static str) -> Result<(), Error> {
    check_count(expected, 0, &packet.handles)?;
    match hello_version(&packet.bytes) {
        Some(theirs) if theirs == ours => Ok(()),
        Some(theirs) => Err(Error::VersionMismatch { ours, theirs }),
        None => Err(Error::Unexpected {
            expected,
            actual: "a malformed packet",
        }),
    }
}

/// Decodes a received packet as one message with exactly the handles its type states.
fn message_with_handles<M: HelperMessage>(packet: Packet) -> Result<(M, Vec<OwnedRaw>), Error> {
    let message = M::decode(&packet.bytes)?;
    check_count(message.name(), message.handle_count(), &packet.handles)?;
    Ok((message, packet.handles))
}

/// Decodes a received packet as one message that carries no handle: a message whose type states
/// handles is refused here too ([`Error::HandleCount`] with `expected` 0), its handles closed,
/// since this receiver would drop them unchecked.
fn message<M: HelperMessage>(packet: Packet) -> Result<M, Error> {
    let (message, handles) = message_with_handles::<M>(packet)?;
    check_count(message.name(), 0, &handles)?;
    Ok(message)
}

/// Encodes a message that travels with `handles`, after counting them.
fn outgoing<M: HelperMessage>(message: &M, handles: &[OwnedRaw]) -> Result<Vec<u8>, Error> {
    check_count(message.name(), message.handle_count(), handles)?;
    message.encode()
}

/// The main process's end of a helper's channel: sends `Out`, receives `In`.
///
/// Sending never waits; receiving is async and cancel safe. Both take `&self`, so one task may
/// receive while others send (share it behind an `Arc`).
#[derive(Debug)]
pub struct AsyncHelperClient<Out, In> {
    channel: AsyncChannel,
    _messages: PhantomData<fn(Out) -> In>,
}

impl<Out: HelperMessage, In: HelperMessage> AsyncHelperClient<Out, In> {
    /// Does the main process's side of the handshake on `channel` with protocol `version`:
    /// sends the hello and waits at most `deadline` for the helper's ([`Error::Timeout`]).
    ///
    /// # Errors
    ///
    /// [`Error::NoRuntime`] outside a Tokio runtime; [`Error::VersionMismatch`] for another
    /// build's helper; [`Error::Closed`] if it ended; the channel's errors.
    pub async fn handshake(
        channel: Channel,
        version: u32,
        deadline: Duration,
    ) -> Result<Self, Error> {
        let channel = channel.into_async()?;
        channel.try_send(&hello(version)?, Vec::new())?;
        let answer = tokio::time::timeout(deadline, channel.recv())
            .await
            .map_err(|_| Error::Timeout)??;
        check_hello(&answer, version, "the helper's hello")?;
        Ok(Self {
            channel,
            _messages: PhantomData,
        })
    }

    /// Sends a message without waiting: [`Error::PeerBacklogged`] if the helper is not reading.
    ///
    /// # Errors
    ///
    /// [`Error::PeerBacklogged`], [`Error::Closed`], or the message does not encode;
    /// [`Error::HandleCount`] for a message that carries handles (use
    /// [`send_with_handles`](Self::send_with_handles)).
    pub fn send(&self, message: &Out) -> Result<(), Error> {
        self.send_with_handles(message, Vec::new())
    }

    /// Sends a message with its handles, without waiting. They belong to the helper then; if this
    /// fails they are closed.
    ///
    /// # Errors
    ///
    /// [`Error::HandleCount`] when `handles` are not as many as the message states; as
    /// [`send`](Self::send) otherwise.
    pub fn send_with_handles(&self, message: &Out, handles: Vec<OwnedRaw>) -> Result<(), Error> {
        self.channel
            .try_send(&outgoing(message, &handles)?, handles)
    }

    /// Receives the next message. Cancel safe: a dropped call has taken nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once the helper ended and everything it sent was received; any other
    /// error is a helper that broke the protocol, a packet with a handle included.
    pub async fn recv(&self) -> Result<In, Error> {
        message(self.channel.recv().await?)
    }
}

/// A helper's end of its channel, waiting: for its start, before it confines itself and starts
/// a runtime. Receives `In`, sends `Out`.
#[derive(Debug)]
pub struct HelperEndpoint<In, Out> {
    channel: Channel,
    _messages: PhantomData<fn(Out) -> In>,
}

impl<In: HelperMessage, Out: HelperMessage> HelperEndpoint<In, Out> {
    /// Does the helper's side of the handshake with protocol `version`: waits for the main
    /// process's hello and answers with its own version, also when they differ.
    ///
    /// # Errors
    ///
    /// [`Error::VersionMismatch`] (after answering), [`Error::Closed`], the channel's errors.
    pub fn handshake(channel: Channel, version: u32) -> Result<Self, Error> {
        let packet = channel.recv(None)?;
        let theirs = check_hello(&packet, version, "the main process's hello");
        if !matches!(
            theirs,
            Err(Error::Unexpected { .. } | Error::HandleCount { .. })
        ) {
            channel.send(&hello(version)?, Vec::new(), Instant::now() + SEND_LIMIT)?;
        }
        theirs?;
        Ok(Self {
            channel,
            _messages: PhantomData,
        })
    }

    /// As [`Channel::last_words`]. For after the lock, which leaves nothing open but the channel itself.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the system refuses a second handle of this end.
    pub fn last_words(&self) -> Result<LastWords, Error> {
        self.channel.last_words()
    }

    /// Sends a message, waiting while the main process does not read.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`]; [`Error::Timeout`] after half a minute; the message does not encode;
    /// [`Error::HandleCount`] for a message that carries handles, which no helper sends.
    pub fn send(&self, message: &Out) -> Result<(), Error> {
        self.channel.send(
            &outgoing(message, &[])?,
            Vec::new(),
            Instant::now() + SEND_LIMIT,
        )
    }

    /// Receives the next message, waiting for it.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once the main process closed its end; a malformed message, or one with
    /// handles.
    pub fn recv(&self) -> Result<In, Error> {
        message(self.channel.recv(None)?)
    }

    /// Receives the next message with exactly the handles its type states, owned and not yet
    /// checked.
    ///
    /// # Errors
    ///
    /// As [`recv`](Self::recv); [`Error::HandleCount`] for another number of handles.
    pub fn recv_with_handles(&self) -> Result<(In, Vec<OwnedRaw>), Error> {
        message_with_handles(self.channel.recv(None)?)
    }

    /// The channel's handle: what the helper's lock must leave open.
    pub fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.channel.raw_handle()
    }

    /// Turns this end into an async one; inside a Tokio runtime with I/O.
    ///
    /// # Errors
    ///
    /// [`Error::NoRuntime`] outside a runtime.
    pub fn into_async(self) -> Result<AsyncHelperEndpoint<In, Out>, Error> {
        Ok(AsyncHelperEndpoint {
            channel: self.channel.into_async()?,
            _messages: PhantomData,
        })
    }
}

/// A helper's end of its channel, async. Everything takes `&self`.
#[derive(Debug)]
pub struct AsyncHelperEndpoint<In, Out> {
    channel: AsyncChannel,
    _messages: PhantomData<fn(Out) -> In>,
}

impl<In: HelperMessage, Out: HelperMessage> AsyncHelperEndpoint<In, Out> {
    /// Sends a message, waiting while the main process does not read. Cancel safe: a dropped call
    /// has sent nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`], or the message does not encode; [`Error::HandleCount`] for a message
    /// that carries handles, which no helper sends.
    pub async fn send(&self, message: &Out) -> Result<(), Error> {
        self.channel.send(&outgoing(message, &[])?).await
    }

    /// Sends the last message: when this returns, it and everything before it reach the main
    /// process although the helper exits. On Windows this holds the thread, for a few seconds at
    /// most.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send); [`Error::Timeout`] when the main process does not read.
    pub async fn send_last(&self, message: &Out) -> Result<(), Error> {
        let by = Instant::now() + LAST_MESSAGE_LIMIT;
        self.channel.send_last(&outgoing(message, &[])?, by).await
    }

    /// Receives the next message. Cancel safe.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once the main process closed its end; a malformed message, or one with
    /// handles.
    pub async fn recv(&self) -> Result<In, Error> {
        message(self.channel.recv().await?)
    }

    /// Receives the next message with exactly the handles its type states, owned and not yet
    /// checked. Cancel safe.
    ///
    /// # Errors
    ///
    /// As [`recv`](Self::recv); [`Error::HandleCount`] for another number of handles.
    pub async fn recv_with_handles(&self) -> Result<(In, Vec<OwnedRaw>), Error> {
        message_with_handles(self.channel.recv().await?)
    }

    /// The channel's handle.
    pub fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.channel.raw_handle()
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::BoundedString;
    use crate::channel::{joined, soon};
    use crate::memory::SecretPages;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    enum Up {
        Text(BoundedString<8>),
        Stop,
        /// Carries two handles.
        Carry,
    }

    impl HelperMessage for Up {
        fn name(&self) -> &'static str {
            match self {
                Self::Text(_) => "Text",
                Self::Stop => "Stop",
                Self::Carry => "Carry",
            }
        }

        fn handle_count(&self) -> usize {
            match self {
                Self::Carry => 2,
                Self::Text(_) | Self::Stop => 0,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    enum Down {
        Echo(BoundedString<8>),
    }

    impl HelperMessage for Down {
        fn name(&self) -> &'static str {
            "Echo"
        }
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }

    #[test]
    fn messages_cross_after_the_handshake() -> TestResult {
        let (main, helper) = joined()?;
        let thread = std::thread::spawn(move || -> Result<(), Error> {
            let endpoint = HelperEndpoint::<Up, Down>::handshake(helper, 7)?;
            while let Up::Text(text) = endpoint.recv()? {
                endpoint.send(&Down::Echo(text))?;
            }
            Ok(())
        });
        runtime()?.block_on(async {
            let client =
                AsyncHelperClient::<Up, Down>::handshake(main, 7, Duration::from_secs(5)).await?;
            client.send(&Up::Text(BoundedString::new("hi")?))?;
            assert_eq!(client.recv().await?, Down::Echo(BoundedString::new("hi")?));
            client.send(&Up::Stop)?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })?;
        thread.join().map_err(|_| "the helper thread panicked")??;
        Ok(())
    }

    #[test]
    fn both_sides_refuse_another_version() -> TestResult {
        let (main, helper) = joined()?;
        let thread = std::thread::spawn(move || HelperEndpoint::<Up, Down>::handshake(helper, 2));
        let result = runtime()?.block_on(AsyncHelperClient::<Up, Down>::handshake(
            main,
            1,
            Duration::from_secs(5),
        ));
        assert!(matches!(
            result,
            Err(Error::VersionMismatch { ours: 1, theirs: 2 })
        ));
        let helper = thread.join().map_err(|_| "the helper thread panicked")?;
        assert!(matches!(
            helper,
            Err(Error::VersionMismatch { ours: 2, theirs: 1 })
        ));
        Ok(())
    }

    #[test]
    fn a_silent_helper_times_out() -> TestResult {
        let (main, _helper) = joined()?;
        let result = runtime()?.block_on(AsyncHelperClient::<Up, Down>::handshake(
            main,
            1,
            Duration::from_millis(50),
        ));
        assert!(matches!(result, Err(Error::Timeout)));
        Ok(())
    }

    fn stray() -> std::io::Result<OwnedRaw> {
        SecretPages::create(1)?.for_worker()
    }

    fn strays(count: usize) -> std::io::Result<Vec<OwnedRaw>> {
        (0..count).map(|_| stray()).collect()
    }

    #[test]
    fn handles_bounds_and_trailing_bytes_are_refused() -> TestResult {
        let (main, helper) = joined()?;
        main.send(&hello(1)?, Vec::new(), soon())?;
        let endpoint = HelperEndpoint::<Up, Down>::handshake(helper, 1)?;
        // A handle with a message that carries none.
        main.send(&Up::Stop.encode()?, strays(1)?, soon())?;
        assert!(matches!(
            endpoint.recv(),
            Err(Error::HandleCount { expected: 0, .. })
        ));
        // A text over its bound: the stated length is 9.
        let long = [0, 9, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i'];
        main.send(&long, Vec::new(), soon())?;
        assert!(matches!(endpoint.recv(), Err(Error::Decode(_))));
        // A message, then a byte that belongs to none.
        let mut bytes = Up::Stop.encode()?;
        bytes.push(0);
        main.send(&bytes, Vec::new(), soon())?;
        assert!(matches!(
            endpoint.recv(),
            Err(Error::TrailingBytes { extra: 1 })
        ));
        // What a message says is refused without putting the packets out of step.
        main.send(&Up::Stop.encode()?, Vec::new(), soon())?;
        assert_eq!(endpoint.recv()?, Up::Stop);
        Ok(())
    }

    #[test]
    fn handles_travel_only_with_messages_that_state_them() -> TestResult {
        let (main, helper) = joined()?;
        main.send(&hello(1)?, Vec::new(), soon())?;
        let endpoint = HelperEndpoint::<Up, Down>::handshake(helper, 1)?;

        // Exactly the stated number arrives with the message, owned.
        main.send(&Up::Carry.encode()?, strays(2)?, soon())?;
        let (message, handles) = endpoint.recv_with_handles()?;
        assert_eq!((message, handles.len()), (Up::Carry, 2));

        // One too few, or one with a message that states none.
        for (sent, wrong, stated) in [(Up::Carry, 1, 2), (Up::Stop, 1, 0)] {
            main.send(&sent.encode()?, strays(wrong)?, soon())?;
            assert!(matches!(
                endpoint.recv_with_handles(),
                Err(Error::HandleCount { expected, actual, .. })
                    if (expected, actual) == (stated, wrong)
            ));
        }
        // `recv` refuses a message that carries handles: it would drop them unchecked.
        main.send(&Up::Carry.encode()?, strays(2)?, soon())?;
        assert!(matches!(
            endpoint.recv(),
            Err(Error::HandleCount {
                expected: 0,
                actual: 2,
                ..
            })
        ));

        // The sending side counts too, before anything is sent.
        runtime()?.block_on(async {
            let client = AsyncHelperClient::<Up, Down> {
                channel: main.into_async()?,
                _messages: PhantomData,
            };
            assert!(matches!(
                client.send(&Up::Carry),
                Err(Error::HandleCount {
                    expected: 2,
                    actual: 0,
                    ..
                })
            ));
            assert!(matches!(
                client.send_with_handles(&Up::Stop, strays(1)?),
                Err(Error::HandleCount {
                    expected: 0,
                    actual: 1,
                    ..
                })
            ));
            client.send_with_handles(&Up::Carry, strays(2)?)?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })?;
        let (message, handles) = endpoint.recv_with_handles()?;
        assert_eq!((message, handles.len()), (Up::Carry, 2));
        Ok(())
    }

    #[test]
    fn a_helper_s_message_that_says_it_has_handles_is_refused() -> TestResult {
        // Both directions of this protocol are `Up`, whose `Carry` states handles.
        let (main, helper) = joined()?;
        main.send(&hello(1)?, Vec::new(), soon())?;
        let endpoint = HelperEndpoint::<Up, Up>::handshake(helper, 1)?;
        assert!(matches!(
            endpoint.send(&Up::Carry),
            Err(Error::HandleCount {
                expected: 2,
                actual: 0,
                ..
            })
        ));
        main.recv(Some(soon()))?;
        endpoint
            .channel
            .send(&Up::Carry.encode()?, Vec::new(), soon())?;
        runtime()?.block_on(async {
            let client = AsyncHelperClient::<Up, Up> {
                channel: main.into_async()?,
                _messages: PhantomData,
            };
            assert!(matches!(
                client.recv().await,
                Err(Error::HandleCount {
                    expected: 2,
                    actual: 0,
                    ..
                })
            ));
            Ok::<_, Box<dyn std::error::Error>>(())
        })
    }

    #[test]
    fn a_hello_with_a_handle_or_garbage_is_not_answered() -> TestResult {
        for (bytes, handles) in [
            (vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 0),
            (hello(1)?, 1),
        ] {
            let (main, helper) = joined()?;
            main.send(&bytes, strays(handles)?, soon())?;
            let refused = HelperEndpoint::<Up, Down>::handshake(helper, 1);
            assert!(matches!(
                refused,
                Err(Error::Unexpected { .. } | Error::HandleCount { .. })
            ));
            assert!(matches!(main.recv(Some(soon())), Err(Error::Closed)));
        }
        Ok(())
    }

    #[test]
    fn the_last_message_arrives_although_the_helper_ends() -> TestResult {
        let (main, helper) = joined()?;
        let runtime = runtime()?;
        runtime.block_on(async {
            let helper = tokio::task::spawn_blocking(move || {
                HelperEndpoint::<Up, Down>::handshake(helper, 1)
            });
            let client =
                AsyncHelperClient::<Up, Down>::handshake(main, 1, Duration::from_secs(5)).await?;
            let helper = helper.await??.into_async()?;
            // Never read by the helper.
            client.send(&Up::Stop)?;
            helper.send(&Down::Echo(BoundedString::new("one")?)).await?;
            helper
                .send_last(&Down::Echo(BoundedString::new("two")?))
                .await?;
            drop(helper);
            assert_eq!(client.recv().await?, Down::Echo(BoundedString::new("one")?));
            assert_eq!(client.recv().await?, Down::Echo(BoundedString::new("two")?));
            assert!(matches!(client.recv().await, Err(Error::Closed)));
            Ok::<_, Box<dyn std::error::Error>>(())
        })
    }

    #[test]
    fn the_hello_is_frozen() -> TestResult {
        // `0`, then the version, as two postcard varints; never to change.
        assert_eq!(hello(1)?, [0, 1]);
        assert_eq!(hello(300)?, [0, 0xac, 0x02]);
        Ok(())
    }
}
