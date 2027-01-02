//! The main process's side of one request to the vault-client helper, with the order of
//! [`crate::vault`] kept in both directions.

use std::any::Any;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::{
    BROWSER_STREAM_LIMIT, FromVaultClient, MAX_BROWSER_STREAMS, MAX_BROWSER_STREAMS_TOTAL,
    Operation, PROTOCOL_VERSION, StreamPurpose, ToVaultClient, VaultRequest,
};
use crate::channel::Channel;
use crate::error::Error;
use crate::handle::OwnedRaw;
use crate::helper::{AsyncHelperClient, HelperMessage};
use crate::message::{SocketId, StreamEnd};
use crate::stream::{Ender, StreamHandles, UntakenStreams};
use crate::system;

/// Where the conversation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Handshake done; the helper is confining itself.
    AwaitingReady,
    /// It waits for its request.
    Ready,
    /// It has it.
    Asked(Asked),
    /// It answered, or said that it cannot go on.
    Ended,
}

/// What happened since the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Asked {
    /// The request is an OIDC sign-in: only then is there a browser.
    oidc: bool,
    /// [`FromVaultClient::OpenUrl`] came.
    url_came: bool,
    /// [`FromVaultClient::NeedStream`] came.
    stream_needed: bool,
    /// How many connections of each kind were sent in all.
    server_streams: usize,
    browser_streams: usize,
}

/// A connection of the browser that the helper is not done with.
#[derive(Debug)]
struct Browser {
    /// When its time is over.
    until: Instant,
    /// `None` once its time was over: then it does not count any more, and is only remembered
    /// until the helper says that it is done with it.
    living: Option<Living>,
}

/// What goes when a connection of the browser does not count any more.
#[derive(Debug)]
struct Living {
    /// Ends it when its time is over.
    ender: Ender,
    /// The caller's.
    _kept: Box<dyn Any + Send>,
}

/// The main process's end of the vault-client helper's channel: one request, its connections and
/// its one answer.
///
/// A helper that says something at a moment the protocol does not allow, or once more than it may,
/// gets [`Error::Unexpected`], which ends the channel's use like every error of a receive. Receiving
/// is cancel safe and sending never waits, as with [`AsyncHelperClient`]; use it from one task.
#[derive(Debug)]
pub struct AsyncVaultClient {
    channel: AsyncHelperClient<ToVaultClient, FromVaultClient>,
    phase: Phase,
    streams: UntakenStreams,
    /// [`MAX_BROWSER_STREAMS_TOTAL`] at most.
    browsers: BTreeMap<SocketId, Browser>,
    /// [`BROWSER_STREAM_LIMIT`], apart from tests.
    browser_limit: Duration,
}

fn unexpected(expected: &'static str, actual: &'static str) -> Error {
    Error::Unexpected { expected, actual }
}

impl AsyncVaultClient {
    /// Does the main process's side of the handshake ([`AsyncHelperClient::handshake`]).
    ///
    /// # Errors
    ///
    /// Those of [`AsyncHelperClient::handshake`].
    pub async fn handshake(channel: Channel, deadline: Duration) -> Result<Self, Error> {
        Ok(Self {
            channel: AsyncHelperClient::handshake(channel, PROTOCOL_VERSION, deadline).await?,
            phase: Phase::AwaitingReady,
            streams: UntakenStreams::default(),
            browsers: BTreeMap::new(),
            browser_limit: BROWSER_STREAM_LIMIT,
        })
    }

    /// Sends the one request with its handles, in the order of [`crate::vault`]. Only once the
    /// helper said [`FromVaultClient::Ready`]: before that it may not have confined itself, and
    /// nothing of the user's goes to it.
    ///
    /// # Errors
    ///
    /// [`Error::NotRunning`] before that, and for a second request; those of
    /// [`AsyncHelperClient::send_with_handles`].
    pub fn request(&mut self, request: VaultRequest, handles: Vec<OwnedRaw>) -> Result<(), Error> {
        if self.phase != Phase::Ready {
            return Err(Error::NotRunning { message: "Request" });
        }
        let oidc = matches!(request.operation, Operation::SignInOidc(_));
        self.channel
            .send_with_handles(&ToVaultClient::Request(Box::new(request)), handles)?;
        self.phase = Phase::Asked(Asked {
            oidc,
            url_came: false,
            stream_needed: false,
            server_streams: 0,
            browser_streams: 0,
        });
        Ok(())
    }

    /// Hands a connection over: one to the server after the request and another after
    /// [`FromVaultClient::NeedStream`]; those of the browser when
    /// [`next_browser_stream`](Self::next_browser_stream) says so. A connection to the redirect
    /// address before [`FromVaultClient::OpenUrl`] is not the browser's, which was not told of it
    /// yet: close it.
    ///
    /// A connection of the browser lives for [`BROWSER_STREAM_LIMIT`] from now. On Linux and macOS
    /// [`recv`](Self::recv) ends it then. On Windows the caller does, by giving its relay no longer
    /// than that.
    ///
    /// # Errors
    ///
    /// [`Error::NotRunning`] before the request and after the answer; [`Error::Unexpected`] for one
    /// more than may be; [`Error::StreamInUse`] for the number of a connection of the browser that
    /// the helper is not done with; those of [`UntakenStreams::hand_over`] and of a send. The
    /// connection is closed then, and the conversation stands where it stood.
    pub fn send_stream(
        &mut self,
        id: SocketId,
        purpose: StreamPurpose,
        stream: StreamHandles,
    ) -> Result<(), Error> {
        self.send_stream_keeping(id, purpose, stream, Box::new(()))
    }

    /// [`send_stream`](Self::send_stream) for a connection of the browser, with something of the
    /// caller's that is dropped as soon as the connection does not count any more: the helper is
    /// done with it, its time is over, or the helper answered. It is for the place the connection
    /// takes at the listener. Not for a relay (Windows): that may still carry the last bytes to the
    /// browser when the helper is done.
    ///
    /// # Errors
    ///
    /// Those of [`send_stream`](Self::send_stream); `kept` is dropped then.
    pub fn send_browser_stream(
        &mut self,
        id: SocketId,
        stream: StreamHandles,
        kept: impl Send + 'static,
    ) -> Result<(), Error> {
        self.send_stream_keeping(id, StreamPurpose::Browser, stream, Box::new(kept))
    }

    fn send_stream_keeping(
        &mut self,
        id: SocketId,
        purpose: StreamPurpose,
        stream: StreamHandles,
        kept: Box<dyn Any + Send>,
    ) -> Result<(), Error> {
        let Phase::Asked(mut asked) = self.phase else {
            return Err(Error::NotRunning { message: "Stream" });
        };
        if self.browsers.contains_key(&id) {
            return Err(Error::StreamInUse { id: id.0 });
        }
        let now = Instant::now();
        let may = match purpose {
            StreamPurpose::Server => asked.server_streams < 1 + usize::from(asked.stream_needed),
            StreamPurpose::Browser => self.next_browser_stream().is_some_and(|from| from <= now),
        };
        if !may {
            return Err(unexpected("no more connections of this kind now", "Stream"));
        }
        let browser = match purpose {
            StreamPurpose::Server => {
                asked.server_streams += 1;
                None
            }
            StreamPurpose::Browser => {
                asked.browser_streams += 1;
                Some(Browser {
                    until: now + self.browser_limit,
                    living: Some(Living {
                        ender: self.streams.ender(&stream)?,
                        _kept: kept,
                    }),
                })
            }
        };
        let handles = self.streams.hand_over(id, stream)?;
        self.channel
            .send_with_handles(&ToVaultClient::Stream { id, purpose }, handles)
            .inspect_err(|_| {
                self.streams.forget(id);
            })?;
        self.browsers.extend(browser.map(|browser| (id, browser)));
        self.phase = Phase::Asked(asked);
        Ok(())
    }

    /// From when on the next connection of the browser may be sent: a moment that has passed when
    /// it may be now, and when the oldest living one is over while there are
    /// [`MAX_BROWSER_STREAMS`]. Every message can make it earlier. `None` when none may come: before
    /// [`FromVaultClient::OpenUrl`], after [`FromVaultClient::NeedStream`] and after
    /// [`MAX_BROWSER_STREAMS_TOTAL`].
    ///
    /// Accept a connection only from that moment on, and leave the others waiting in the system's
    /// queue.
    pub fn next_browser_stream(&self) -> Option<Instant> {
        let Phase::Asked(asked) = self.phase else {
            return None;
        };
        if !asked.url_came
            || asked.stream_needed
            || asked.browser_streams >= MAX_BROWSER_STREAMS_TOTAL
        {
            return None;
        }
        let now = Instant::now();
        let living = || self.ends().filter(move |until| *until > now);
        if living().count() < MAX_BROWSER_STREAMS {
            Some(now)
        } else {
            living().min()
        }
    }

    /// When the time of each connection of the browser is over that was not ended.
    fn ends(&self) -> impl Iterator<Item = Instant> + '_ {
        self.browsers
            .values()
            .filter(|browser| browser.living.is_some())
            .map(|browser| browser.until)
    }

    /// Ends the browser's connections whose time is over.
    fn end_late_ones(&mut self) {
        let now = Instant::now();
        for browser in self.browsers.values_mut() {
            if browser.until <= now
                && let Some(living) = browser.living.take()
            {
                living.ender.end();
            }
        }
    }

    /// Tells the helper why a connection is about to end, where this process holds its socket
    /// (Windows). Say it before the pipe is closed.
    ///
    /// # Errors
    ///
    /// [`Error::NotRunning`] before the request and after the answer; those of a send.
    pub fn stream_ended(&mut self, id: SocketId, why: StreamEnd) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Asked(_)) {
            return Err(Error::NotRunning {
                message: "StreamEnded",
            });
        }
        self.channel.send(&ToVaultClient::StreamEnded { id, why })
    }

    /// Receives the next message, if it may come now. Cancel safe.
    ///
    /// [`FromVaultClient::Took`] was noted already, and what was kept of the connection is closed.
    /// The length in [`FromVaultClient::Done`] is checked by [`crate::ExpectedSecret::take`], and
    /// whether the answer is one to the request by [`super::VaultAnswer::answers`].
    ///
    /// While it waits it also ends the browser's connections that are
    /// [too old](super::BROWSER_STREAM_LIMIT), so a sign-in always has a call of it waiting.
    ///
    /// # Errors
    ///
    /// Those of [`AsyncHelperClient::recv`]; [`Error::Unexpected`].
    pub async fn recv(&mut self) -> Result<FromVaultClient, Error> {
        let message = loop {
            self.end_late_ones();
            let Some(until) = self.ends().min() else {
                break self.channel.recv().await?;
            };
            // Otherwise the time of one is over.
            if let Ok(came) = tokio::time::timeout_at(until.into(), self.channel.recv()).await {
                break came?;
            }
        };
        self.accept(&message)?;
        Ok(message)
    }

    /// Checks a message against the order. A refused one changes nothing.
    fn accept(&mut self, message: &FromVaultClient) -> Result<(), Error> {
        self.phase = match (self.phase, message) {
            (Phase::Ended, other) => {
                return Err(unexpected("nothing after the last message", other.name()));
            }
            (_, FromVaultClient::Fatal { .. }) => Phase::Ended,
            (Phase::AwaitingReady, FromVaultClient::Ready { sandbox }) => {
                if !system::is_own_report(sandbox) {
                    return Err(unexpected(
                        "the report of this system's sandbox",
                        "another system's",
                    ));
                }
                Phase::Ready
            }
            (Phase::AwaitingReady, other) => {
                return Err(unexpected("Ready or Fatal", other.name()));
            }
            (Phase::Ready, other) => {
                return Err(unexpected("nothing before the request", other.name()));
            }
            (Phase::Asked(asked), FromVaultClient::Took { id }) => {
                self.streams.took(*id)?;
                Phase::Asked(asked)
            }
            (Phase::Asked(asked), FromVaultClient::StreamDone { id }) => {
                // One of the browser that it took, and once.
                if self.streams.is_on_its_way(*id) || self.browsers.remove(id).is_none() {
                    return Err(unexpected(
                        "StreamDone for a connection of the browser that it has",
                        "another StreamDone",
                    ));
                }
                Phase::Asked(asked)
            }
            (Phase::Asked(asked), FromVaultClient::OpenUrl { .. })
                if asked.oidc && !asked.url_came =>
            {
                Phase::Asked(Asked {
                    url_came: true,
                    ..asked
                })
            }
            (Phase::Asked(asked), FromVaultClient::NeedStream)
                if asked.url_came && !asked.stream_needed =>
            {
                Phase::Asked(Asked {
                    stream_needed: true,
                    ..asked
                })
            }
            (Phase::Asked(_), FromVaultClient::Done { .. } | FromVaultClient::Failed { .. }) => {
                Phase::Ended
            }
            (Phase::Asked(_), other) => {
                return Err(unexpected(
                    "the answer, or the next step of an OIDC sign-in",
                    other.name(),
                ));
            }
        };
        if self.phase == Phase::Ended {
            // They end with the helper, and it says no more about them.
            self.browsers.clear();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::*;
    use crate::channel::{joined, soon};
    use crate::message::{FatalKind, FatalReport};
    use crate::stream::{TestServer, connected_for_test};
    use crate::system::{FOREIGN_REPORT, REPORT};
    use crate::vault::{
        CallbackHostKind, CallbackPort, MAX_ANSWER_BYTES, OidcSignIn, OidcWait, RequestTimeouts,
        SecretLen, TrustSource, VaultFailure,
    };
    use crate::{BoundedString, SecretMemory};

    /// The main side after its handshake, and the helper's channel, to send anything on.
    async fn started() -> Result<(AsyncVaultClient, Channel), Error> {
        let (main, helper) = joined()?;
        let helper = tokio::task::spawn_blocking(move || -> Result<Channel, Error> {
            helper.recv(Some(soon()))?;
            let hello = postcard::to_allocvec(&(0_u32, PROTOCOL_VERSION)).unwrap_or_default();
            helper.send(&hello, Vec::new(), soon())?;
            Ok(helper)
        });
        let client = AsyncVaultClient::handshake(main, Duration::from_secs(10)).await?;
        Ok((client, helper.await.map_err(|_| Error::Closed)??))
    }

    fn say(helper: &Channel, message: &FromVaultClient) -> Result<(), Error> {
        helper.send(&message.encode()?, Vec::new(), soon())
    }

    fn oidc() -> Result<Operation, Error> {
        Ok(Operation::SignInOidc(OidcSignIn {
            mount: BoundedString::truncating("oidc"),
            role: None,
            callback_host: CallbackHostKind::Localhost,
            callback_port: CallbackPort::new(8250).ok_or(Error::Closed)?,
            wait_secs: OidcWait::new(60).ok_or(Error::Closed)?,
        }))
    }

    fn ca_key() -> Operation {
        Operation::SshCaPublicKey {
            mount: BoundedString::truncating("ssh"),
        }
    }

    fn request(operation: Operation) -> Result<VaultRequest, Error> {
        let second = Duration::from_secs(1);
        Ok(VaultRequest {
            address: BoundedString::truncating("https://vault.example"),
            namespace: None,
            trust: TrustSource::System,
            timeouts: RequestTimeouts::new(second, second).ok_or(Error::Closed)?,
            operation,
            credential: None,
        })
    }

    fn room() -> Result<Vec<OwnedRaw>, Error> {
        SecretMemory::empty(MAX_ANSWER_BYTES).map(|(_, handle)| vec![handle])
    }

    const READY: FromVaultClient = FromVaultClient::Ready { sandbox: REPORT };

    fn url() -> FromVaultClient {
        FromVaultClient::OpenUrl {
            url: BoundedString::truncating("https://idp.example/auth"),
        }
    }

    fn done() -> Result<FromVaultClient, Error> {
        Ok(FromVaultClient::Done {
            len: SecretLen::new(1).ok_or(Error::Closed)?,
        })
    }

    fn fatal() -> FromVaultClient {
        FromVaultClient::Fatal {
            report: FatalReport {
                kind: FatalKind::Internal,
                detail: BoundedString::default(),
            },
        }
    }

    /// Asked, with `operation`.
    async fn asked(operation: Operation) -> Result<(AsyncVaultClient, Channel), Error> {
        let (mut client, helper) = started().await?;
        say(&helper, &READY)?;
        client.recv().await?;
        client.request(request(operation)?, room()?)?;
        Ok((client, helper))
    }

    #[tokio::test]
    async fn an_oidc_sign_in_from_start_to_end() -> Result<(), Error> {
        let (mut client, helper) = asked(oidc()?).await?;
        let (server, _peer) = connected_for_test()?;
        client.send_stream(SocketId(1), StreamPurpose::Server, server)?;
        say(&helper, &FromVaultClient::Took { id: SocketId(1) })?;
        client.recv().await?;
        say(&helper, &url())?;
        assert_eq!(client.recv().await?, url());
        let (browser, _peer) = connected_for_test()?;
        client.send_stream(SocketId(2), StreamPurpose::Browser, browser)?;
        client.stream_ended(SocketId(2), StreamEnd::Closed)?;
        say(&helper, &FromVaultClient::NeedStream)?;
        client.recv().await?;
        let (again, _peer) = connected_for_test()?;
        client.send_stream(SocketId(3), StreamPurpose::Server, again)?;
        for id in [2, 3] {
            say(&helper, &FromVaultClient::Took { id: SocketId(id) })?;
            client.recv().await?;
        }
        let browser_done = FromVaultClient::StreamDone { id: SocketId(2) };
        say(&helper, &browser_done)?;
        assert_eq!(client.recv().await?, browser_done);
        say(&helper, &done()?)?;
        assert_eq!(client.recv().await?, done()?);
        // Everything the main process sent came, in its order.
        let mut names = Vec::new();
        for _ in 0..5 {
            let packet = helper.recv(Some(soon()))?;
            names.push(ToVaultClient::decode(&packet.bytes)?.name());
        }
        assert_eq!(
            names,
            ["Request", "Stream", "Stream", "StreamEnded", "Stream"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn nothing_goes_to_a_helper_before_it_is_ready_or_after_its_answer() -> Result<(), Error>
    {
        let (mut client, helper) = started().await?;
        let refused = |result| matches!(result, Err(Error::NotRunning { .. }));
        let server = StreamPurpose::Server;
        assert!(refused(client.request(request(ca_key())?, room()?)));
        say(&helper, &READY)?;
        client.recv().await?;
        let (early, _peer) = connected_for_test()?;
        assert!(refused(client.send_stream(SocketId(1), server, early)));
        assert!(refused(client.stream_ended(SocketId(1), StreamEnd::Closed)));
        client.request(request(ca_key())?, room()?)?;
        assert!(refused(client.request(request(ca_key())?, room()?)));
        say(&helper, &done()?)?;
        client.recv().await?;
        let (late, _peer) = connected_for_test()?;
        assert!(refused(client.send_stream(SocketId(1), server, late)));
        assert!(refused(client.request(request(ca_key())?, room()?)));
        // And nothing more comes from it.
        say(&helper, &done()?)?;
        assert!(matches!(client.recv().await, Err(Error::Unexpected { .. })));
        Ok(())
    }

    #[tokio::test]
    async fn connections_are_as_many_as_the_protocol_says() -> Result<(), Error> {
        let full = |result| matches!(result, Err(Error::Unexpected { .. }));
        let (mut client, helper) = asked(oidc()?).await?;
        let mut peers = Vec::new();
        let mut next = 0;
        let mut send = |client: &mut AsyncVaultClient, purpose| -> Result<(), Error> {
            let (handles, peer) = connected_for_test()?;
            peers.push(peer);
            next += 1;
            client.send_stream(SocketId(next), purpose, handles)
        };
        // Not the browser's before the page was opened.
        assert!(full(send(&mut client, StreamPurpose::Browser)));
        send(&mut client, StreamPurpose::Server)?;
        assert!(full(send(&mut client, StreamPurpose::Server)));
        say(&helper, &url())?;
        client.recv().await?;
        for _ in 0..MAX_BROWSER_STREAMS {
            send(&mut client, StreamPurpose::Browser)?;
        }
        assert!(full(send(&mut client, StreamPurpose::Browser)));
        say(&helper, &FromVaultClient::NeedStream)?;
        client.recv().await?;
        // The browser came back: nothing more of it.
        assert_eq!(client.next_browser_stream(), None);
        send(&mut client, StreamPurpose::Server)?;
        assert!(full(send(&mut client, StreamPurpose::Server)));
        // Without a browser there is none of this.
        let (mut client, _helper) = asked(ca_key()).await?;
        assert!(full(send(&mut client, StreamPurpose::Browser)));
        Ok(())
    }

    /// An OIDC sign-in whose page was opened.
    async fn opened() -> Result<(AsyncVaultClient, Channel), Error> {
        let (mut client, helper) = asked(oidc()?).await?;
        assert_eq!(client.next_browser_stream(), None);
        say(&helper, &url())?;
        client.recv().await?;
        Ok((client, helper))
    }

    /// Sends a connection of the browser, whose end is given.
    fn browse(client: &mut AsyncVaultClient, id: u32) -> Result<TestServer, Error> {
        let (handles, browser) = connected_for_test()?;
        client.send_stream(SocketId(id), StreamPurpose::Browser, handles)?;
        Ok(browser)
    }

    async fn says(
        client: &mut AsyncVaultClient,
        helper: &Channel,
        message: FromVaultClient,
    ) -> Result<(), Error> {
        say(helper, &message)?;
        client.recv().await.map(drop)
    }

    fn has_room(client: &AsyncVaultClient) -> bool {
        client
            .next_browser_stream()
            .is_some_and(|from| from <= Instant::now())
    }

    #[tokio::test]
    async fn a_page_that_opens_sixteen_connections_does_not_shut_the_browser_out()
    -> Result<(), Error> {
        let (mut client, helper) = opened().await?;
        let most = u32::try_from(MAX_BROWSER_STREAMS).unwrap_or(u32::MAX);
        let mut browsers = Vec::new();
        for id in 0..most {
            browsers.push(browse(&mut client, id)?);
            says(
                &mut client,
                &helper,
                FromVaultClient::Took { id: SocketId(id) },
            )
            .await?;
        }
        // The next one waits, and no longer than the oldest lives.
        let from = client.next_browser_stream().ok_or(Error::Closed)?;
        assert!(from > Instant::now() && from <= Instant::now() + BROWSER_STREAM_LIMIT);
        assert!(browse(&mut client, most).is_err());
        // The helper is done with one of them.
        let id = SocketId(7);
        says(&mut client, &helper, FromVaultClient::StreamDone { id }).await?;
        assert!(has_room(&client));
        browsers.push(browse(&mut client, 7)?);
        assert!(!has_room(&client));
        Ok(())
    }

    #[tokio::test]
    async fn a_connection_the_helper_keeps_counts_for_its_time_only() -> Result<(), Error> {
        let (mut client, helper) = opened().await?;
        client.browser_limit = Duration::from_millis(50);
        let most = u32::try_from(MAX_BROWSER_STREAMS).unwrap_or(u32::MAX);
        let mut browsers = Vec::new();
        for id in 0..most {
            browsers.push(browse(&mut client, id)?);
        }
        // The helper says nothing at all, not even that it has them. Nothing is received, and the
        // caller is not told: it knows the moment already.
        let nothing = tokio::time::timeout(Duration::from_millis(200), client.recv()).await;
        assert!(nothing.is_err());
        assert!(has_room(&client));
        assert!(
            client
                .browsers
                .values()
                .all(|browser| browser.living.is_none())
        );
        // Its words about one of them may still come, each once, and the number is free then.
        let id = SocketId(3);
        assert!(matches!(
            browse(&mut client, 3),
            Err(Error::StreamInUse { id: 3 })
        ));
        says(&mut client, &helper, FromVaultClient::Took { id }).await?;
        says(&mut client, &helper, FromVaultClient::StreamDone { id }).await?;
        browse(&mut client, 3)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_sign_in_has_so_many_connections_of_the_browser_in_all() -> Result<(), Error> {
        let (mut client, helper) = opened().await?;
        if let Phase::Asked(asked) = &mut client.phase {
            asked.browser_streams = MAX_BROWSER_STREAMS_TOTAL - 1;
        }
        let _last = browse(&mut client, 1)?;
        let id = SocketId(1);
        says(&mut client, &helper, FromVaultClient::Took { id }).await?;
        says(&mut client, &helper, FromVaultClient::StreamDone { id }).await?;
        assert_eq!(client.next_browser_stream(), None);
        assert!(browse(&mut client, 2).is_err());
        // The sign-in itself goes on.
        says(&mut client, &helper, FromVaultClient::NeedStream).await?;
        says(&mut client, &helper, done()?).await
    }

    #[tokio::test]
    async fn a_place_is_free_as_soon_as_its_connection_does_not_count() -> Result<(), Error> {
        let (mut client, helper) = opened().await?;
        let place = Arc::new(());
        let id = SocketId(1);
        let mut browsers = Vec::new();
        let mut take = |client: &mut AsyncVaultClient, id| -> Result<(), Error> {
            let (handles, browser) = connected_for_test()?;
            browsers.push(browser);
            client.send_browser_stream(id, handles, Arc::clone(&place))
        };
        take(&mut client, id)?;
        assert_eq!(Arc::strong_count(&place), 2);
        // The helper is done with it.
        says(&mut client, &helper, FromVaultClient::Took { id }).await?;
        says(&mut client, &helper, FromVaultClient::StreamDone { id }).await?;
        assert_eq!(Arc::strong_count(&place), 1);
        // It never comes to that, and the time is over.
        client.browser_limit = Duration::from_millis(20);
        take(&mut client, id)?;
        let nothing = tokio::time::timeout(Duration::from_millis(200), client.recv()).await;
        assert!(nothing.is_err());
        assert_eq!(Arc::strong_count(&place), 1);
        // One that could not be sent.
        assert!(take(&mut client, id).is_err());
        assert_eq!(Arc::strong_count(&place), 1);
        // The helper answered.
        client.browser_limit = BROWSER_STREAM_LIMIT;
        take(&mut client, SocketId(2))?;
        says(&mut client, &helper, done()?).await?;
        assert_eq!(Arc::strong_count(&place), 1);
        Ok(())
    }

    #[tokio::test]
    async fn the_helper_is_done_once_with_what_it_took_of_the_browser() -> Result<(), Error> {
        let (mut client, helper) = opened().await?;
        let (server, _peer) = connected_for_test()?;
        client.send_stream(SocketId(1), StreamPurpose::Server, server)?;
        let _browser = browse(&mut client, 2)?;
        let took = |id| FromVaultClient::Took { id: SocketId(id) };
        let over = |id| FromVaultClient::StreamDone { id: SocketId(id) };
        // Before it took it.
        assert!(says(&mut client, &helper, over(2)).await.is_err());
        for id in [1, 2] {
            says(&mut client, &helper, took(id)).await?;
        }
        // The server's; one that never was; and one a second time.
        assert!(says(&mut client, &helper, over(1)).await.is_err());
        assert!(says(&mut client, &helper, over(9)).await.is_err());
        says(&mut client, &helper, over(2)).await?;
        assert!(says(&mut client, &helper, over(2)).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn another_system_s_report_is_refused() -> Result<(), Error> {
        let (mut client, helper) = started().await?;
        let sandbox = FOREIGN_REPORT;
        say(&helper, &FromVaultClient::Ready { sandbox })?;
        assert!(matches!(client.recv().await, Err(Error::Unexpected { .. })));
        Ok(())
    }

    /// What a helper may say.
    fn said() -> impl Strategy<Value = Option<FromVaultClient>> {
        prop_oneof![
            Just(Some(READY)),
            Just(Some(url())),
            Just(Some(FromVaultClient::NeedStream)),
            Just(done().ok()),
            Just(Some(FromVaultClient::Failed {
                failure: VaultFailure::Other
            })),
            Just(Some(FromVaultClient::Took { id: SocketId(1) })),
            Just(Some(FromVaultClient::StreamDone { id: SocketId(1) })),
            Just(Some(fatal())),
            // The main process sends its request.
            Just(None),
        ]
    }

    /// The order as the names that came before say it.
    fn may_come(before: &[&str], oidc: bool, name: &str) -> bool {
        let came = |name| before.contains(&name);
        if came("Fatal") || came("Done") || came("Failed") {
            return false;
        }
        match name {
            "Fatal" => true,
            "Ready" => !came("Ready"),
            "Done" | "Failed" => came("Request"),
            "OpenUrl" => oidc && came("Request") && !came("OpenUrl"),
            "NeedStream" => came("OpenUrl") && !came("NeedStream"),
            // No connection is sent here.
            _ => false,
        }
    }

    async fn run(steps: Vec<Option<FromVaultClient>>, oidc_asked: bool) -> Result<(), Error> {
        let (mut client, helper) = started().await?;
        let mut before = Vec::new();
        for step in steps {
            let Some(message) = step else {
                let operation = if oidc_asked { oidc()? } else { ca_key() };
                let sent = client.request(request(operation)?, room()?);
                let ended = ["Fatal", "Done", "Failed", "Request"];
                let may = before.contains(&"Ready") && !before.iter().any(|b| ended.contains(b));
                assert_eq!(sent.is_ok(), may, "a request after {before:?}");
                if may {
                    before.push("Request");
                }
                continue;
            };
            say(&helper, &message)?;
            let may = may_come(&before, oidc_asked, message.name());
            let came = client.recv().await;
            assert_eq!(came.is_ok(), may, "{} after {before:?}", message.name());
            // A refused message changes nothing, so the next step stands by itself.
            if may {
                before.push(message.name());
            }
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

        #[test]
        fn the_helper_is_held_to_the_order(
            steps in proptest::collection::vec(said(), 1..16),
            oidc_asked in any::<bool>(),
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            runtime
                .block_on(run(steps, oidc_asked))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
    }
}
