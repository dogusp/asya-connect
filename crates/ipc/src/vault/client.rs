//! The main process's side of one request to the vault-client helper, with the order of
//! [`crate::vault`] kept in both directions.

use std::time::Duration;

use super::{
    FromVaultClient, MAX_BROWSER_STREAMS, Operation, PROTOCOL_VERSION, StreamPurpose,
    ToVaultClient, VaultRequest,
};
use crate::channel::Channel;
use crate::error::Error;
use crate::handle::OwnedRaw;
use crate::helper::{AsyncHelperClient, HelperMessage};
use crate::message::{SocketId, StreamEnd};
use crate::stream::{StreamHandles, UntakenStreams};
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
    /// How many connections of each kind were sent.
    server_streams: usize,
    browser_streams: usize,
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
    /// [`FromVaultClient::NeedStream`]; those of the browser, at most [`MAX_BROWSER_STREAMS`], from
    /// [`FromVaultClient::OpenUrl`] on. A connection to the redirect address before that is not the
    /// browser's, which was not told of it yet: close it.
    ///
    /// # Errors
    ///
    /// [`Error::NotRunning`] before the request and after the answer; [`Error::Unexpected`] for one
    /// more than may be; those of [`UntakenStreams::hand_over`] and of a send. The connection is
    /// closed then, and the conversation stands where it stood.
    pub fn send_stream(
        &mut self,
        id: SocketId,
        purpose: StreamPurpose,
        stream: StreamHandles,
    ) -> Result<(), Error> {
        let Phase::Asked(mut asked) = self.phase else {
            return Err(Error::NotRunning { message: "Stream" });
        };
        let (sent, most) = match purpose {
            StreamPurpose::Server => (
                &mut asked.server_streams,
                1 + usize::from(asked.stream_needed),
            ),
            StreamPurpose::Browser if asked.url_came => {
                (&mut asked.browser_streams, MAX_BROWSER_STREAMS)
            }
            StreamPurpose::Browser => (&mut asked.browser_streams, 0),
        };
        if *sent >= most {
            return Err(unexpected("no more connections of this kind now", "Stream"));
        }
        *sent += 1;
        let handles = self.streams.hand_over(id, stream)?;
        self.channel
            .send_with_handles(&ToVaultClient::Stream { id, purpose }, handles)
            .inspect_err(|_| {
                self.streams.forget(id);
            })?;
        self.phase = Phase::Asked(asked);
        Ok(())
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
    /// # Errors
    ///
    /// Those of [`AsyncHelperClient::recv`]; [`Error::Unexpected`].
    pub async fn recv(&mut self) -> Result<FromVaultClient, Error> {
        let message = self.channel.recv().await?;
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
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::channel::{joined, soon};
    use crate::message::{FatalKind, FatalReport};
    use crate::stream::connected_for_test;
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
        send(&mut client, StreamPurpose::Server)?;
        assert!(full(send(&mut client, StreamPurpose::Server)));
        // Without a browser there is none of this.
        let (mut client, _helper) = asked(ca_key()).await?;
        assert!(full(send(&mut client, StreamPurpose::Browser)));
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
