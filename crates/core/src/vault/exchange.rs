//! The conversation with one vault-client helper: from its handshake until its answer.
//!
//! [`AsyncVaultClient`] keeps the order of the protocol; here is what the main process does at each
//! step. One loop does everything, as several things go on beside each other during an OIDC sign-in:
//! the helper is always listened to, and next to that the browser's connections are accepted, the
//! page is opened, and a new connection to the server is made. Nothing of these can hold another up.
//!
//! - **A connection to the sign-in's port is anybody's**: of any program of this computer, or of a web
//!   page in the browser. One that comes before the page was opened is not the browser's return, and
//!   is closed. After that as many live at once as the protocol allows, and the next waits. After
//!   [`MAX_BROWSER_STREAMS_TOTAL`] in all something floods the port: the last ones get the time that a
//!   connection has, and if none of them was the browser, the sign-in ends and says so.
//! - **A secret is kept no longer than the helper needs it**: what went with the request is overwritten
//!   at the helper's next step, and in any case when this returns or is dropped.
//! - Where a connection stays in this process (Windows), its [`Relay`] runs in [`Carried`], which the
//!   caller ends after the helper.

use std::io;
use std::pin::Pin;
use std::time::Duration;

use asya_connect_broker::{
    Accepted, BrokeredSocket, Handover, LoopbackListeners, Place, Relay, Relays, hand_over,
};
use asya_connect_hashivault::oidc::{RedirectUri, check_auth_url};
use asya_connect_ipc::vault::{
    AsyncVaultClient, BROWSER_STREAM_LIMIT, FromVaultClient, MAX_BROWSER_STREAMS,
    MAX_BROWSER_STREAMS_TOTAL, OidcProblem, StreamPurpose, VaultAnswer, VaultFailure, VaultRequest,
};
use asya_connect_ipc::{
    Channel, Error, ExpectedSecret, FatalReport, HelperMessage, OutgoingSecret, OwnedRaw,
    SandboxReport, SocketId, StreamEnd,
};
use asya_connect_platform::values::WebLink;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::debug;

use super::{OpenLinkFailed, UrlOpener, VaultClientError, plain_failure, protocol};
use crate::process::Process;

#[cfg(test)]
mod tests;

/// How long the browser may take to come back on the last connection that is accepted: what a
/// connection has, and a moment for the helper to say so.
pub(super) const LAST_CHANCE: Duration =
    BROWSER_STREAM_LIMIT.saturating_add(Duration::from_secs(1));

/// A step that goes on beside the conversation.
pub(super) type Step<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How a conversation ended without an answer.
#[derive(Debug)]
pub(super) enum Ended {
    /// The helper closed the channel.
    Closed,
    /// The helper reported a fatal error.
    Fatal(FatalReport),
    /// The request failed, as the helper reported (its text made plain).
    Failed(VaultFailure),
    /// Anything else: the helper is not waited for.
    Error(VaultClientError),
}

impl Ended {
    /// Ends and collects the helper, and says what went wrong. One that ended or answered gets
    /// `grace` to go by itself.
    pub(super) async fn conclude(self, process: &mut Process, grace: Duration) -> VaultClientError {
        match self {
            Self::Closed => VaultClientError::HelperEnded {
                exit: process.end(Some(grace)).await,
            },
            Self::Fatal(report) => VaultClientError::HelperFailed {
                report,
                exit: process.end(Some(grace)).await,
            },
            Self::Failed(failure) => {
                process.end(Some(grace)).await;
                VaultClientError::Vault(failure)
            }
            Self::Error(error) => {
                process.end(None).await;
                error
            }
        }
    }
}

impl From<VaultClientError> for Ended {
    fn from(error: VaultClientError) -> Self {
        Self::Error(error)
    }
}

/// A failure of the channel: the helper's end, this system's refusal, or else a helper that did what
/// the protocol does not allow.
fn channel_error(error: Error) -> Ended {
    match error {
        Error::Closed => Ended::Closed,
        Error::Io(_) | Error::NoRuntime => VaultClientError::Channel(error).into(),
        other => protocol(other.to_string()).into(),
    }
}

/// What a send came to. That the helper is gone is no failure of its own: what it said last may still
/// be waiting, and receiving finds that, or the end.
fn said(sent: Result<(), Error>) -> Result<(), Ended> {
    match sent {
        Ok(()) | Err(Error::Closed) => Ok(()),
        Err(error) => Err(channel_error(error)),
    }
}

/// The start of a conversation: the handshake and the helper's report of its lock, which the caller
/// has to check before anything else. At most `within`.
pub(super) async fn ready(
    channel: Channel,
    within: Duration,
) -> Result<(AsyncVaultClient, SandboxReport), Ended> {
    let started = tokio::time::timeout(within, async {
        let mut client = AsyncVaultClient::handshake(channel, within).await?;
        let first = client.recv().await?;
        Ok::<_, Error>((client, first))
    })
    .await
    .unwrap_or(Err(Error::Timeout));
    match started {
        Ok((client, FromVaultClient::Ready { sandbox })) => Ok((client, sandbox)),
        Ok((_, FromVaultClient::Fatal { report })) => Err(Ended::Fatal(report)),
        Ok((_, other)) => Err(protocol(format!("{} before Ready", other.name())).into()),
        Err(Error::VersionMismatch { .. }) => Err(VaultClientError::VersionMismatch.into()),
        Err(Error::Timeout) => Err(VaultClientError::StartTimeout.into()),
        Err(error) => Err(channel_error(error)),
    }
}

/// What a helper is asked, with everything that goes with it.
pub(super) struct Question<'a> {
    pub(super) request: VaultRequest,
    /// The credential and the CA file, as far as the request has them, in this order.
    pub(super) secrets: Vec<OutgoingSecret>,
    /// The room for the answer, and the helper's handle of it.
    pub(super) room: (ExpectedSecret, OwnedRaw),
    /// The connection to the server.
    pub(super) server: BrokeredSocket,
    /// An OIDC sign-in's part.
    pub(super) sign_in: Option<SignIn<'a>>,
}

/// What an OIDC sign-in needs besides.
pub(super) struct SignIn<'a> {
    pub(super) redirect: RedirectUri,
    pub(super) opener: &'a dyn UrlOpener,
    /// On the redirect URI's port. They give [`MAX_BROWSER_STREAMS`] connections at once and
    /// [`MAX_BROWSER_STREAMS_TOTAL`] in all.
    pub(super) listeners: LoopbackListeners,
    /// Makes the second connection to the server. Begun only when the helper asks for it.
    pub(super) again: Step<'a, Result<BrokeredSocket, VaultClientError>>,
    /// [`LAST_CHANCE`], apart from tests.
    pub(super) last_chance: Duration,
}

/// The relays of one helper's connections. Dropping it ends them at once.
#[derive(Debug, Default)]
pub(super) struct Carried {
    server: Relays,
    browser: JoinSet<()>,
}

impl Carried {
    /// Carries a connection of the browser, for no longer than the protocol gives it. `place` is free
    /// again when it is over.
    fn browser(&mut self, relay: Relay, place: Place, notes: mpsc::Sender<Note>, id: SocketId) {
        while self.browser.try_join_next().is_some() {}
        self.browser.spawn(async move {
            let carried = relay.run(move |why| tell(notes, id, why));
            let _ = tokio::time::timeout(BROWSER_STREAM_LIMIT, carried).await;
            drop(place);
        });
    }

    /// Ends them once the helper has ended: the page it wrote for the browser gets `grace` to arrive.
    pub(super) async fn end(self, grace: Duration) {
        let Self {
            server,
            mut browser,
        } = self;
        let browsers = async {
            let all = async { while browser.join_next().await.is_some() {} };
            if tokio::time::timeout(grace, all).await.is_err() {
                browser.shutdown().await;
            }
        };
        tokio::join!(server.end(grace), browsers);
    }
}

/// A relay's word on how its connection ended. It waits until the helper was told.
type Note = (SocketId, StreamEnd, oneshot::Sender<()>);

async fn tell(notes: mpsc::Sender<Note>, id: SocketId, why: StreamEnd) {
    let (told, was_told) = oneshot::channel();
    if notes.send((id, why, told)).await.is_ok() {
        // An error is the end of the conversation.
        let _ = was_told.await;
    }
}

/// Where an OIDC sign-in stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The page was not opened: whoever connects is not the browser.
    Before,
    /// The browser may come.
    Open,
    /// It came.
    CameBack,
}

/// Our side of the channel, and who carries the connections.
struct Talk<'a> {
    client: AsyncVaultClient,
    carried: &'a mut Carried,
    notes: mpsc::Sender<Note>,
    next: u32,
}

impl Talk<'_> {
    fn next_id(&mut self) -> SocketId {
        let id = SocketId(self.next);
        self.next = self.next.wrapping_add(1);
        id
    }

    /// Hands over a connection to the server.
    fn give_server(&mut self, socket: BrokeredSocket) -> Result<(), Error> {
        let Handover { handles, relay, .. } = hand_over(socket)?;
        let id = self.next_id();
        self.client
            .send_stream(id, StreamPurpose::Server, handles)?;
        if let Some(relay) = relay {
            let notes = self.notes.clone();
            self.carried
                .server
                .start(relay, move |why| tell(notes, id, why))
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// Hands over a connection that may be the browser's.
    fn give_browser(&mut self, accepted: Accepted) -> Result<(), Error> {
        let Accepted { socket, place } = accepted;
        let Handover { handles, relay, .. } = hand_over(socket)?;
        let id = self.next_id();
        match relay {
            None => self.client.send_browser_stream(id, handles, place),
            Some(relay) => {
                self.client
                    .send_stream(id, StreamPurpose::Browser, handles)?;
                self.carried.browser(relay, place, self.notes.clone(), id);
                Ok(())
            }
        }
    }
}

/// The result of `step`; never, when there is none.
async fn or_never<T>(step: &mut Option<Step<'_, T>>) -> T {
    match step {
        Some(step) => step.await,
        None => std::future::pending().await,
    }
}

/// The next connection to the sign-in's port, taken no sooner than `from`; never, when there is no
/// sign-in or no moment.
async fn accept(
    listeners: &mut Option<LoopbackListeners>,
    from: Option<Instant>,
) -> Option<Accepted> {
    let (Some(listeners), Some(from)) = (listeners, from) else {
        return std::future::pending().await;
    };
    tokio::time::sleep_until(from).await;
    listeners.accept().await
}

/// Asks the helper and follows it until its answer. The helper must be one whose lock was checked.
///
/// `then` makes of the answer what the caller wants of it, in the very step that decodes it. If this is
/// dropped meanwhile, what it made is dropped too, and can see to a token that nobody will keep.
pub(super) async fn exchange<T: Send + 'static>(
    client: AsyncVaultClient,
    question: Question<'_>,
    carried: &mut Carried,
    then: impl FnOnce(VaultAnswer) -> Result<T, VaultClientError> + Send + 'static,
) -> Result<T, Ended> {
    let Question {
        request,
        mut secrets,
        room: (room, room_handle),
        server,
        sign_in,
    } = question;
    // The listeners stay open to the end, also when nobody is accepted any more: a port given up could
    // be taken by another program, which the browser would then come back to.
    let (mut listeners, page, mut again, last_chance) = match sign_in {
        Some(SignIn {
            redirect,
            opener,
            listeners,
            again,
            last_chance,
        }) => (
            Some(listeners),
            Some((redirect, opener)),
            Some(again),
            last_chance,
        ),
        None => (None, None, None, LAST_CHANCE),
    };
    let operation = request.operation.clone();
    let mut handles = Vec::with_capacity(secrets.len() + 1);
    for secret in &secrets {
        handles.push(secret.handle().map_err(VaultClientError::Handover)?);
    }
    handles.push(room_handle);

    let (notes, mut ends) = mpsc::channel(MAX_BROWSER_STREAMS);
    let mut talk = Talk {
        client,
        carried,
        notes,
        next: 1,
    };
    match talk.client.request(request, handles) {
        Ok(()) => said(talk.give_server(server))?,
        gone => said(gone)?,
    }

    let mut stage = Stage::Before;
    let mut opening: Option<Step<'_, Result<(), OpenLinkFailed>>> = None;
    let mut accepted_in_all = 0;
    // Set with the last connection that is accepted.
    let mut last_until: Option<Instant> = None;
    loop {
        // A free place at the listener is not enough: where a relay carries the connections, one can
        // be over before the helper said that it is done with it, and the protocol still counts it.
        let accept_from = match stage {
            _ if listeners.is_none() || last_until.is_some() => None,
            Stage::Before => Some(Instant::now()),
            Stage::Open => talk.client.next_browser_stream().map(Instant::from_std),
            Stage::CameBack => None,
        };
        tokio::select! {
            message = talk.client.recv() => match message.map_err(channel_error)? {
                FromVaultClient::Took { .. } | FromVaultClient::StreamDone { .. } => {}
                FromVaultClient::Done { len } => {
                    // It is larger than what the runtime's own thread should copy and decode.
                    let made = tokio::task::spawn_blocking(move || -> Result<T, VaultClientError> {
                        let answer = room
                            .take(len.get())
                            .and_then(|bytes| VaultAnswer::decode(&bytes))
                            .map_err(|error| protocol(format!("the answer: {error}")))?;
                        if !answer.answers(&operation) {
                            let (given, asked) = (answer.name(), operation.name());
                            return Err(protocol(format!("{given} answering {asked}")));
                        }
                        then(answer)
                    });
                    return Ok(made.await.map_err(|_| VaultClientError::Interrupted)??);
                }
                FromVaultClient::Failed { failure } => {
                    return Err(Ended::Failed(plain_failure(failure)));
                }
                FromVaultClient::Fatal { report } => return Err(Ended::Fatal(report)),
                FromVaultClient::OpenUrl { url } => {
                    let Some((redirect, opener)) = &page else {
                        return Err(protocol("OpenUrl outside a sign-in").into());
                    };
                    // The helper has talked to the server, so it has read them.
                    secrets.clear();
                    // The library's own check, for this sign-in's redirect URI: the helper
                    // cannot make the main process open any other page.
                    check_auth_url(&url, redirect)
                        .map_err(|_| protocol("a sign-in URL that is not one"))?;
                    let link = WebLink::new(url.as_str()).map_err(|_| {
                        VaultClientError::Vault(VaultFailure::Oidc(OidcProblem::BadAuthUrl))
                    })?;
                    stage = Stage::Open;
                    opening = Some(opener.open(link));
                }
                FromVaultClient::NeedStream => stage = Stage::CameBack,
                FromVaultClient::Ready { .. } => return Err(protocol("Ready twice").into()),
            },
            accepted = accept(&mut listeners, accept_from), if accept_from.is_some() => {
                accepted_in_all += 1;
                if accepted.is_none() || accepted_in_all >= MAX_BROWSER_STREAMS_TOTAL {
                    last_until = Some(Instant::now() + last_chance);
                }
                match accepted {
                    Some(accepted) if stage == Stage::Open => match talk.give_browser(accepted) {
                        // Only this one connection is lost, and the browser may try again.
                        Err(Error::Io(error)) => {
                            debug!(%error, "a connection to the sign-in's port was not passed on");
                        }
                        sent => said(sent)?,
                    },
                    Some(_too_early) => {
                        debug!("closed a connection to the sign-in's port before its page opened");
                    }
                    None => {}
                }
            }
            Some((id, why, told)) = ends.recv() => {
                said(talk.client.stream_ended(id, why))?;
                // It waits for no more than this.
                let _ = told.send(());
            }
            opened = or_never(&mut opening), if opening.is_some() => {
                opening = None;
                opened.map_err(|OpenLinkFailed| VaultClientError::BrowserNotOpened)?;
            }
            socket = or_never(&mut again), if stage == Stage::CameBack && again.is_some() => {
                again = None;
                said(talk.give_server(socket?))?;
            }
            () = tokio::time::sleep_until(last_until.unwrap_or_else(Instant::now)),
                if last_until.is_some() && stage != Stage::CameBack =>
            {
                let port = page.as_ref().map(|(redirect, _)| redirect.port()).unwrap_or_default();
                return Err(VaultClientError::PortFlooded { port }.into());
            }
        }
    }
}
