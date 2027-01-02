//! One connection: the handshake, the host key, signing in, and the time after it (docs/SSH.md sections
//! 4, 5 and 7).
//!
//! **Nothing here decides whom to trust.** The server's key goes to the main process, and russh's loop
//! stands still until its answer is there: russh asks [`Client`] before it takes the server's
//! `SSH_MSG_NEWKEYS`, and sends nothing of a sign-in before. The user's name comes only after that.
//!
//! russh's session is a task of its own. What it has to say comes through [`Client`] into one queue, which
//! this task reads all the time: it never waits for russh without reading it too, as both would stand
//! still otherwise.

use std::collections::VecDeque;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use asya_connect_ipc::BoundedBytes;
use asya_connect_ssh_wire::{
    Agreed, AlgorithmKind, Attempt, Binding, ChannelKind, Connect, HandshakeProblem, KeyBlob, Lost,
    MAX_KEYS_LEFT, MethodSet, NoteCode, Plain, RsaBest, SignatureBlob, SshEvent, Tried,
};
use russh::client::{self, ChannelOpenHandle, DisconnectReason, Handle, Handler, Msg, Session};
use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelId, Disconnect, Names};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use crate::Out;
use crate::algorithms;
use crate::auth::{self, Outcome, Try};
use crate::channels::{CHANNEL_TIME, Incoming, Line, Offered, Over, Reply};
use crate::counted::{Counted, End, Meter, end_of};
use crate::now::{Pace, poll_once};
use crate::silence::{Act, Silence};

/// What russh says waits here until this task has taken it.
const SAID: usize = 32;

/// Channels the server opened that nobody has answered yet.
pub(crate) const OFFERED: usize = 32;

/// The most banners that are shown.
const MAX_BANNERS: u8 = 4;

/// How long the goodbye may take, and how long an end that is certain is waited for.
const GOODBYE: Duration = Duration::from_secs(2);

/// How much later than a relay's end the word on it may come.
const RELAY_WORD: Duration = Duration::from_millis(50);

/// Commands that wait until a try to sign in is over.
const MAX_LATER: usize = 8;

/// Proofs of host keys that may be under way: as many as a server may announce.
const MAX_PROOFS: usize = MAX_KEYS_LEFT as usize + 1;

/// One note of a kind a second.
const NOTE_PACE: Duration = Duration::from_secs(1);

/// OpenSSH's request for a proof (PROTOCOL, section 2.5).
const PROVE: &str = "hostkeys-prove-00@openssh.com";

/// What the main process wants of a connection.
pub(crate) enum Order {
    HostKey(bool),
    SignIn(Try),
    Reply(auth::Reply),
    AskRsaHash,
    Prove(KeyBlob),
    Probe(u8),
    Disconnect,
}

/// What russh told of a connection.
pub(crate) enum Said {
    HostKey {
        /// As it was shown: the certificate, if there was one.
        presented: Vec<u8>,
        /// The key in it.
        plain: Vec<u8>,
        answer: oneshot::Sender<bool>,
    },
    Agreed {
        algorithms: Agreed,
        post_quantum: bool,
        strict: bool,
    },
    Banner(Plain<8192>),
    BannerDropped,
    KeysOffered(Vec<KeyBlob>),
    Offered(Offered),
    RefusedByUs(ChannelKind),
    Goodbye {
        code: u32,
        text: Plain<512>,
    },
    Fault(Fault),
}

/// What went wrong, as russh has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The stream ended.
    Ended(Option<End>),
    /// No SSH.
    NotSsh,
    NoCommon(AlgorithmKind),
    BadSignature,
    /// The host key was not accepted: by us, or by russh, as it is another one than before or a
    /// certificate for users.
    KeyRefused,
    /// The server names no way to sign in.
    NoMethod,
    /// Against the protocol.
    Protocol,
}

impl Fault {
    pub(crate) fn of(error: &russh::Error) -> Self {
        use russh::Error;
        match error {
            Error::Version => Self::NotSsh,
            Error::NoCommonAlgo { kind, .. } => Self::NoCommon(match kind {
                russh::AlgorithmKind::Kex => AlgorithmKind::KeyExchange,
                russh::AlgorithmKind::Key => AlgorithmKind::HostKey,
                russh::AlgorithmKind::Cipher => AlgorithmKind::Cipher,
                russh::AlgorithmKind::Compression => AlgorithmKind::Compression,
                russh::AlgorithmKind::Mac => AlgorithmKind::Mac,
            }),
            Error::WrongServerSig | Error::Signature(_) => Self::BadSignature,
            Error::UnknownKey => Self::KeyRefused,
            Error::NoAuthMethod => Self::NoMethod,
            Error::IO(error) => Self::Ended(match error.kind() {
                // russh's word for the end of a stream within a packet, and ours for a cut.
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionAborted => None,
                _ => Some(end_of(error)),
            }),
            Error::Disconnect | Error::HUP | Error::SendError | Error::RecvError => {
                Self::Ended(None)
            }
            Error::ConnectionTimeout | Error::KeepaliveTimeout | Error::InactivityTimeout => {
                Self::Ended(Some(End::TimedOut))
            }
            // All else is something that does not fit: packets, signatures in them, the order of
            // messages, or a fault of russh.
            _ => Self::Protocol,
        }
    }
}

/// What is known of why a connection ended, until it is said.
#[derive(Debug, Default)]
struct Ending {
    /// Our own reason counts before all others.
    ours: Option<Lost>,
    goodbye: Option<Lost>,
    fault: Option<Fault>,
    /// The main process refused the host key.
    refused: bool,
    /// The keys were agreed on.
    secured: bool,
}

impl Ending {
    fn fault(&mut self, fault: Fault) {
        self.fault.get_or_insert(fault);
    }

    fn lost(self, meter: &Meter) -> Lost {
        if let Some(why) = self.ours.or(self.goodbye) {
            return why;
        }
        match self.fault {
            Some(Fault::NotSsh) => Lost::Handshake(HandshakeProblem::NotSsh),
            Some(Fault::NoCommon(kind)) => {
                Lost::Handshake(HandshakeProblem::NoCommonAlgorithm(kind))
            }
            Some(Fault::BadSignature) => Lost::Handshake(HandshakeProblem::BadSignature),
            // At a later exchange: another key than before (docs/SSH.md section 4.1).
            Some(Fault::KeyRefused) if self.refused || self.secured => {
                Lost::Handshake(HandshakeProblem::HostKeyRefused)
            }
            Some(Fault::KeyRefused | Fault::Protocol) => Lost::Protocol,
            Some(Fault::NoMethod) => Lost::Closed,
            Some(Fault::Ended(Some(end))) if meter.end().is_none() => lost_by(end),
            // russh ended without a word, and so did nobody else: a fault in it.
            None if meter.end().is_none() => Lost::Protocol,
            Some(Fault::Ended(_)) | None => meter.end().map_or(Lost::Closed, lost_by),
        }
    }
}

fn lost_by(end: End) -> Lost {
    match end {
        End::Closed => Lost::Closed,
        End::Reset => Lost::Reset,
        End::TimedOut => Lost::TimedOut,
    }
}

/// russh's side of a connection: it passes on what happens and answers nothing by itself but what is
/// never wanted.
pub(crate) struct Client {
    said: mpsc::Sender<Said>,
    over: Over,
    banners: u8,
    /// The server announced its keys. As OpenSSH, we hear that once.
    announced: bool,
    notes: [Pace; 4],
}

impl Client {
    fn new(said: mpsc::Sender<Said>, over: Over) -> Self {
        Self {
            said,
            over,
            banners: 0,
            announced: false,
            notes: std::array::from_fn(|_| Pace::new(NOTE_PACE)),
        }
    }

    async fn say(&self, said: Said) -> Result<(), russh::Error> {
        // Nobody listens any more: the session may end.
        self.said
            .send(said)
            .await
            .map_err(|_| russh::Error::Disconnect)
    }

    /// Says that the server wanted what only a client opens. russh refuses it as the answer is dropped.
    async fn never(&mut self, kind: ChannelKind) -> Result<(), russh::Error> {
        let pace = match kind {
            ChannelKind::Session => 0,
            ChannelKind::DirectTcpIp => 1,
            ChannelKind::ForwardedTcpIp | ChannelKind::X11 | ChannelKind::Agent => 2,
            ChannelKind::Other => 3,
        };
        let may = self
            .notes
            .get_mut(pace)
            .is_some_and(|pace| pace.may(Instant::now()));
        if may {
            self.say(Said::RefusedByUs(kind)).await?;
        }
        Ok(())
    }

    async fn offer(
        &self,
        what: Incoming,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
    ) -> Result<(), russh::Error> {
        let reply = Reply::new(reply, channel, self.over.clone());
        self.say(Said::Offered(Offered { what, reply })).await
    }
}

/// The keys of an announcement (OpenSSH's PROTOCOL, section 2.5), or none if it is not as it should be:
/// the same key twice, or more than 16.
fn announced(keys: &[PublicKey]) -> Vec<KeyBlob> {
    if keys.len() > MAX_PROOFS {
        return Vec::new();
    }
    let mut blobs: Vec<KeyBlob> = Vec::new();
    for key in keys {
        let Some(blob) = key.to_bytes().ok().and_then(|key| KeyBlob::new(key).ok()) else {
            continue;
        };
        if blobs.contains(&blob) {
            return Vec::new();
        }
        blobs.push(blob);
    }
    blobs
}

impl Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, russh::Error> {
        let plain = key.public_key().to_bytes()?;
        let presented = match key.certificate() {
            Some(certificate) => certificate.to_bytes()?,
            None => plain.clone(),
        };
        let (answer, answered) = oneshot::channel();
        self.say(Said::HostKey {
            presented,
            plain,
            answer,
        })
        .await?;
        // No answer is no.
        Ok(answered.await.unwrap_or(false))
    }

    // `check_server_key_rekey` stays as russh has it: another key than before is refused.

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &Names,
        _session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.say(Said::Agreed {
            algorithms: algorithms::agreed(names),
            post_quantum: algorithms::is_post_quantum(names),
            strict: names.strict_kex(),
        })
        .await
    }

    async fn auth_banner(&mut self, text: &str, _: &mut Session) -> Result<(), russh::Error> {
        self.banners = self.banners.saturating_add(1);
        match self.banners {
            ..=MAX_BANNERS => self.say(Said::Banner(Plain::new(text))).await,
            count if count == MAX_BANNERS + 1 => self.say(Said::BannerDropped).await,
            _ => Ok(()),
        }
    }

    async fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        if std::mem::replace(&mut self.announced, true) {
            return Ok(());
        }
        let blobs = announced(&keys);
        if blobs.is_empty() {
            return Ok(());
        }
        self.say(Said::KeysOffered(blobs)).await
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        // The names of our tunnels are at most 255 bytes long, and no port is larger than 65,535.
        match u16::try_from(connected_port) {
            Ok(port) if connected_address.len() <= 255 => {
                let what = Incoming::Forwarded {
                    address: connected_address.to_owned(),
                    port,
                };
                self.offer(what, channel, reply).await
            }
            _ => self.never(ChannelKind::ForwardedTcpIp).await,
        }
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.offer(Incoming::Agent, channel, reply).await
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.offer(Incoming::X11, channel, reply).await
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.never(ChannelKind::Session).await
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.never(ChannelKind::DirectTcpIp).await
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        _reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.never(ChannelKind::Other).await
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        _reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.never(ChannelKind::Other).await
    }

    async fn should_accept_unknown_server_channel(&mut self, _: ChannelId, _: &str) -> bool {
        // If nobody listens, the session ends with the next word.
        let _ = self.never(ChannelKind::Other).await;
        false
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<russh::Error>,
    ) -> Result<(), russh::Error> {
        match reason {
            DisconnectReason::ReceivedDisconnect(goodbye) => {
                let said = Said::Goodbye {
                    code: goodbye.reason_code as u32,
                    text: Plain::new(&goodbye.message),
                };
                self.say(said).await
            }
            DisconnectReason::Error(error) => {
                // Nobody may listen, and then the error itself is all there is.
                let _ = self.say(Said::Fault(Fault::of(&error))).await;
                Err(error)
            }
        }
    }
}

/// Where a connection finds its way.
pub(crate) struct Surroundings {
    pub(crate) out: Out,
    /// Shows the connection to all who open channels, once somebody is signed in.
    pub(crate) line: watch::Sender<Option<Line>>,
    /// Where the channels go that the server opens.
    pub(crate) offered: mpsc::Sender<Offered>,
}

/// The connection is over, or is to be. Why is in [`Ending`].
struct Ended;

/// A connection that is being made or there.
struct Running<'a> {
    attempt: Attempt,
    around: &'a Surroundings,
    orders: mpsc::Receiver<Order>,
    said: mpsc::Receiver<Said>,
    meter: Meter,
    over: Over,
    ending: Ending,
    signed_in: bool,
    /// What the server announced before `signed_in`.
    early_keys: Option<Vec<KeyBlob>>,
    notes: Notes,
}

/// Ends russh's task, which would go on by itself.
struct CutOnDrop(Meter);

impl Drop for CutOnDrop {
    fn drop(&mut self) {
        self.0.cut();
    }
}

/// Runs one connection from its first byte to its last, and says why it ended. What it shows of
/// [`Surroundings::line`] is gone by then.
pub(crate) async fn run<S>(
    connect: Connect,
    stream: S,
    meter: Meter,
    orders: mpsc::Receiver<Order>,
    around: &Surroundings,
) -> Lost
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (end, over) = Over::new();
    let (say, said) = mpsc::channel(SAID);
    let mut running = Running {
        attempt: connect.attempt,
        around,
        orders,
        said,
        meter: meter.clone(),
        over: over.clone(),
        ending: Ending::default(),
        signed_in: false,
        early_keys: None,
        notes: Notes::default(),
    };
    let client = Client::new(say, over);
    // Also when this future is dropped.
    let cut = CutOnDrop(meter.clone());
    // The three phases, one after the other. Each ends the connection or leads to the next.
    let _: Result<(), Ended> = running.live(&connect, stream, client).await;
    around.line.send_replace(None);
    end.send_replace(true);
    drop(cut);
    if running.ending.ours.is_none() && meter.end() == Some(End::Closed) {
        // Where the stream is a relay, the main process says how the connection behind it ended, and its
        // word can come a little later than the relay's own end.
        sleep(RELAY_WORD).await;
    }
    running.ending.lost(&meter)
}

impl Running<'_> {
    async fn live<S>(&mut self, connect: &Connect, stream: S, client: Client) -> Result<(), Ended>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut handle = self.handshake(connect, stream, client).await?;
        self.sign_in(&mut handle).await?;
        self.signed_in = true;
        if let Some(keys) = self.early_keys.take() {
            self.hear(Said::KeysOffered(keys)).await?;
        }
        self.serve(handle, connect).await;
        Ok(())
    }

    /// Says something to the main process.
    async fn tell(&self, event: SshEvent) -> Result<(), Ended> {
        self.around.out.send(event).await.map_err(|_| Ended)
    }

    async fn note(&mut self, code: NoteCode) -> Result<(), Ended> {
        if self.notes.may(code) {
            self.tell(SshEvent::Note { code }).await?;
        }
        Ok(())
    }

    fn end<T>(&mut self, why: Lost) -> Result<T, Ended> {
        self.ending.ours.get_or_insert(why);
        Err(Ended)
    }

    /// The server's first line, for the log. Said before the first thing that follows from it.
    async fn tell_version(&self) -> Result<(), Ended> {
        match self.meter.version() {
            Some(version) => {
                self.tell(SshEvent::Server {
                    attempt: self.attempt,
                    version: Plain::new(&version),
                })
                .await
            }
            None => Ok(()),
        }
    }

    /// Everything up to the agreed keys, with the main process's word on the host key in it.
    async fn handshake<S>(
        &mut self,
        connect: &Connect,
        stream: S,
        client: Client,
    ) -> Result<Handle<Client>, Ended>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(config) = algorithms::config(&connect.host_keys, &connect.certificates) else {
            return self.end(Lost::Protocol);
        };
        let limit = Duration::from_secs(u64::from(connect.handshake_seconds.max(1)));
        let stream = Counted::new(stream, self.meter.clone());
        let mut connecting = pin!(client::connect_stream(Arc::new(config), stream, client));
        let mut deadline = Some(Instant::now() + limit);
        let mut question: Option<oneshot::Sender<bool>> = None;
        let mut plain_key = Vec::new();
        let mut agreed = None;
        let mut version_told = false;
        let mut made = None;
        let handle = loop {
            // Both come, in this order, but through different ways.
            if agreed.is_some()
                && let Some(handle) = made.take()
            {
                break handle;
            }
            tokio::select! {
                // What was said counts before how it ended.
                biased;
                Some(said) = self.said.recv() => match said {
                    Said::HostKey { presented, plain, answer } => {
                        self.tell_version().await?;
                        version_told = true;
                        let Ok(presented) = KeyBlob::new(presented) else {
                            return self.end(Lost::Protocol);
                        };
                        self.tell(SshEvent::HostKey { attempt: self.attempt, presented }).await?;
                        plain_key = plain;
                        question = Some(answer);
                        // The user may take as long as they want.
                        deadline = None;
                    }
                    Said::Agreed { algorithms, post_quantum, strict } => {
                        agreed = Some((algorithms, post_quantum, strict));
                    }
                    other => self.hear(other).await?,
                },
                result = &mut connecting, if made.is_none() => match result {
                    Ok(handle) => made = Some(handle),
                    Err(error) => {
                        while let Ok(said) = self.said.try_recv() {
                            self.hear(said).await?;
                        }
                        self.ending.fault(Fault::of(&error));
                        if !version_told {
                            self.tell_version().await?;
                        }
                        return Err(Ended);
                    }
                },
                order = self.orders.recv() => match order {
                    Some(Order::HostKey(accepted)) => if let Some(answer) = question.take() {
                        self.ending.refused |= !accepted;
                        deadline = Some(Instant::now() + limit);
                        // russh waits for it, or is gone, which shows by itself.
                        let _ = answer.send(accepted);
                    },
                    Some(Order::Disconnect) | None => return self.end(Lost::Closed),
                    Some(_) => {}
                },
                () = at(deadline) => {
                    return self.end(Lost::Handshake(HandshakeProblem::TooSlow));
                }
            }
        };
        let Some((algorithms, post_quantum, strict)) = agreed else {
            return self.end(Lost::Protocol);
        };
        let Some(binding) = binding(&handle, plain_key) else {
            return self.end(Lost::Protocol);
        };
        self.ending.secured = true;
        self.tell(SshEvent::Secured {
            attempt: self.attempt,
            algorithms,
            binding,
        })
        .await?;
        if strict {
            self.note(NoteCode::StrictKex).await?;
        }
        if !post_quantum {
            self.note(NoteCode::NoPostQuantum).await?;
        }
        Ok(handle)
    }

    /// Takes one word of russh's that is the same in every phase.
    async fn hear(&mut self, said: Said) -> Result<(), Ended> {
        match said {
            Said::HostKey { .. } => {}
            // A later exchange: the first one's is taken where it is waited for.
            Said::Agreed { .. } => self.note(NoteCode::KeysExchangedAnew).await?,
            Said::Banner(text) => {
                self.tell(SshEvent::Banner {
                    attempt: self.attempt,
                    text,
                })
                .await?;
            }
            Said::BannerDropped => self.note(NoteCode::BannerDropped).await?,
            // It can be here before the word that the sign-in was right, which the main process is to
            // have first.
            Said::KeysOffered(keys) if !self.signed_in => self.early_keys = Some(keys),
            Said::KeysOffered(keys) => {
                let mut left = keys.len();
                for key in keys {
                    left -= 1;
                    self.tell(SshEvent::HostKeysOffered {
                        // At most 16 come (`announced`).
                        keys_left: u8::try_from(left).unwrap_or(MAX_KEYS_LEFT),
                        key,
                    })
                    .await?;
                }
            }
            // Dropped, which refuses it, if more wait than are answered.
            Said::Offered(offered) => {
                let kind = offered.what.kind();
                if self.around.offered.try_send(offered).is_err() {
                    self.note(NoteCode::ChannelRefusedByUs(kind)).await?;
                }
            }
            Said::RefusedByUs(kind) => self.note(NoteCode::ChannelRefusedByUs(kind)).await?,
            Said::Goodbye { code, text } => {
                self.ending
                    .goodbye
                    .get_or_insert(Lost::ByServer { code, text });
            }
            Said::Fault(fault) => self.ending.fault(fault),
        }
        Ok(())
    }

    /// Reads on until russh's task is over, which is certain or so likely that it is worth `GOODBYE`.
    /// Whether it is.
    async fn wait_for_end(&mut self) -> bool {
        let by = Instant::now() + GOODBYE;
        loop {
            match timeout_at(by, self.said.recv()).await {
                Ok(Some(said)) => {
                    if self.hear(said).await.is_err() {
                        return true;
                    }
                }
                Ok(None) => return true,
                Err(_) => return false,
            }
        }
    }

    /// Makes one try after the other, as the main process wants them.
    async fn sign_in(&mut self, handle: &mut Handle<Client>) -> Result<(), Ended> {
        let mut left = MethodSet::EMPTY;
        let mut later = VecDeque::new();
        loop {
            let order = match later.pop_front() {
                Some(order) => order,
                None => self.idle().await?,
            };
            match order {
                Order::SignIn(what) => {
                    let step = what.step;
                    let outcome = self.attempt(handle, what, left, &mut later).await?;
                    let tried = match outcome {
                        Outcome::Tried(tried) => tried,
                        Outcome::Broken => return self.end(Lost::Protocol),
                        Outcome::Gone => {
                            self.wait_for_end().await;
                            return Err(Ended);
                        }
                    };
                    // A server that names no way at all ends the connection, and a connection that ended
                    // looks the same (russh's `wait_recv_reply`): only the first is an answer.
                    if let Tried::Refused { left, .. } = tried
                        && left.is_empty()
                        && self.wait_for_end().await
                        && self.ending.fault != Some(Fault::NoMethod)
                    {
                        return Err(Ended);
                    }
                    self.tell(SshEvent::Tried {
                        attempt: self.attempt,
                        step,
                        outcome: tried,
                    })
                    .await?;
                    match tried {
                        Tried::SignedIn => return Ok(()),
                        Tried::Refused { left: now, .. } => {
                            left = now;
                            if self.ending.fault == Some(Fault::NoMethod) {
                                return Err(Ended);
                            }
                        }
                        // russh still waits for it: this connection is good for nothing more.
                        Tried::NoAnswer => return self.end(Lost::TimedOut),
                    }
                }
                Order::AskRsaHash => {
                    let best = self.rsa_hash(handle).await?;
                    self.tell(SshEvent::RsaHash {
                        attempt: self.attempt,
                        best,
                    })
                    .await?;
                }
                Order::Disconnect => {
                    self.goodbye(handle).await;
                    return self.end(Lost::Closed);
                }
                Order::HostKey(_) | Order::Reply(_) | Order::Prove(_) | Order::Probe(_) => {}
            }
        }
    }

    /// Waits for the next command, and hears what the server says meanwhile.
    async fn idle(&mut self) -> Result<Order, Ended> {
        loop {
            tokio::select! {
                said = self.said.recv() => match said {
                    Some(said) => self.hear(said).await?,
                    None => return Err(Ended),
                },
                order = self.orders.recv() => match order {
                    Some(order) => return Ok(order),
                    None => return self.end(Lost::Closed),
                },
            }
        }
    }

    /// One try, with everything else that happens during it.
    async fn attempt(
        &mut self,
        handle: &mut Handle<Client>,
        what: Try,
        left: MethodSet,
        later: &mut VecDeque<Order>,
    ) -> Result<Outcome, Ended> {
        // A try waits for one reply at a time. Ones to an earlier try can be among them, which it passes
        // over.
        let (reply, mut replies) = mpsc::channel(MAX_LATER);
        let out = self.around.out.clone();
        let mut trying = pin!(auth::step(handle, what, &out, &mut replies, left));
        loop {
            tokio::select! {
                // So that a banner comes before the answer it was sent with.
                biased;
                Some(said) = self.said.recv() => self.hear(said).await?,
                outcome = &mut trying => return Ok(outcome),
                order = self.orders.recv() => match order {
                    Some(Order::Reply(answer)) => {
                        let _ = reply.try_send(answer);
                    }
                    Some(order @ (Order::SignIn(_) | Order::AskRsaHash)) => {
                        if later.len() < MAX_LATER {
                            later.push_back(order);
                        }
                    }
                    // No goodbye: russh takes none while it waits for a signature or an answer.
                    Some(Order::Disconnect) | None => return self.end(Lost::Closed),
                    Some(_) => {}
                },
            }
        }
    }

    async fn rsa_hash(&mut self, handle: &Handle<Client>) -> Result<RsaBest, Ended> {
        let mut asking = pin!(timeout(CHANNEL_TIME, handle.best_supported_rsa_hash()));
        loop {
            tokio::select! {
                Some(said) = self.said.recv() => self.hear(said).await?,
                best = &mut asking => return Ok(match best {
                    Ok(Ok(Some(Some(HashAlg::Sha512)))) => RsaBest::Sha512,
                    Ok(Ok(Some(Some(_)))) => RsaBest::Sha256,
                    Ok(Ok(Some(None))) => RsaBest::Sha1Only,
                    Ok(Ok(None) | Err(_)) | Err(_) => RsaBest::Unknown,
                }),
            }
        }
    }

    /// The time after the sign-in, until the connection ends.
    async fn serve(&mut self, handle: Handle<Client>, connect: &Connect) {
        let handle = Arc::new(handle);
        self.around.line.send_replace(Some(Line {
            handle: Arc::clone(&handle),
            meter: self.meter.clone(),
            over: self.over.clone(),
        }));
        let (proven, mut proofs) = mpsc::channel(MAX_PROOFS);
        let mut proving = 0;
        let mut silence = Silence::new(connect.keep_alive, self.meter.seen());
        loop {
            let seen = self.meter.seen();
            let was_asking = silence.is_asking();
            let acts = silence.step(seen, Instant::now());
            if was_asking && !silence.is_asking() && acts != [Act::Silent] {
                let _ = self.note(NoteCode::KeepAliveAnswered).await;
            }
            for act in acts {
                if self.act(act, &handle).await.is_err() {
                    return;
                }
            }
            if silence.awaits_bytes() {
                self.meter.await_bytes();
                // Something came before it was asked for: nobody would be told.
                if self.meter.seen().received != seen.received {
                    continue;
                }
            }
            tokio::select! {
                said = self.said.recv() => match said {
                    Some(said) => if self.hear(said).await.is_err() {
                        return;
                    },
                    None => return,
                },
                order = self.orders.recv() => match order {
                    Some(Order::Disconnect) | None => {
                        self.goodbye(&handle).await;
                        self.ending.ours.get_or_insert(Lost::Closed);
                        return;
                    }
                    Some(Order::Probe(seconds)) => {
                        let wait = Duration::from_secs(u64::from(seconds.max(1)));
                        let act = silence.probe(wait, self.meter.seen(), Instant::now());
                        if self.act(act, &handle).await.is_err() {
                            return;
                        }
                    }
                    // More than a server may announce are not asked for.
                    Some(Order::Prove(key)) => if proving < MAX_PROOFS {
                        proving += 1;
                        tokio::spawn(prove(Arc::clone(&handle), key, proven.clone()));
                    },
                    Some(_) => {}
                },
                Some(proof) = proofs.recv() => {
                    proving -= 1;
                    if self.tell(proof).await.is_err() {
                        return;
                    }
                }
                () = self.meter.news() => {}
                () = at(silence.next(seen)) => {}
            }
        }
    }

    async fn act(&mut self, act: Act, handle: &Handle<Client>) -> Result<(), Ended> {
        match act {
            Act::Ask => {
                // Not waited for: russh takes nothing during a key exchange, and then something comes
                // by itself. With an answer wanted, as russh counts one for each.
                if poll_once(pin!(handle.send_keepalive(true))).is_some() {
                    self.note(NoteCode::KeepAliveSent).await?;
                }
                Ok(())
            }
            Act::Quiet(seconds) => self.tell(SshEvent::Quiet { seconds }).await,
            Act::Silent => self.end(Lost::Silent),
        }
    }

    /// Says goodbye (RFC 4253 section 11.1) and waits a moment, so that it goes out.
    async fn goodbye(&mut self, handle: &Handle<Client>) {
        let parting = async {
            let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
        };
        if timeout(GOODBYE, parting).await.is_ok() {
            self.wait_for_end().await;
        }
    }
}

/// Resolves at `deadline`, or never without one.
async fn at(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// What proves that the session is the host key's. russh has the certificate where one was shown, and
/// `session-bind@openssh.com` wants the key in it.
fn binding(handle: &Handle<Client>, plain_key: Vec<u8>) -> Option<Binding> {
    let proof = handle.agent_session_binding()?;
    Some(Binding {
        host_key: KeyBlob::new(plain_key).ok()?,
        session_id: BoundedBytes::copy_from(proof.session_id()).ok()?,
        signature: SignatureBlob::copy_from(proof.signature()).ok()?,
    })
}

/// Has the server sign for a key it announced. russh's own `hostkeys_prove` keeps the signature to
/// itself, and the main process is to check it.
async fn prove(handle: Arc<Handle<Client>>, key: KeyBlob, proven: mpsc::Sender<SshEvent>) {
    let mut asked = Vec::with_capacity(key.len() + 4);
    put_string(&mut asked, &key);
    let asking = handle.send_global_request(PROVE, &asked, true);
    let signature = match timeout(CHANNEL_TIME, asking).await {
        Ok(Ok(Some(answer))) => one_string(&answer).and_then(|signature| {
            // An empty one is no signature.
            (!signature.is_empty())
                .then(|| SignatureBlob::copy_from(signature).ok())
                .flatten()
        }),
        _ => None,
    };
    let _ = proven.send(SshEvent::HostKeyProof { key, signature }).await;
}

/// Appends a `string` (RFC 4251 section 5). What is given is at most 32 KiB long.
pub(crate) fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The content of a message that is one `string` and nothing else.
fn one_string(message: &[u8]) -> Option<&[u8]> {
    let (length, rest) = message.split_first_chunk::<4>()?;
    (usize::try_from(u32::from_be_bytes(*length)).ok()? == rest.len()).then_some(rest)
}

/// Keeps a server from filling the log: each kind of note once a second.
#[derive(Debug, Default)]
struct Notes(Vec<(NoteCode, Pace)>);

impl Notes {
    fn may(&mut self, code: NoteCode) -> bool {
        let now = Instant::now();
        if let Some((_, pace)) = self.0.iter_mut().find(|(known, _)| *known == code) {
            return pace.may(now);
        }
        // The codes used here have no number of the server's in them, so they are few.
        let mut pace = Pace::new(NOTE_PACE);
        let may = pace.may(now);
        self.0.push((code, pace));
        may
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;

    use super::*;

    fn keys(count: usize) -> Vec<PublicKey> {
        (0..count)
            .map(|_| {
                let mut seed = [0; 32];
                getrandom::fill(&mut seed).unwrap();
                let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
                key.public_key().clone()
            })
            .collect()
    }

    #[test]
    fn an_announcement_is_taken_whole_or_not_at_all() {
        let mut some = keys(16);
        assert_eq!(announced(&some).len(), 16);
        // The same one twice is what OpenSSH calls an invalid announcement.
        if let Some(first) = some.first().cloned() {
            some.pop();
            some.push(first);
        }
        assert!(announced(&some).is_empty());
        assert!(announced(&keys(17)).is_empty());
        assert!(announced(&[]).is_empty());
    }

    #[test]
    fn only_one_whole_string_is_an_answer() {
        let mut message = Vec::new();
        put_string(&mut message, b"made up");
        assert_eq!(one_string(&message), Some(&b"made up"[..]));
        message.push(0);
        assert_eq!(one_string(&message), None);
        assert_eq!(one_string(&[0, 0, 0]), None);
        assert_eq!(one_string(&[0xFF; 8]), None);
    }

    fn lost(ending: Ending, end: Option<End>) -> Lost {
        let meter = Meter::new();
        if let Some(end) = end {
            meter.ended(match end {
                End::Closed => asya_connect_ipc::StreamEnd::Closed,
                End::Reset => asya_connect_ipc::StreamEnd::Reset,
                End::TimedOut => asya_connect_ipc::StreamEnd::TimedOut,
            });
        }
        ending.lost(&meter)
    }

    #[test]
    fn our_own_reason_counts_before_the_server_s_and_that_before_the_wire_s() {
        let goodbye = Lost::ByServer {
            code: 11,
            text: Plain::new("made up"),
        };
        let all = Ending {
            ours: Some(Lost::Silent),
            goodbye: Some(goodbye.clone()),
            fault: Some(Fault::Protocol),
            ..Ending::default()
        };
        assert_eq!(lost(all, Some(End::Reset)), Lost::Silent);
        let theirs = Ending {
            goodbye: Some(goodbye.clone()),
            fault: Some(Fault::Ended(None)),
            ..Ending::default()
        };
        assert_eq!(lost(theirs, Some(End::Closed)), goodbye);
        let wire = Ending {
            fault: Some(Fault::Ended(None)),
            ..Ending::default()
        };
        assert_eq!(lost(wire, Some(End::TimedOut)), Lost::TimedOut);
        // russh ended and nobody knows why.
        assert_eq!(lost(Ending::default(), None), Lost::Protocol);
    }

    #[test]
    fn another_host_key_later_is_a_refused_one() {
        let refused = Lost::Handshake(HandshakeProblem::HostKeyRefused);
        for (by_us, secured, why) in [
            (true, false, refused.clone()),
            (false, true, refused),
            // A certificate for users, say: nobody was asked.
            (false, false, Lost::Protocol),
        ] {
            let ending = Ending {
                fault: Some(Fault::of(&russh::Error::UnknownKey)),
                refused: by_us,
                secured,
                ..Ending::default()
            };
            assert_eq!(lost(ending, None), why);
        }
    }

    #[test]
    fn what_russh_says_has_its_meaning() {
        let io = |kind| Fault::of(&russh::Error::IO(std::io::Error::from(kind)));
        assert_eq!(Fault::of(&russh::Error::Version), Fault::NotSsh);
        assert_eq!(
            Fault::of(&russh::Error::WrongServerSig),
            Fault::BadSignature
        );
        assert_eq!(Fault::of(&russh::Error::Inconsistent), Fault::Protocol);
        assert_eq!(
            io(std::io::ErrorKind::ConnectionReset),
            Fault::Ended(Some(End::Reset))
        );
        assert_eq!(io(std::io::ErrorKind::UnexpectedEof), Fault::Ended(None));
    }
}
