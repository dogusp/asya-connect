//! Channels: opening them on the connection of the moment, and copying between one and a stream of
//! bytes (docs/SSH.md section 7.3).
//!
//! Every channel has one task of its own, so that none makes russh's loop wait for long. It takes what the
//! server sent only while there is room for it: russh gives window back as data is read, so a channel
//! nobody reads stops its own server-side program and no other channel. Writing waits for the server's
//! window **and** for the channel's end, as russh wakes no writer when a channel closes.

use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use asya_connect_ssh_wire::{ChannelKind, ChannelRefused, Exit, Plain};
use russh::client::{ChannelOpenHandle, Handle, Msg};
use russh::{Channel, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf, Sig};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex, split,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

use crate::Gone;
use crate::connection::Client;
use crate::counted::Meter;
use crate::now::poll_once;

/// How long a server may take to open a channel or to answer a request in it.
pub(crate) const CHANNEL_TIME: Duration = Duration::from_secs(15);

/// How long an answer that comes too late is still waited for, only to close what it opened.
const LATE: Duration = Duration::from_secs(120);

/// How long bytes still go out after nobody is there to write more.
const LINGER: Duration = Duration::from_secs(30);

/// How long what a connection left behind is still read after its end, and a close may take.
const GRACE: Duration = Duration::from_secs(2);

/// What waits in each direction of an ordinary channel: 256 KiB together.
const QUEUE: usize = 128 * 1024;

/// The same for a terminal, whose output is the larger part by far.
const TERMINAL_QUEUE: usize = 1024 * 1024;

/// What is taken from the stream at once.
const PIECE: usize = 32 * 1024;

/// Answers to requests that may wait. A terminal makes at most four.
const REPLIES: usize = 16;

/// Becomes true once, and stays so; also when whoever would say so is gone.
#[derive(Debug, Clone)]
pub(crate) struct Over(watch::Receiver<bool>);

impl Over {
    pub(crate) fn new() -> (watch::Sender<bool>, Self) {
        let (sender, receiver) = watch::channel(false);
        (sender, Self(receiver))
    }

    pub(crate) async fn wait(&self) {
        let mut over = self.0.clone();
        // An error says that the sender is gone, which is the end too.
        let _ = over.wait_for(|over| *over).await;
    }

    /// The same, and a moment for what is still to be read.
    pub(crate) async fn past(&self) {
        self.wait().await;
        sleep(GRACE).await;
    }
}

/// A connection somebody is signed in on.
#[derive(Clone)]
pub(crate) struct Line {
    pub(crate) handle: Arc<Handle<Client>>,
    pub(crate) meter: Meter,
    pub(crate) over: Over,
}

/// A channel as a stream of bytes, in both directions.
///
/// Reading ends when the server sent its last byte, or the channel or the connection is over. A write
/// fails once the channel is. Shutting down tells the server that no more comes (RFC 4254 section 5.3),
/// and it may go on sending. Dropping it closes the channel, after what was written has gone out.
#[derive(Debug)]
pub struct Pumped {
    near: DuplexStream,
    /// Dropped with it, which the task sees.
    _held: watch::Sender<bool>,
    over: Over,
}

impl Pumped {
    /// The end of the connection it is on. Reading ends by itself then, but whoever only waits for somebody
    /// else's bytes does not see that.
    pub(crate) fn over(&self) -> Over {
        self.over.clone()
    }
}

impl AsyncRead for Pumped {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.near).poll_read(cx, buf)
    }
}

impl AsyncWrite for Pumped {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.near).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.near).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.near).poll_shutdown(cx)
    }
}

/// What a shell's channel has beyond its bytes.
#[derive(Debug)]
pub(crate) struct Shell {
    /// Its output, standard error among it. It ends with the channel and not with the server's `EOF`, so
    /// that how the program ended is known by then.
    pub(crate) bytes: Pumped,
    /// For its requests. Never for data: the task has the one writer.
    pub(crate) requests: Arc<ChannelWriteHalf<Msg>>,
    /// The answers to them, in order.
    pub(crate) replies: mpsc::Receiver<bool>,
    pub(crate) end: ShellEnd,
}

/// How a shell ended. It is known once [`Shell::bytes`] has ended.
#[derive(Debug, Clone, Default)]
pub(crate) struct ShellEnd(Arc<Mutex<EndOfShell>>);

#[derive(Debug, Default)]
struct EndOfShell {
    exit: Option<Exit>,
    closed: bool,
}

impl ShellEnd {
    fn state(&self) -> MutexGuard<'_, EndOfShell> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How the program ended, as far as the server said. `None` if the server did not close the channel:
    /// then the connection is over, and not only the program.
    pub(crate) fn exit(&self) -> Option<Exit> {
        let state = self.state();
        state
            .closed
            .then(|| state.exit.clone().unwrap_or(Exit::Unknown))
    }
}

/// Who listens to what is not data.
struct Ear {
    replies: mpsc::Sender<bool>,
    end: ShellEnd,
}

/// Starts the task of an ordinary channel.
fn pumped(channel: Channel<Msg>, over: Over) -> Pumped {
    let (read, write) = channel.split();
    start(read, Arc::new(write), over, QUEUE, None)
}

/// Starts the task of a shell's channel.
fn shell(channel: Channel<Msg>, over: Over) -> Shell {
    let (read, write) = channel.split();
    let requests = Arc::new(write);
    let (said, replies) = mpsc::channel(REPLIES);
    let end = ShellEnd::default();
    let ear = Ear {
        replies: said,
        end: end.clone(),
    };
    Shell {
        bytes: start(read, Arc::clone(&requests), over, TERMINAL_QUEUE, Some(ear)),
        requests,
        replies,
        end,
    }
}

fn start(
    read: ChannelReadHalf,
    write: Arc<ChannelWriteHalf<Msg>>,
    over: Over,
    queue: usize,
    ear: Option<Ear>,
) -> Pumped {
    let (near, far) = duplex(queue);
    let (held, dropped) = Over::new();
    tokio::spawn(pump(read, write, far, over.clone(), dropped, ear));
    Pumped {
        near,
        _held: held,
        over,
    }
}

async fn pump(
    mut read: ChannelReadHalf,
    write: Arc<ChannelWriteHalf<Msg>>,
    far: DuplexStream,
    over: Over,
    dropped: Over,
    ear: Option<Ear>,
) {
    let (mut source, mut sink) = split(far);
    let down = take(&mut read, &mut sink, ear.as_ref());
    let up = async {
        give(&mut source, &write).await;
        // Everything went out. The channel stays for what the server still sends.
        dropped.wait().await;
    };
    let hurry = async {
        dropped.wait().await;
        sleep(LINGER).await;
    };
    let ended = async {
        // What came before the end is still taken, as far as somebody reads it.
        over.past().await;
    };
    tokio::select! {
        // russh has answered the server's close already.
        () = down => {}
        () = ended => {}
        () = up => close(&write).await,
        () = hurry => close(&write).await,
    }
}

/// Closes a channel, unless russh takes nothing any more.
async fn close(write: &ChannelWriteHalf<Msg>) {
    let _ = timeout(GRACE, write.close()).await;
}

/// From the channel into the stream, until the channel is over.
async fn take(read: &mut ChannelReadHalf, sink: &mut (impl AsyncWrite + Unpin), ear: Option<&Ear>) {
    while let Some(message) = read.wait().await {
        match message {
            // With nobody there to read it, it is dropped, so that the server can go on to its end.
            ChannelMsg::Data { data } => {
                let _ = sink.write_all(&data).await;
            }
            // Standard error (RFC 4254 section 5.2) is shown in a terminal. In a stream of bytes it has
            // no place.
            ChannelMsg::ExtendedData { data, .. } => {
                if ear.is_some() {
                    let _ = sink.write_all(&data).await;
                }
            }
            ChannelMsg::Eof => {
                if ear.is_none() {
                    let _ = sink.shutdown().await;
                }
            }
            ChannelMsg::Close => {
                if let Some(ear) = ear {
                    ear.end.state().closed = true;
                }
                return;
            }
            ChannelMsg::Success => tell(ear, true),
            ChannelMsg::Failure => tell(ear, false),
            ChannelMsg::ExitStatus { exit_status } => note(ear, Exit::Status(exit_status)),
            ChannelMsg::ExitSignal { signal_name, .. } => {
                note(ear, Exit::Signal(Plain::new(signal(&signal_name))));
            }
            // A window russh has counted already, flow control of old terminals, and what only a server
            // gets.
            _ => {}
        }
    }
}

fn tell(ear: Option<&Ear>, answer: bool) {
    if let Some(ear) = ear {
        // More answers than there were requests are dropped.
        let _ = ear.replies.try_send(answer);
    }
}

fn note(ear: Option<&Ear>, exit: Exit) {
    if let Some(ear) = ear {
        ear.end.state().exit = Some(exit);
    }
}

/// A signal's name (RFC 4254 section 6.10); russh does not give it out.
fn signal(signal: &Sig) -> &str {
    match signal {
        Sig::ABRT => "ABRT",
        Sig::ALRM => "ALRM",
        Sig::FPE => "FPE",
        Sig::HUP => "HUP",
        Sig::ILL => "ILL",
        Sig::INT => "INT",
        Sig::KILL => "KILL",
        Sig::PIPE => "PIPE",
        Sig::QUIT => "QUIT",
        Sig::SEGV => "SEGV",
        Sig::TERM => "TERM",
        Sig::USR1 => "USR1",
        Sig::Custom(name) => name,
    }
}

/// From the stream into the channel, until the stream ends or the channel takes no more.
async fn give(source: &mut (impl AsyncRead + Unpin), write: &ChannelWriteHalf<Msg>) {
    let mut writer = write.make_writer();
    // What the user types is among it.
    let mut piece = Zeroizing::new(vec![0_u8; PIECE]);
    loop {
        match source.read(&mut piece).await {
            Ok(0) | Err(_) => {
                let _ = write.eof().await;
                return;
            }
            Ok(len) => {
                let bytes = piece.get(..len).unwrap_or_default();
                if writer.write_all(bytes).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// What to open.
enum What {
    Session,
    DirectTcpIp {
        host: String,
        port: u16,
        from: (String, u16),
    },
}

/// Why a server did not do something.
pub(crate) fn refused(error: &russh::Error) -> ChannelRefused {
    match error {
        russh::Error::ChannelOpenFailure(why) => match why {
            ChannelOpenFailure::AdministrativelyProhibited => ChannelRefused::Prohibited,
            ChannelOpenFailure::ConnectFailed => ChannelRefused::ConnectFailed,
            ChannelOpenFailure::UnknownChannelType => ChannelRefused::UnknownType,
            ChannelOpenFailure::ResourceShortage => ChannelRefused::Shortage,
            ChannelOpenFailure::Other { .. } => ChannelRefused::Other,
        },
        russh::Error::RequestDenied => ChannelRefused::Prohibited,
        russh::Error::Disconnect
        | russh::Error::SendError
        | russh::Error::RecvError
        | russh::Error::HUP => ChannelRefused::NoConnection,
        _ => ChannelRefused::Other,
    }
}

/// Opens channels on the connection there is at the moment. A clone opens on the same one, and all of
/// them on the next one after a reconnect.
#[derive(Clone)]
pub struct Opener {
    line: watch::Receiver<Option<Line>>,
}

impl Opener {
    pub(crate) fn new(line: watch::Receiver<Option<Line>>) -> Self {
        Self { line }
    }

    /// The connection of the moment.
    pub(crate) fn line(&self) -> Option<Line> {
        self.line.borrow().clone()
    }

    /// The next connection, or that there is none any more. `None` if there never will be one.
    pub(crate) async fn changed(&mut self) -> Option<Option<Line>> {
        self.line.changed().await.ok()?;
        Some(self.line.borrow_and_update().clone())
    }

    /// The connection, as of the last [`changed`](Self::changed).
    pub(crate) fn seen(&mut self) -> Option<Line> {
        self.line.borrow_and_update().clone()
    }

    async fn open(line: &Line, what: What) -> Result<Channel<Msg>, ChannelRefused> {
        let (give, got) = oneshot::channel();
        let handle = Arc::clone(&line.handle);
        // In a task of its own: a channel that is confirmed after nobody waits for it is closed, and does
        // not stay open on the server.
        tokio::spawn(async move {
            let opening = async {
                match what {
                    What::Session => handle.channel_open_session().await,
                    What::DirectTcpIp { host, port, from } => {
                        let (address, from_port) = from;
                        handle
                            .channel_open_direct_tcpip(
                                host,
                                u32::from(port),
                                address,
                                u32::from(from_port),
                            )
                            .await
                    }
                }
            };
            let Ok(opened) = timeout(LATE, opening).await else {
                return;
            };
            if let Err(Ok(late)) = give.send(opened) {
                let _ = timeout(GRACE, late.close()).await;
            }
        });
        tokio::select! {
            opened = timeout(CHANNEL_TIME, got) => match opened {
                Ok(Ok(Ok(channel))) => Ok(channel),
                Ok(Ok(Err(error))) => Err(refused(&error)),
                Ok(Err(_)) => Err(ChannelRefused::NoConnection),
                Err(_) => Err(ChannelRefused::TooSlow),
            },
            () = line.over.wait() => Err(ChannelRefused::NoConnection),
        }
    }

    /// Has the server connect to `host`, which it looks up itself, and gives the connection
    /// (`direct-tcpip`, RFC 4254 section 7.2). `from` is who wants it, for the server's log.
    ///
    /// # Errors
    ///
    /// Why not. [`ChannelRefused::TooSlow`] after 15 s.
    pub async fn direct_tcpip(
        &self,
        host: &str,
        port: u16,
        from: (&str, u16),
    ) -> Result<Pumped, ChannelRefused> {
        let line = self.line().ok_or(ChannelRefused::NoConnection)?;
        let what = What::DirectTcpIp {
            host: host.to_owned(),
            port,
            from: (from.0.to_owned(), from.1),
        };
        let channel = Self::open(&line, what).await?;
        Ok(pumped(channel, line.over))
    }

    /// Starts one of the server's subsystems, such as `sftp` (RFC 4254 section 6.5).
    ///
    /// # Errors
    ///
    /// Why not; [`ChannelRefused::Prohibited`] if the server has none of this name.
    pub async fn subsystem(&self, name: &str) -> Result<Pumped, ChannelRefused> {
        let line = self.line().ok_or(ChannelRefused::NoConnection)?;
        let (mut read, write) = Self::open(&line, What::Session).await?.split();
        let answer = async {
            write
                .request_subsystem(true, name)
                .await
                .map_err(|error| refused(&error))?;
            loop {
                match read.wait().await {
                    Some(ChannelMsg::Success) => return Ok(()),
                    Some(ChannelMsg::Failure) => return Err(ChannelRefused::Prohibited),
                    // Nothing may be said before the answer.
                    Some(ChannelMsg::Data { .. } | ChannelMsg::Close) => {
                        return Err(ChannelRefused::Other);
                    }
                    Some(_) => {}
                    None => return Err(ChannelRefused::NoConnection),
                }
            }
        };
        let answered = tokio::select! {
            answered = timeout(CHANNEL_TIME, answer) => {
                answered.unwrap_or(Err(ChannelRefused::TooSlow))
            }
            () = line.over.wait() => Err(ChannelRefused::NoConnection),
        };
        if let Err(why) = answered {
            close(&write).await;
            return Err(why);
        }
        Ok(start(read, Arc::new(write), line.over, QUEUE, None))
    }

    /// Opens a channel for a shell, without any request yet.
    pub(crate) async fn shell(line: &Line) -> Result<Shell, ChannelRefused> {
        let channel = Self::open(line, What::Session).await?;
        Ok(shell(channel, line.over.clone()))
    }

    /// Has the server listen on its own `host` and `port`, or stop (RFC 4254 section 7.1). What connects
    /// there comes as [`Incoming::Forwarded`].
    ///
    /// # Errors
    ///
    /// Why not; [`ChannelRefused::Prohibited`] if the server refused, which has no reason with it.
    pub async fn forward(&self, host: &str, port: u16, on: bool) -> Result<(), ChannelRefused> {
        let line = self.line().ok_or(ChannelRefused::NoConnection)?;
        let asking = async {
            if on {
                let bound = line.handle.tcpip_forward(host, u32::from(port)).await;
                bound.map(|_| ())
            } else {
                line.handle
                    .cancel_tcpip_forward(host, u32::from(port))
                    .await
            }
        };
        tokio::select! {
            answered = timeout(CHANNEL_TIME, asking) => match answered {
                Ok(answer) => answer.map_err(|error| refused(&error)),
                Err(_) => Err(ChannelRefused::TooSlow),
            },
            () = line.over.wait() => Err(ChannelRefused::NoConnection),
        }
    }
}

impl std::fmt::Debug for Opener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opener")
            .field("connected", &self.line.borrow().is_some())
            .finish()
    }
}

/// A channel the server wants to open. All of it is the server's word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A connection to an address the server listens on for us.
    Forwarded {
        /// The address, as the server spells it.
        address: String,
        /// The port.
        port: u16,
    },
    /// To the user's SSH agent.
    Agent,
    /// To the user's X server.
    X11,
}

impl Incoming {
    /// Its kind, for the log.
    pub fn kind(&self) -> ChannelKind {
        match self {
            Incoming::Forwarded { .. } => ChannelKind::ForwardedTcpIp,
            Incoming::Agent => ChannelKind::Agent,
            Incoming::X11 => ChannelKind::X11,
        }
    }
}

/// A channel the server wants, and the answer to it. Dropped without one, it is refused.
#[derive(Debug)]
pub struct Offered {
    /// What it is.
    pub what: Incoming,
    /// The answer.
    pub reply: Reply,
}

/// The answer to an [`Offered`] channel.
pub struct Reply {
    handle: ChannelOpenHandle,
    channel: Channel<Msg>,
    over: Over,
}

impl Reply {
    pub(crate) fn new(handle: ChannelOpenHandle, channel: Channel<Msg>, over: Over) -> Self {
        Self {
            handle,
            channel,
            over,
        }
    }

    /// Opens it.
    ///
    /// # Errors
    ///
    /// The connection is over.
    pub async fn accept(self) -> Result<Pumped, Gone> {
        if *self.over.0.borrow() {
            return Err(Gone);
        }
        self.handle.accept().await;
        Ok(pumped(self.channel, self.over))
    }

    /// Refuses it, with the reason the server is told (RFC 4254 section 5.1).
    pub fn reject(self, why: ChannelRefused) {
        let why = match why {
            ChannelRefused::ConnectFailed
            | ChannelRefused::NoConnection
            | ChannelRefused::TooSlow => ChannelOpenFailure::ConnectFailed,
            ChannelRefused::UnknownType => ChannelOpenFailure::UnknownChannelType,
            ChannelRefused::Shortage => ChannelOpenFailure::ResourceShortage,
            ChannelRefused::Prohibited | ChannelRefused::Other => {
                ChannelOpenFailure::AdministrativelyProhibited
            }
        };
        // Done at its first poll: it only puts the answer into a queue without an end.
        let _ = poll_once(pin!(self.handle.reject(why)));
    }
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_have_their_reasons() {
        let failure = |why| refused(&russh::Error::ChannelOpenFailure(why));
        assert_eq!(
            failure(ChannelOpenFailure::AdministrativelyProhibited),
            ChannelRefused::Prohibited
        );
        assert_eq!(
            failure(ChannelOpenFailure::ConnectFailed),
            ChannelRefused::ConnectFailed
        );
        assert_eq!(
            failure(ChannelOpenFailure::Other {
                code: 77,
                reason: "made up".to_owned()
            }),
            ChannelRefused::Other
        );
        assert_eq!(
            refused(&russh::Error::Disconnect),
            ChannelRefused::NoConnection
        );
        assert_eq!(
            refused(&russh::Error::RequestDenied),
            ChannelRefused::Prohibited
        );
    }

    #[tokio::test]
    async fn the_end_is_also_when_nobody_is_left_to_say_it() {
        let (said, over) = Over::new();
        let _ = said.send(true);
        over.wait().await;
        let (said, over) = Over::new();
        drop(said);
        over.wait().await;
    }
}
