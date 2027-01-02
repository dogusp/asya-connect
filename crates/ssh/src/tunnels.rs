//! Tunnels: connections that go through the server to somewhere else (docs/SSH.md section 10).
//!
//! - **Local and SOCKS**: the main process listens and hands over what connects. The server makes the
//!   connection, and looks up the name itself.
//! - **Remote**: the server listens. What it sends is matched with the tunnels it was asked for, and the main
//!   process is told **only which tunnel** it is: it connects to what the user wrote there, and to nothing
//!   that a server, or this process, could name.
//!
//! A tunnel that fails ends nothing but the one connection.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use asya_connect_ssh_wire::{
    ChannelKind, ChannelRefused, MAX_TUNNELS, NoteCode, SshEvent, TunnelKey, TunnelTo, Wanted,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, copy_bidirectional_with_sizes};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::Out;
use crate::asks::Asks;
use crate::channels::{Opener, Pumped, Reply};
use crate::now::Pace;
use crate::socks;

/// The most connections at once, of all tunnels.
const MAX_CONNECTIONS: usize = 256;

/// The most questions for a remote tunnel's target that are open.
pub(crate) const MAX_ASKS: usize = 32;

/// How long the main process may take to connect to a target. It gives itself 10 s.
const ANSWER: Duration = Duration::from_secs(20);

/// What a tunnel says of itself, it says once in this time.
const PACE: Duration = Duration::from_secs(1);

/// What is copied at once, each way.
const PIECE: usize = 32 * 1024;

/// Changes of what the server listens for that wait for their turn.
const CHANGES: usize = 4 * MAX_TUNNELS as usize;

/// What is known of one tunnel.
#[derive(Default)]
struct Tally {
    connections: u16,
    bytes: u64,
    /// One of the two since they were last told.
    changed: bool,
    failures: Option<Pace>,
}

/// What is known of all tunnels.
#[derive(Default)]
struct Board {
    tunnels: Mutex<HashMap<TunnelKey, Tally>>,
    news: Notify,
}

impl Board {
    fn tunnels(&self) -> MutexGuard<'_, HashMap<TunnelKey, Tally>> {
        self.tunnels.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn change(&self, tunnel: TunnelKey, change: impl FnOnce(&mut Tally)) {
        let was_changed = {
            let mut tunnels = self.tunnels();
            let tally = tunnels.entry(tunnel).or_default();
            change(tally);
            std::mem::replace(&mut tally.changed, true)
        };
        if !was_changed {
            self.news.notify_one();
        }
    }

    /// Whether a failure of this tunnel may be told now.
    fn may_tell_failure(&self, tunnel: TunnelKey) -> bool {
        let mut tunnels = self.tunnels();
        let tally = tunnels.entry(tunnel).or_default();
        let pace = tally.failures.get_or_insert_with(|| Pace::new(PACE));
        pace.may(Instant::now())
    }

    /// What changed since the last time.
    fn take_news(&self) -> Vec<SshEvent> {
        let mut tunnels = self.tunnels();
        let mut news = Vec::new();
        for (tunnel, tally) in tunnels.iter_mut() {
            if std::mem::take(&mut tally.changed) {
                news.push(SshEvent::Traffic {
                    tunnel: *tunnel,
                    connections: tally.connections,
                    bytes: tally.bytes,
                });
            }
        }
        news
    }
}

/// Tells what goes through the tunnels, when it changed and not too often.
async fn tell(board: Arc<Board>, out: Out) {
    loop {
        board.news.notified().await;
        for event in board.take_news() {
            if out.send(event).await.is_err() {
                return;
            }
        }
        sleep(PACE).await;
    }
}

/// One connection of a tunnel, for as long as it is there.
struct Place {
    board: Arc<Board>,
    tunnel: TunnelKey,
}

impl Place {
    fn new(board: &Arc<Board>, tunnel: TunnelKey) -> Self {
        board.change(tunnel, |tally| {
            tally.connections = tally.connections.saturating_add(1);
        });
        Self {
            board: Arc::clone(board),
            tunnel,
        }
    }

    fn moved(&self, bytes: usize) {
        if bytes > 0 {
            self.board.change(self.tunnel, |tally| {
                tally.bytes = tally.bytes.saturating_add(bytes as u64);
            });
        }
    }

    async fn failed(&self, why: ChannelRefused, out: &Out) {
        say_failed(&self.board, self.tunnel, why, out).await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.board.change(self.tunnel, |tally| {
            tally.connections = tally.connections.saturating_sub(1);
        });
    }
}

async fn say_failed(board: &Board, tunnel: TunnelKey, why: ChannelRefused, out: &Out) {
    if board.may_tell_failure(tunnel) {
        let _ = out.send(SshEvent::TunnelFailed { tunnel, why }).await;
    }
}

/// The stream on this side, counted.
struct Tallied<'a, S> {
    stream: S,
    place: &'a Place,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tallied<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        self.place.moved(buf.filled().len().saturating_sub(before));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tallied<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        self.place.moved(written);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Copies both ways, and passes each end on by itself. It is over when both ended, when one broke, and a
/// moment after the connection to the server was lost, as the program here would wait for ever.
async fn join<S>(place: &Place, stream: S, mut channel: Pumped)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let over = channel.over();
    let mut stream = Tallied { stream, place };
    tokio::select! {
        _ = copy_bidirectional_with_sizes(&mut stream, &mut channel, PIECE, PIECE) => {}
        () = over.past() => {}
    }
}

/// Something the server listens for, or was asked to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listening {
    tunnel: TunnelKey,
    host: String,
    port: u16,
}

/// What the server listens for. Clones are the same.
#[derive(Clone, Default)]
struct Table(Arc<Mutex<Vec<Listening>>>);

impl Table {
    fn all(&self) -> MutexGuard<'_, Vec<Listening>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, listening: Listening) {
        let mut all = self.all();
        all.retain(|known| known.tunnel != listening.tunnel);
        all.push(listening);
    }

    fn remove(&self, tunnel: TunnelKey) {
        self.all().retain(|known| known.tunnel != tunnel);
    }

    fn has(&self, listening: &Listening) -> bool {
        self.all().contains(listening)
    }

    /// The tunnel that the server means. The port is what it listens on. The address it may spell in its own
    /// way, which is clear enough while only one tunnel has the port.
    fn find(&self, address: &str, port: u16) -> Option<TunnelKey> {
        let all = self.all();
        let mut at_port = all.iter().filter(|known| known.port == port);
        let exact = at_port
            .clone()
            .find(|known| known.host.eq_ignore_ascii_case(address));
        match (exact, at_port.next(), at_port.next()) {
            (Some(known), ..) | (None, Some(known), None) => Some(known.tunnel),
            _ => None,
        }
    }
}

/// A change of what the server listens for.
struct Change {
    listening: Listening,
    on: bool,
}

/// Makes one change after the other, so that on and off of one tunnel never overtake each other.
async fn change_all(mut changes: mpsc::Receiver<Change>, table: Table, opener: Opener, out: Out) {
    while let Some(Change { listening, on }) = changes.recv().await {
        let Listening { tunnel, host, port } = &listening;
        let open = if on {
            // Before the server is asked: a connection can come right after its answer.
            table.put(listening.clone());
            let asked = opener.forward(host, *port, true).await;
            if asked.is_err() {
                table.remove(*tunnel);
            }
            // The connection may be lost by now, or the tunnel closed again.
            asked.is_ok() && table.has(&listening)
        } else {
            table.remove(*tunnel);
            // If the server does not take it back, what it sends is refused all the same.
            let _ = opener.forward(host, *port, false).await;
            false
        };
        let tunnel = *tunnel;
        if out.send(SshEvent::Remote { tunnel, open }).await.is_err() {
            return;
        }
    }
}

/// All tunnels of a session.
pub(crate) struct Tunnels<S> {
    out: Out,
    opener: Opener,
    board: Arc<Board>,
    table: Table,
    /// What each tunnel was last opened with, to close it.
    asked: HashMap<TunnelKey, Listening>,
    changes: mpsc::Sender<Change>,
    /// Streams to what the remote tunnels lead to.
    asks: Asks<Option<S>>,
    connections: JoinSet<()>,
    /// What runs for as long as the session.
    _always: JoinSet<()>,
}

impl<S> Tunnels<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Starts tasks, so there has to be a runtime.
    pub(crate) fn new(out: Out, opener: Opener, asks: Asks<Option<S>>) -> Self {
        let board = Arc::new(Board::default());
        let table = Table::default();
        let (changes, taken) = mpsc::channel(CHANGES);
        let mut always = JoinSet::new();
        always.spawn(tell(Arc::clone(&board), out.clone()));
        always.spawn(change_all(
            taken,
            table.clone(),
            opener.clone(),
            out.clone(),
        ));
        Self {
            out,
            opener,
            board,
            table,
            asked: HashMap::new(),
            changes,
            asks,
            connections: JoinSet::new(),
            _always: always,
        }
    }

    fn is_full(&mut self) -> bool {
        while self.connections.try_join_next().is_some() {}
        self.connections.len() >= MAX_CONNECTIONS
    }

    /// A program on this computer connected to a tunnel.
    pub(crate) async fn connect(
        &mut self,
        tunnel: TunnelKey,
        stream: Option<S>,
        from: (String, u16),
        to: TunnelTo,
    ) {
        let why = match stream {
            None => ChannelRefused::Other,
            // Dropped, which closes the program's connection.
            Some(_) if self.is_full() => ChannelRefused::Shortage,
            Some(stream) => {
                let place = Place::new(&self.board, tunnel);
                let (opener, out) = (self.opener.clone(), self.out.clone());
                self.connections
                    .spawn(outgoing(place, stream, from, to, opener, out));
                return;
            }
        };
        say_failed(&self.board, tunnel, why, &self.out).await;
    }

    /// Has the server listen.
    pub(crate) async fn open(&mut self, tunnel: TunnelKey, host: String, port: u16) {
        let listening = Listening { tunnel, host, port };
        self.asked.insert(tunnel, listening.clone());
        // Port 0 leaves the choice to the server, and nobody has a word for what it chose.
        self.change(listening, port != 0).await;
    }

    /// Has it listen no more. What is connected stays.
    pub(crate) async fn close(&mut self, tunnel: TunnelKey) {
        self.table.remove(tunnel);
        match self.asked.remove(&tunnel) {
            Some(listening) => self.change(listening, false).await,
            None => self.say_closed(tunnel).await,
        }
    }

    async fn change(&self, listening: Listening, on: bool) {
        let tunnel = listening.tunnel;
        // Not waited for: a server that answers nothing would hold up the whole session.
        if self.changes.try_send(Change { listening, on }).is_err() {
            self.say_closed(tunnel).await;
        }
    }

    async fn say_closed(&self, tunnel: TunnelKey) {
        let open = false;
        let _ = self.out.send(SshEvent::Remote { tunnel, open }).await;
    }

    /// The connection is lost: its server listens for nothing any more.
    pub(crate) fn lost(&mut self) {
        self.table.all().clear();
        self.asked.clear();
    }

    /// The server says that something connected to what it listens for.
    ///
    /// # Errors
    ///
    /// What the log is to say of a channel that was refused.
    pub(crate) fn offered(
        &mut self,
        reply: Reply,
        address: &str,
        port: u16,
    ) -> Result<(), NoteCode> {
        let Some(tunnel) = self.table.find(address, port) else {
            reply.reject(ChannelRefused::Prohibited);
            return Err(NoteCode::ForwardWithoutTunnel);
        };
        let asked = if self.is_full() {
            None
        } else {
            self.asks.open()
        };
        let Some((request, given)) = asked else {
            reply.reject(ChannelRefused::Shortage);
            return Err(NoteCode::ChannelRefusedByUs(ChannelKind::ForwardedTcpIp));
        };
        let place = Place::new(&self.board, tunnel);
        let out = self.out.clone();
        self.connections.spawn(async move {
            let what = Wanted::RemoteTarget { tunnel };
            if out.send(SshEvent::Wants { request, what }).await.is_err() {
                return;
            }
            match timeout(ANSWER, given).await {
                // Only now, so that whoever connected there is refused if there is nobody here.
                Ok(Ok(Some(stream))) => {
                    if let Ok(channel) = reply.accept().await {
                        join(&place, stream, channel).await;
                    }
                }
                _ => reply.reject(ChannelRefused::ConnectFailed),
            }
        });
        Ok(())
    }
}

/// A connection from a program here to somewhere behind the server.
async fn outgoing<S>(
    place: Place,
    mut stream: S,
    from: (String, u16),
    to: TunnelTo,
    opener: Opener,
    out: Out,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let from = (from.0.as_str(), from.1);
    match to {
        TunnelTo::Fixed { host, port } => match opener.direct_tcpip(&host, port, from).await {
            Ok(channel) => join(&place, stream, channel).await,
            Err(why) => {
                drop(stream);
                place.failed(why, &out).await;
            }
        },
        TunnelTo::Socks => {
            let Some((target, early)) = socks::hear(&mut stream).await else {
                return;
            };
            match opener.direct_tcpip(&target.host, target.port, from).await {
                Ok(mut channel) => {
                    if socks::grant(&mut stream, &target).await.is_ok()
                        && channel.write_all(&early).await.is_ok()
                    {
                        place.moved(early.len());
                        join(&place, stream, channel).await;
                    }
                }
                Err(why) => {
                    place.failed(why, &out).await;
                    socks::refuse(&mut stream, &target, why).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(tunnels: &[(u16, &str, u16)]) -> Table {
        let table = Table::default();
        for (tunnel, host, port) in tunnels {
            table.put(Listening {
                tunnel: TunnelKey(*tunnel),
                host: (*host).to_owned(),
                port: *port,
            });
        }
        table
    }

    #[test]
    fn a_tunnel_is_found_by_its_port_and_then_its_address() {
        let table = table(&[
            (1, "localhost", 8080),
            (2, "192.0.2.1", 9000),
            (3, "192.0.2.2", 9000),
        ]);
        let find = |address, port| table.find(address, port).map(|tunnel| tunnel.0);
        assert_eq!(find("LOCALHOST", 8080), Some(1));
        // Its own spelling, which can only mean one.
        assert_eq!(find("127.0.0.1", 8080), Some(1));
        assert_eq!(find("192.0.2.2", 9000), Some(3));
        assert_eq!(find("0.0.0.0", 9000), None);
        assert_eq!(find("localhost", 8081), None);
    }

    #[test]
    fn a_tunnel_is_in_the_table_once() {
        let table = table(&[(1, "localhost", 8080), (1, "localhost", 8081)]);
        assert_eq!(table.find("localhost", 8080), None);
        assert_eq!(table.find("localhost", 8081), Some(TunnelKey(1)));
        table.remove(TunnelKey(1));
        assert_eq!(table.find("localhost", 8081), None);
    }

    #[test]
    fn what_changed_is_told_once() {
        let board = Arc::new(Board::default());
        let tunnel = TunnelKey(3);
        let traffic = |connections, bytes| {
            vec![SshEvent::Traffic {
                tunnel,
                connections,
                bytes,
            }]
        };
        let first = Place::new(&board, tunnel);
        let second = Place::new(&board, tunnel);
        first.moved(100);
        assert_eq!(board.take_news(), traffic(2, 100));
        assert_eq!(board.take_news(), vec![]);
        first.moved(0);
        assert_eq!(board.take_news(), vec![]);
        drop(second);
        first.moved(1);
        assert_eq!(board.take_news(), traffic(1, 101));
    }

    #[tokio::test(start_paused = true)]
    async fn news_comes_once_a_second_at_most() {
        let board = Arc::new(Board::default());
        let (out, mut events) = mpsc::channel(8);
        tokio::spawn(tell(Arc::clone(&board), out));
        let place = Place::new(&board, TunnelKey(1));
        let start = Instant::now();
        for _ in 0..50 {
            place.moved(10);
            sleep(Duration::from_millis(50)).await;
        }
        let mut told = 0;
        while events.try_recv().is_ok() {
            told += 1;
        }
        assert!((2..=4).contains(&told), "{told} in {:?}", start.elapsed());
    }
}
