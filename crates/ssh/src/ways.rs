//! Ways to the next hop: the server connects to it, and what goes through is the next worker's own SSH,
//! which this one cannot read (docs/SSH.md section 6.1).

use asya_connect_ipc::SocketId;
use asya_connect_ssh_wire::{ChannelRefused, SshEvent};
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional_with_sizes};
use tokio::task::JoinSet;

use crate::Out;
use crate::channels::Opener;

/// The most ways at once. A hop's worker has files for no more; the main process makes a second hop for
/// the next one.
pub(crate) const MAX_WAYS: usize = 32;

/// Who the server is told wants the connection (RFC 4254 section 7.2), as OpenSSH says it for `-J` and
/// `-W`: there is no program with an address.
const FROM: (&str, u16) = ("127.0.0.1", 65535);

/// What is copied at once, each way.
const PIECE: usize = 32 * 1024;

/// The ways of a session. Dropped, all of them end.
pub(crate) struct Ways {
    out: Out,
    opener: Opener,
    running: JoinSet<()>,
}

impl Ways {
    pub(crate) fn new(out: Out, opener: Opener) -> Self {
        Self {
            out,
            opener,
            running: JoinSet::new(),
        }
    }

    /// Opens a way. Its failure is said, and never ends the connection.
    pub(crate) async fn open<S>(&mut self, id: SocketId, stream: Option<S>, host: String, port: u16)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        while self.running.try_join_next().is_some() {}
        let why = match stream {
            None => ChannelRefused::Other,
            Some(_) if self.running.len() >= MAX_WAYS => ChannelRefused::Shortage,
            Some(stream) => {
                let (out, opener) = (self.out.clone(), self.opener.clone());
                self.running.spawn(way(id, stream, host, port, opener, out));
                return;
            }
        };
        let _ = self.out.send(SshEvent::WayFailed { stream: id, why }).await;
    }
}

async fn way<S>(id: SocketId, mut stream: S, host: String, port: u16, opener: Opener, out: Out)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut channel = match opener.direct_tcpip(&host, port, FROM).await {
        Ok(channel) => channel,
        Err(why) => {
            let _ = out.send(SshEvent::WayFailed { stream: id, why }).await;
            return;
        }
    };
    if out.send(SshEvent::WayOpen { stream: id }).await.is_err() {
        return;
    }
    // Half closes are passed on. An error is the end of one side, and then both are closed: what is
    // behind sees it as its own connection ending.
    let _ = copy_bidirectional_with_sizes(&mut stream, &mut channel, PIECE, PIECE).await;
}
