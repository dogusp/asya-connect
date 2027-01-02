//! A whole session: it takes the commands, gives each to the part it is for, and knows which connection is
//! the one of now.

use std::collections::HashMap;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use asya_connect_ipc::{ReceivedExtra, SocketId};
use asya_connect_ssh_wire::{
    Attempt, ChannelRefused, Connect, FileCommand, FileEvent, FileFailure, HandshakeProblem, Lost,
    Method, NoSftp, NoteCode, SshCommand, SshEvent, TunnelKey,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use crate::auth::{Reply, Try};
use crate::channels::{Offered, Opener};
use crate::connection::{self, OFFERED, Order, Surroundings};
use crate::counted::Meter;
use crate::now::Pace;
use crate::streams::Streams;
use crate::terminal::Terminals;
use crate::ways::Ways;
use crate::{Link, Out};

/// Events that wait for the link.
const EVENTS: usize = 64;

/// Commands that wait for a connection, which takes them at once but while it says something itself.
const ORDERS: usize = 32;

/// How long the last events may take after the commands ended.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// How long a connection may take to say goodbye then. It limits itself to less.
const PARTING: Duration = Duration::from_secs(5);

pub(crate) async fn run<S>(
    link: impl Link,
    commands: mpsc::Receiver<(SshCommand, ReceivedExtra)>,
    streams: Streams<S>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (out, mut events) = mpsc::channel(EVENTS);
    // Beside the session and not in it: what the link holds up never stands between two commands.
    let forward = async {
        while let Some(event) = events.recv().await {
            if link.send(event).await.is_err() {
                return;
            }
        }
    };
    let mut forward = pin!(forward);
    let session = Session::new(out, streams).serve(commands);
    tokio::select! {
        () = &mut forward => return,
        () = session => {}
    }
    let _ = timeout(LAST_WORDS, forward).await;
}

/// The connection that is being made or there.
struct Current {
    attempt: Attempt,
    orders: mpsc::Sender<Order>,
}

struct Session<S> {
    out: Out,
    streams: Streams<S>,
    around: Arc<Surroundings>,
    offered: mpsc::Receiver<Offered>,
    current: Option<Current>,
    /// At most one; aborted with the session.
    connection: JoinSet<Lost>,
    /// Why there is to be no further connection.
    barred: Option<Lost>,
    terminals: Terminals,
    ways: Ways,
    tunnels: HashMap<TunnelKey, Pace>,
    refused: Pace,
}

/// Whether something was at the other end that is not to be met again by this process.
fn bars(why: &Lost) -> bool {
    matches!(
        why,
        Lost::Protocol
            | Lost::Handshake(
                HandshakeProblem::HostKeyRefused
                    | HandshakeProblem::BadSignature
                    | HandshakeProblem::NotSsh
            )
    )
}

impl<S> Session<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn new(out: Out, streams: Streams<S>) -> Self {
        let (line, lines) = watch::channel(None);
        let (offers, offered) = mpsc::channel(OFFERED);
        let opener = Opener::new(lines);
        Self {
            streams,
            around: Arc::new(Surroundings {
                out: out.clone(),
                line,
                offered: offers,
            }),
            offered,
            current: None,
            connection: JoinSet::new(),
            barred: None,
            terminals: Terminals::new(out.clone(), opener.clone()),
            ways: Ways::new(out.clone(), opener),
            tunnels: HashMap::new(),
            refused: Pace::new(Duration::from_secs(1)),
            out,
        }
    }

    async fn serve(mut self, mut commands: mpsc::Receiver<(SshCommand, ReceivedExtra)>) {
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some((command, extra)) => self.take(command, extra).await,
                    None => break,
                },
                Some(ended) = self.connection.join_next() => {
                    // Only a fault of ours can end the task itself.
                    self.lost(ended.unwrap_or(Lost::Protocol)).await;
                }
                Some(offered) = self.offered.recv() => self.offered(offered).await,
            }
        }
        // It sees that nobody commands it any more, and says goodbye.
        self.current = None;
        if let Ok(Some(_)) = timeout(PARTING, self.connection.join_next()).await {
            self.terminals.settle().await;
        }
    }

    async fn say(&self, event: SshEvent) {
        // With nobody to hear it, `run` ends at the same moment.
        let _ = self.out.send(event).await;
    }

    async fn lost(&mut self, why: Lost) {
        let Some(current) = self.current.take() else {
            return;
        };
        if bars(&why) {
            self.barred = Some(why.clone());
        }
        self.terminals.settle().await;
        self.say(SshEvent::Lost {
            attempt: current.attempt,
            why,
        })
        .await;
    }

    /// Nothing that a server wants to open has a taker yet, so it was never asked for.
    async fn offered(&mut self, offered: Offered) {
        let kind = offered.what.kind();
        offered.reply.reject(ChannelRefused::Prohibited);
        if self.refused.may(Instant::now()) {
            self.say(SshEvent::Note {
                code: NoteCode::ChannelRefusedByUs(kind),
            })
            .await;
        }
    }

    /// Gives an order to the connection, if it is for the one of now.
    async fn order(&self, attempt: Option<Attempt>, order: Order) {
        if let Some(current) = &self.current
            && attempt.is_none_or(|attempt| attempt == current.attempt)
        {
            // It ended meanwhile, which is told by itself.
            let _ = current.orders.send(order).await;
        }
    }

    async fn take(&mut self, command: SshCommand, extra: ReceivedExtra) {
        match command {
            SshCommand::Connect(connect) => self.connect(connect).await,
            SshCommand::HostKey { attempt, accepted } => {
                self.order(Some(attempt), Order::HostKey(accepted)).await;
            }
            SshCommand::SignIn {
                attempt,
                step,
                user,
                method,
            } => {
                let order = match (method == Method::Password, secret(extra)) {
                    (false, Some(none)) if none.is_empty() => Some(none),
                    (true, Some(password)) if !password.is_empty() => Some(password),
                    _ => None,
                }
                // Something that does not belong together is never tried.
                .map_or(Order::Disconnect, |password| {
                    Order::SignIn(Try {
                        attempt,
                        step,
                        user: user.as_str().to_owned(),
                        method,
                        password,
                    })
                });
                self.order(Some(attempt), order).await;
            }
            SshCommand::Signed {
                attempt,
                step,
                signature,
            } => {
                let reply = Reply::Signed { step, signature };
                self.order(Some(attempt), Order::Reply(reply)).await;
            }
            SshCommand::Answers {
                attempt,
                step,
                lengths,
            } => {
                let order = secret(extra).map_or(Order::Disconnect, |text| {
                    Order::Reply(Reply::Answers {
                        step,
                        lengths: lengths.into_inner(),
                        text,
                    })
                });
                self.order(Some(attempt), order).await;
            }
            SshCommand::AskRsaHash { attempt } => {
                self.order(Some(attempt), Order::AskRsaHash).await;
            }
            SshCommand::ProveHostKey { key } => self.order(None, Order::Prove(key)).await,
            SshCommand::Probe { seconds } => self.order(None, Order::Probe(seconds)).await,
            SshCommand::Disconnect => self.order(None, Order::Disconnect).await,

            SshCommand::OpenTerminal { terminal, options } => {
                self.terminals.open(terminal, options).await;
            }
            SshCommand::Terminal { terminal, command } => {
                self.terminals.command(terminal, command).await;
            }
            SshCommand::SaveOutput { terminal } => match extra {
                ReceivedExtra::File(file) => self.terminals.save(terminal, file).await,
                _ => {
                    self.say(SshEvent::OutputSaved {
                        terminal,
                        result: Err(FileFailure::NotAFile),
                    })
                    .await;
                }
            },
            SshCommand::CloseTerminal { terminal } => self.terminals.close(terminal).await,

            SshCommand::OpenWay { stream, host, port } => {
                let given = self.streams.take(stream);
                self.ways
                    .open(stream, given, host.as_str().to_owned(), port)
                    .await;
            }

            // What follows is not in this crate yet, and is refused.
            SshCommand::TunnelConnection { tunnel, stream, .. } => {
                // Dropped, which closes the program's connection.
                drop(self.streams.take(stream));
                let pace = self
                    .tunnels
                    .entry(tunnel)
                    .or_insert_with(|| Pace::new(Duration::from_secs(1)));
                if pace.may(Instant::now()) {
                    self.say(SshEvent::TunnelFailed {
                        tunnel,
                        why: ChannelRefused::Other,
                    })
                    .await;
                }
            }
            SshCommand::OpenRemote { tunnel, .. } | SshCommand::CloseRemote { tunnel } => {
                self.say(SshEvent::Remote {
                    tunnel,
                    open: false,
                })
                .await;
            }
            // Answers to what was never asked. A connection among them is closed.
            SshCommand::Given { stream, .. } => {
                drop(stream.and_then(|stream| self.streams.take(stream)));
            }
            SshCommand::AgentAnswer { .. } => {}
            SshCommand::Files(command) => self.files(&command).await,
        }
    }

    async fn files(&self, command: &FileCommand) {
        let event = match (command, command.job()) {
            (FileCommand::Stop { .. }, _) => return,
            (_, Some(job)) => FileEvent::Trouble {
                job,
                what: FileFailure::NotSupported,
                bytes: 0,
                partial: None,
            },
            (_, None) => FileEvent::Failed {
                why: NoSftp::Refused,
            },
        };
        self.say(SshEvent::Files(event)).await;
    }

    async fn connect(&mut self, connect: Connect) {
        let attempt = connect.attempt;
        let meter = Meter::new();
        let stream: SocketId = connect.stream;
        let stream = self.streams.take_watched(stream, &meter);
        if let Some(before) = self.current.take() {
            // Another one before the last was lost: the last one ends now.
            self.connection.shutdown().await;
            self.around.line.send_replace(None);
            self.say(SshEvent::Lost {
                attempt: before.attempt,
                why: Lost::Closed,
            })
            .await;
        }
        let why = match (&self.barred, stream) {
            (Some(why), _) => why.clone(),
            (None, None) => Lost::Closed,
            (None, Some(stream)) => {
                let (orders, taken) = mpsc::channel(ORDERS);
                let around = Arc::clone(&self.around);
                self.connection.spawn(async move {
                    connection::run(connect, stream, meter, taken, &around).await
                });
                self.current = Some(Current { attempt, orders });
                return;
            }
        };
        self.say(SshEvent::Lost { attempt, why }).await;
    }
}

/// The secret beside a command, empty if there was none. `None` if it could not be read, or a file was
/// there.
fn secret(extra: ReceivedExtra) -> Option<Zeroizing<Vec<u8>>> {
    match extra {
        ReceivedExtra::Nothing => Some(Zeroizing::new(Vec::new())),
        ReceivedExtra::Secret(secret) => secret.read_and_wipe().ok(),
        ReceivedExtra::File(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_ssh_wire::AlgorithmKind;

    use super::*;

    #[test]
    fn only_what_may_have_been_an_attacker_bars_the_way() {
        for why in [
            Lost::Protocol,
            Lost::Handshake(HandshakeProblem::HostKeyRefused),
            Lost::Handshake(HandshakeProblem::BadSignature),
            Lost::Handshake(HandshakeProblem::NotSsh),
        ] {
            assert!(bars(&why), "{why:?}");
        }
        for why in [
            Lost::Closed,
            Lost::Reset,
            Lost::TimedOut,
            Lost::Silent,
            Lost::Handshake(HandshakeProblem::TooSlow),
            Lost::Handshake(HandshakeProblem::NoCommonAlgorithm(AlgorithmKind::Cipher)),
        ] {
            assert!(!bars(&why), "{why:?}");
        }
    }
}
