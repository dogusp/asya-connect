//! SSH in a session worker: between the channel to the main process and `asya_connect_ssh`, which knows
//! nothing of channels.
//!
//! The client runs on the session's one thread beside the lifecycle. What it says waits in a queue of one
//! until the loop has sent it, so a main process that reads slowly slows the client and the server down,
//! and fills no memory.

use std::pin::Pin;
use std::time::Duration;

use asya_connect_ipc::{
    AsyncWorkerEndpoint, BoundedString, FatalKind, FatalReport, MainCommand, ProtocolBytes,
    ReceivedExtra,
};
use asya_connect_ssh::{Gone, Link, Streams};
use asya_connect_ssh_wire::{SshCommand, SshEvent, WireError};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::report;

/// Commands that wait for the client.
const COMMANDS: usize = 64;

/// How long the client may say goodbye to the server after the main process asked for the end. Shorter
/// than what the main process waits before it ends this process (`Timeouts::shutdown_grace`, 2 s).
const LEAVING: Duration = Duration::from_millis(1500);

type Beside = (SshCommand, ReceivedExtra);

/// The client and the ways to it.
pub(super) struct Ssh {
    running: Pin<Box<dyn Future<Output = ()>>>,
    commands: mpsc::Sender<Beside>,
    /// One that did not fit. No other is taken from the channel before it is gone.
    held: Option<Beside>,
    events: mpsc::Receiver<Result<ProtocolBytes, WireError>>,
    streams: Streams,
}

/// What the client has for the loop.
pub(super) enum Turn {
    /// Nothing; look again.
    Again,
    /// To be sent.
    Say(ProtocolBytes),
    /// It cannot go on.
    Broken(FatalReport),
}

/// The client's way to the main process.
struct ToMain(mpsc::Sender<Result<ProtocolBytes, WireError>>);

impl Link for ToMain {
    async fn send(&self, event: SshEvent) -> Result<(), Gone> {
        self.0.send(event.encode()).await.map_err(|_| Gone)
    }
}

/// The main process sent what this worker cannot accept. It would be a fault in our own code, and there is
/// no guessing what was meant.
fn refused(error: &dyn std::error::Error) -> FatalReport {
    FatalReport {
        kind: FatalKind::Protocol,
        detail: report::detail(error),
    }
}

impl Ssh {
    pub(super) fn new() -> Self {
        let (commands, taken) = mpsc::channel(COMMANDS);
        let (say, events) = mpsc::channel(1);
        let streams = Streams::new();
        Self {
            running: Box::pin(asya_connect_ssh::run(ToMain(say), taken, streams.clone())),
            commands,
            held: None,
            events,
            streams,
        }
    }

    /// Whether the next command may be taken from the channel.
    pub(super) fn has_room(&self) -> bool {
        self.held.is_none()
    }

    /// Takes a command for the client; gives back one that is for somebody else.
    pub(super) fn take(
        &mut self,
        command: MainCommand,
    ) -> Result<Option<MainCommand>, FatalReport> {
        match command {
            MainCommand::Stream { id, stream, .. } => {
                self.streams
                    .put(id, stream)
                    .map_err(|error| refused(&error))?;
            }
            MainCommand::StreamEnded { id, why } => self.streams.ended(id, why),
            MainCommand::Protocol { message, extra } => {
                let command = SshCommand::decode(&message).map_err(|error| refused(&error))?;
                command
                    .check_companion(extra.carries())
                    .map_err(|error| refused(&error))?;
                // If there is no room, it is held; if nobody is there, the next turn says so.
                if let Err(mpsc::error::TrySendError::Full(command)) =
                    self.commands.try_send((command, extra))
                {
                    self.held = Some(command);
                }
            }
            other => return Ok(Some(other)),
        }
        Ok(None)
    }

    /// Lets the client run until it has something. Dropping the future loses nothing.
    pub(super) async fn turn(&mut self) -> Turn {
        let over = || {
            Turn::Broken(FatalReport {
                kind: FatalKind::Internal,
                detail: BoundedString::truncating("the SSH client ended by itself"),
            })
        };
        tokio::select! {
            // What was said goes before the end of who said it, and nothing is polled after that.
            biased;
            event = self.events.recv() => match event {
                Some(Ok(message)) => Turn::Say(message),
                Some(Err(error)) => Turn::Broken(FatalReport {
                    kind: FatalKind::Internal,
                    detail: report::detail(&error),
                }),
                None => over(),
            },
            permit = self.commands.reserve(), if self.held.is_some() => {
                if let (Ok(permit), Some(command)) = (permit, self.held.take()) {
                    permit.send(command);
                }
                Turn::Again
            }
            () = self.running.as_mut() => over(),
        }
    }

    /// Has the client end its connection in order, and sends what it still says.
    pub(super) async fn leave(self, endpoint: &mut AsyncWorkerEndpoint) {
        let Self {
            mut running,
            commands,
            held,
            mut events,
            streams: _streams,
        } = self;
        // The end of the commands is what tells it.
        drop((commands, held));
        let leaving = async {
            loop {
                tokio::select! {
                    biased;
                    event = events.recv() => match event {
                        Some(Ok(message)) if endpoint.protocol(message).await.is_ok() => {}
                        _ => return,
                    },
                    () = running.as_mut() => return,
                }
            }
        };
        // Too slow a goodbye is none: the connection closes with this process.
        let _ = timeout(LEAVING, leaving).await;
    }
}

/// [`Ssh::turn`] where there is SSH; else it never comes.
pub(super) async fn turn(ssh: &mut Option<Ssh>) -> Turn {
    match ssh {
        Some(ssh) => ssh.turn().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_ipc::{SocketId, StreamEnd};
    use asya_connect_ssh_wire::{ChannelRefused, TerminalId};

    use super::*;

    fn protocol(command: &SshCommand) -> MainCommand {
        MainCommand::Protocol {
            message: command.encode().unwrap(),
            extra: ReceivedExtra::Nothing,
        }
    }

    fn reason(result: Result<Option<MainCommand>, FatalReport>) -> String {
        let report = result.unwrap_err();
        assert_eq!(report.kind, FatalKind::Protocol);
        report.detail.as_str().to_owned()
    }

    #[test]
    fn what_is_no_message_or_lacks_what_belongs_to_it_ends_the_session() {
        let mut ssh = Ssh::new();
        let garbage = MainCommand::Protocol {
            message: ProtocolBytes::copy_from(b"\xffhunter2").unwrap(),
            extra: ReceivedExtra::Nothing,
        };
        let text = reason(ssh.take(garbage));
        assert!(!text.contains("hunter2"), "{text}");
        let without_file = SshCommand::SaveOutput {
            terminal: TerminalId(0),
        };
        assert!(reason(ssh.take(protocol(&without_file))).contains("SaveOutput"));
    }

    #[test]
    fn what_is_not_for_ssh_is_given_back() {
        let mut ssh = Ssh::new();
        assert!(matches!(
            ssh.take(MainCommand::Ping { nonce: 1 }),
            Ok(Some(MainCommand::Ping { nonce: 1 }))
        ));
        // An end of a connection that nobody knows is no mistake.
        let ended = MainCommand::StreamEnded {
            id: SocketId(7),
            why: StreamEnd::Reset,
        };
        assert!(matches!(ssh.take(ended), Ok(None)));
    }

    #[tokio::test]
    async fn a_command_that_finds_no_room_waits_and_all_are_answered() {
        let mut ssh = Ssh::new();
        // Each is answered, as there is no connection.
        let command = SshCommand::OpenWay {
            stream: SocketId(1),
            host: BoundedString::new("next.example").unwrap(),
            port: 22,
        };
        for _ in 0..=COMMANDS {
            assert!(ssh.has_room());
            assert!(matches!(ssh.take(protocol(&command)), Ok(None)));
        }
        assert!(!ssh.has_room());
        let mut answers = 0;
        while answers <= COMMANDS {
            match ssh.turn().await {
                Turn::Say(message) => {
                    let event = SshEvent::decode(&message).unwrap();
                    assert!(matches!(
                        event,
                        SshEvent::WayFailed {
                            stream: SocketId(1),
                            why: ChannelRefused::Other
                        }
                    ));
                    answers += 1;
                }
                Turn::Again => assert!(ssh.has_room()),
                Turn::Broken(report) => panic!("{}", report.detail.as_str()),
            }
        }
    }
}
