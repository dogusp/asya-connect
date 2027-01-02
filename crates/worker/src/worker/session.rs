//! The session role after the lock: the lifecycle every session kind shares.
//!
//! No protocol runs here yet (SSH arrives in M3, RDP in M5, VNC in M6). What runs is what they will
//! be added to: answer liveness checks, pass the questions for the session's folders on, end when asked,
//! end when the channel closes. A session cannot be started without a protocol, so what starts one, a
//! connection from the broker, is answered with a fatal "no protocol" report and the worker ends; it
//! never pretends to run a session.

use asya_connect_ipc::{BoundedString, Error, FatalKind, FatalReport, MainCommand, WorkerEndpoint};
use asya_connect_worker::exit_code;
use asya_connect_worker::folder::{Folder, Requests};

use super::Hooks;
use super::report;

/// The report for a connection that no protocol can use.
pub(crate) const NO_PROTOCOL: &str = "no protocol for this session kind: this build of the worker \
     runs no session protocol, so it cannot use the connection it was given";

/// What a session's commands lead to.
#[derive(Debug)]
pub(crate) enum Step {
    /// Answer a liveness check.
    Pong(u64),
    /// An answer for the session's folders.
    Folder(
        asya_connect_ipc::FolderAnswer,
        Option<asya_connect_ipc::OwnedRaw>,
    ),
    /// End normally.
    End,
    /// Report this and end.
    Fatal(FatalReport),
}

fn broken(detail: &str) -> Step {
    Step::Fatal(FatalReport {
        kind: FatalKind::Protocol,
        detail: BoundedString::truncating(detail),
    })
}

/// Decides what to do with a command, or a receive error.
pub(crate) fn step(received: Result<MainCommand, Error>) -> Step {
    match received {
        Ok(MainCommand::Ping { nonce }) => Step::Pong(nonce),
        Ok(MainCommand::Shutdown) | Err(Error::Closed) => Step::End,
        Ok(MainCommand::FolderAnswer { answer, file }) => Step::Folder(answer, file),
        // Dropped with the command: the connection closes here and now. One whose server was gone
        // before it arrived was to start a session all the same.
        // A protocol's message neither: nobody here could decode it, and what came beside it is
        // overwritten or closed with it.
        Ok(
            MainCommand::Stream { .. }
            | MainCommand::StreamEnded { .. }
            | MainCommand::Protocol { .. },
        ) => broken(NO_PROTOCOL),
        Ok(MainCommand::BufferReleased { .. } | MainCommand::BufferArrived { .. }) => {
            broken("a framebuffer came, but this session has no screen")
        }
        Err(error) => Step::Fatal(FatalReport {
            kind: FatalKind::Protocol,
            detail: report::detail(&error),
        }),
    }
}

/// The exit status after a send failed: the main process closed the channel (it is gone, or
/// ended the session), or the channel broke.
pub(crate) fn exit_after_send_error(error: &Error) -> u8 {
    match error {
        Error::Closed => exit_code::SUCCESS,
        _ => exit_code::FATAL,
    }
}

/// Serves the session until it ends; returns the exit status.
pub(crate) async fn serve(
    endpoint: WorkerEndpoint,
    hooks: &impl Hooks,
    folders: &[Folder],
    mut requests: Requests,
) -> u8 {
    // Inside `block_on` the only failure (no runtime) cannot happen; the endpoint is gone with
    // it, so the exit status is the report.
    let Ok(mut endpoint) = endpoint.into_async() else {
        return exit_code::FATAL;
    };
    if let Err(error) = hooks.draw(&mut endpoint).await {
        return exit_after_send_error(&error);
    }
    let mut work = std::pin::pin!(hooks.work(folders));
    let mut working = true;
    loop {
        let received = tokio::select! {
            received = endpoint.recv() => received,
            request = requests.next() => {
                if let Err(error) = endpoint.request_folder(request).await {
                    return exit_after_send_error(&error);
                }
                continue;
            }
            () = &mut work, if working => {
                working = false;
                continue;
            }
        };
        let left = match received {
            Ok(command) => match hooks.take(command) {
                Some(command) => Ok(command),
                None => {
                    if let Err(error) = hooks.draw(&mut endpoint).await {
                        return exit_after_send_error(&error);
                    }
                    continue;
                }
            },
            Err(error) => Err(error),
        };
        match step(left) {
            Step::Pong(nonce) => {
                hooks.on_ping();
                if let Err(error) = endpoint.pong(nonce).await {
                    return exit_after_send_error(&error);
                }
            }
            Step::Folder(answer, file) => {
                if let Err(error) = requests.answered(answer, file) {
                    let _ = endpoint
                        .fatal(FatalReport {
                            kind: FatalKind::Protocol,
                            detail: report::detail(&error),
                        })
                        .await;
                    return exit_code::FATAL;
                }
            }
            Step::End => return exit_code::SUCCESS,
            Step::Fatal(report) => {
                let _ = endpoint.fatal(report).await;
                return exit_code::FATAL;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_ipc::{BufferId, ProtocolBytes, ReceivedExtra, SocketId, StreamEnd};

    use super::*;

    fn reason(step: Step) -> String {
        match step {
            Step::Fatal(report) => {
                assert_eq!(report.kind, FatalKind::Protocol);
                report.detail.as_str().to_owned()
            }
            other => panic!("this must end the session: {other:?}"),
        }
    }

    #[test]
    fn pings_are_answered_and_shutdown_or_close_ends() {
        assert!(matches!(
            step(Ok(MainCommand::Ping { nonce: 7 })),
            Step::Pong(7)
        ));
        assert!(matches!(step(Ok(MainCommand::Shutdown)), Step::End));
        assert!(matches!(step(Err(Error::Closed)), Step::End));
    }

    #[test]
    fn channel_errors_are_fatal_protocol_reports() {
        assert_eq!(
            reason(step(Err(Error::EmptyPacket))),
            "an empty packet arrived"
        );
    }

    /// A connection that arrived is refused in `tests/protocol.rs`, where there is one.
    #[test]
    fn a_connection_without_a_protocol_is_refused_plainly() {
        let text = reason(step(Ok(MainCommand::StreamEnded {
            id: SocketId(1),
            why: StreamEnd::Reset,
        })));
        assert!(text.starts_with("no protocol for this session kind"));
    }

    #[test]
    fn a_message_of_a_protocol_is_refused_plainly() {
        let text = reason(step(Ok(MainCommand::Protocol {
            message: ProtocolBytes::copy_from(b"hunter2").unwrap(),
            extra: ReceivedExtra::Nothing,
        })));
        assert!(text.starts_with("no protocol for this session kind"));
        assert!(!text.contains("hunter2"));
    }

    #[test]
    fn a_screen_without_a_protocol_is_refused() {
        let buffer = BufferId::new(0).unwrap();
        for command in [
            MainCommand::BufferArrived { buffer },
            MainCommand::BufferReleased { buffer },
        ] {
            assert!(reason(step(Ok(command))).contains("no screen"));
        }
    }
}
