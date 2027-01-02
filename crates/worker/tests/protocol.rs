//! The worker's side of the contract, driven directly through the sandbox's spawner and the IPC
//! endpoint (no session manager): ping and pong, shutdown, the main side closing its channel,
//! a connected socket without a protocol and one for SSH, a bad command line (refused before the
//! channel is touched).

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use asya_connect_broker::{Broker, BrokerConfig, Relays, SessionId, Target, hand_over};
use asya_connect_ipc::{
    AsyncMainEndpoint, BoundedVec, Channel, Error, Extra, FatalKind, PeerProcess, ProtocolBytes,
    SocketId, StreamKind, WorkerEvent,
};
use asya_connect_sandbox::{LockRole, Worker, WorkerCommand, WorkerExit, WorkerProgram};
use asya_connect_ssh_wire::{Algorithm, Connect, HandshakeProblem, Lost, SshCommand, SshEvent};
use asya_connect_worker::{Role, exit_code};
use common::{fast_timeouts, manager, worker_program};

const DEADLINE: Duration = Duration::from_secs(10);

/// Starts the worker with `args`; returns it and the main side's channel.
async fn spawn(args: &[&str]) -> (Worker, Channel) {
    let (mut main, worker_end) = Channel::pair().expect("a channel");
    let program = WorkerProgram::open(worker_program()).expect("the worker program opens");
    let role = args.first().and_then(|arg| Role::from_arg(OsStr::new(arg)));
    let mut command = WorkerCommand::new(&program)
        .role(LockRole::Session)
        .session(role.map(Role::session_kind).unwrap_or_default())
        .channel(worker_end.into_raw());
    for arg in args {
        command = command.arg(arg);
    }
    let worker = tokio::task::spawn_blocking(move || command.spawn())
        .await
        .expect("the spawn task")
        .expect("the worker starts");
    let peer = worker.peer().expect("the worker's process");
    main.bind_peer(PeerProcess::from_raw(peer))
        .expect("the channel knows whom it reaches");
    (worker, main)
}

/// Waits for the worker to end, at most [`DEADLINE`].
async fn exit_of(mut worker: Worker) -> WorkerExit {
    let by = tokio::time::Instant::now() + DEADLINE;
    loop {
        if let Some(exit) = worker.try_wait().expect("the wait") {
            return exit;
        }
        assert!(tokio::time::Instant::now() < by, "the worker exits in time");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn ready(channel: Channel) -> AsyncMainEndpoint {
    let mut endpoint = AsyncMainEndpoint::handshake(channel, DEADLINE)
        .await
        .expect("the handshake");
    match endpoint.recv().await.expect("the first event") {
        WorkerEvent::Ready(_) => {}
        other => panic!("expected Ready, got {other:?}"),
    }
    endpoint
}

#[tokio::test]
async fn pings_are_answered_and_shutdown_exits_zero() {
    for role in ["session", "ssh", "ssh-hop"] {
        let (worker, channel) = spawn(&[role]).await;
        let mut endpoint = ready(channel).await;
        for nonce in [1, 2, u64::MAX] {
            endpoint.ping(nonce).expect("ping");
            match endpoint.recv().await.expect("an answer") {
                WorkerEvent::Pong { nonce: answered } => assert_eq!(answered, nonce),
                other => panic!("expected Pong, got {other:?}"),
            }
        }
        endpoint.shutdown().expect("shutdown");
        assert!(
            matches!(endpoint.recv().await, Err(Error::Closed)),
            "{role}"
        );
        assert_eq!(exit_of(worker).await, WorkerExit::Exited(0), "{role}");
    }
}

#[tokio::test]
async fn closing_the_main_side_ends_the_worker() {
    let (worker, channel) = spawn(&["session"]).await;
    let endpoint = ready(channel).await;
    drop(endpoint);
    assert_eq!(exit_of(worker).await, WorkerExit::Exited(0));
}

#[tokio::test]
async fn closing_before_the_handshake_ends_the_worker() {
    let (worker, channel) = spawn(&["session"]).await;
    drop(channel);
    assert_eq!(exit_of(worker).await, WorkerExit::Exited(0));
}

/// Connects to `listener` through the broker and hands the connection to the worker.
async fn give_connection(endpoint: &mut AsyncMainEndpoint, listener: &TcpListener) -> Relays {
    let port = listener.local_addr().expect("its address").port();
    let manager = manager(fast_timeouts());
    let broker = Broker::new(BrokerConfig::default(), manager.resolver())
        .expect("a valid broker configuration");
    let target = Target::parse("127.0.0.1", port).expect("a valid target");
    let made = broker
        .open(SessionId(1), &target)
        .await
        .expect("a TCP connection");
    let handover = hand_over(made.into_socket()).expect("it can be handed over");
    endpoint
        .send_stream(SocketId(1), StreamKind::Server, handover.handles)
        .expect("the connection is sent");
    let mut relays = Relays::default();
    if let Some(relay) = handover.relay {
        relays.start(relay, |_| async {}).expect("there is room");
    }
    relays
}

#[tokio::test]
async fn a_connected_socket_is_refused_without_a_protocol() {
    let (worker, channel) = spawn(&["session"]).await;
    let mut endpoint = ready(channel).await;
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let _relays = give_connection(&mut endpoint, &listener).await;
    let mut answer = endpoint.recv().await.expect("an answer");
    // It says first that it has the connection.
    if let WorkerEvent::Took { id } = answer {
        assert_eq!(id, SocketId(1));
        answer = endpoint.recv().await.expect("another answer");
    }
    match answer {
        WorkerEvent::Fatal(report) => {
            assert_eq!(report.kind, FatalKind::Protocol);
            assert!(
                report
                    .detail
                    .starts_with("no protocol for this session kind"),
                "{}",
                report.detail.as_str()
            );
        }
        other => panic!("expected Fatal, got {other:?}"),
    }
    assert_eq!(
        exit_of(worker).await,
        WorkerExit::Exited(i32::from(exit_code::FATAL))
    );
}

/// Runs the worker with `args` and its channel, expects the usage status, and checks it never
/// wrote on the channel: the main side reads the end of it, and not even an answer to its hello.
///
/// On Linux the end comes when every copy of the worker's end is closed, not when the worker is
/// collected: a worker another test starts at the same moment holds a copy from its `clone3` until its
/// `execve`. So the read waits, at most [`DEADLINE`].
async fn refused_without_a_word(args: &[&str]) {
    let (worker, channel) = spawn(args).await;
    assert_eq!(
        exit_of(worker).await,
        WorkerExit::Exited(i32::from(exit_code::USAGE)),
        "{args:?}"
    );
    let heard = AsyncMainEndpoint::handshake(channel, DEADLINE).await;
    assert!(matches!(heard, Err(Error::Closed)), "{args:?}: {heard:?}");
}

/// From inside its lock: it takes the connection, says who it is, and tells what it met.
#[tokio::test]
async fn an_ssh_worker_speaks_first_and_says_when_nobody_answers_in_ssh() {
    let (worker, channel) = spawn(&["ssh"]).await;
    let mut endpoint = ready(channel).await;
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let _relays = give_connection(&mut endpoint, &listener).await;
    let server = tokio::task::spawn_blocking(move || {
        let (mut stream, _) = listener.accept().expect("the connection");
        let mut first = [0; 8];
        stream.read_exact(&mut first).expect("the client's line");
        // More lines than may come before an SSH server's own.
        let answer = "this is no SSH server\r\n".repeat(64);
        let _ = stream.write_all(answer.as_bytes());
        first
    });
    let connect = SshCommand::Connect(Connect {
        attempt: 1,
        stream: SocketId(1),
        host_keys: BoundedVec::new(vec![Algorithm::new("ssh-ed25519").expect("a name")])
            .expect("one name"),
        certificates: BoundedVec::default(),
        keep_alive: None,
        handshake_seconds: 10,
    });
    endpoint
        .send_protocol(connect.encode().expect("a message"), Extra::Nothing)
        .expect("it is sent");
    let lost = loop {
        match endpoint.recv().await.expect("an event") {
            WorkerEvent::Took { .. } => {}
            WorkerEvent::Protocol { message } => {
                break SshEvent::decode(&message).expect("an SSH event");
            }
            other => panic!("expected what SSH says, got {other:?}"),
        }
    };
    assert_eq!(
        lost,
        SshEvent::Lost {
            attempt: 1,
            why: Lost::Handshake(HandshakeProblem::NotSsh),
        }
    );
    assert_eq!(&server.await.expect("the server"), b"SSH-2.0-");
    // The worker lives on.
    endpoint.shutdown().expect("shutdown");
    assert!(matches!(endpoint.recv().await, Err(Error::Closed)));
    assert_eq!(exit_of(worker).await, WorkerExit::Exited(0));
}

#[tokio::test]
async fn what_is_no_ssh_message_ends_an_ssh_worker() {
    let (worker, channel) = spawn(&["ssh"]).await;
    let mut endpoint = ready(channel).await;
    let garbage = ProtocolBytes::copy_from(b"\xffmade up").expect("it fits");
    endpoint
        .send_protocol(garbage, Extra::Nothing)
        .expect("it is sent");
    match endpoint.recv().await.expect("an answer") {
        WorkerEvent::Fatal(report) => assert_eq!(report.kind, FatalKind::Protocol),
        other => panic!("expected Fatal, got {other:?}"),
    }
    assert_eq!(
        exit_of(worker).await,
        WorkerExit::Exited(i32::from(exit_code::FATAL))
    );
}

#[tokio::test]
async fn an_unknown_role_exits_without_speaking() {
    refused_without_a_word(&["helper"]).await;
    refused_without_a_word(&[]).await;
    refused_without_a_word(&["session", "--extra"]).await;
    refused_without_a_word(&["vault-client", "--folder=read"]).await;
}

#[tokio::test]
async fn the_resolver_with_bad_arguments_exits_without_speaking() {
    refused_without_a_word(&["resolver", "--allow-reduced-isolation"]).await;
    refused_without_a_word(&["resolver", "localhost"]).await;
}

/// The sandbox starts none without a channel, so this is anybody who starts the program by hand.
#[test]
fn a_worker_without_its_channel_exits_with_a_usage_error() {
    let status = std::process::Command::new(worker_program())
        .arg("session")
        .env_clear()
        .status()
        .expect("the worker starts");
    assert_eq!(status.code(), Some(i32::from(exit_code::USAGE)));
}
