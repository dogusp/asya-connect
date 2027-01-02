//! Starting and ending sessions leaves no descriptor open and no process behind in the main
//! process, whichever way they end, a start dropped half-way included. One test in its own
//! binary, so nothing else opens descriptors or starts processes while it counts.

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]
#![allow(
    clippy::print_stderr,
    reason = "what is not tested on a system is said aloud"
)]

mod common;

use std::time::Duration;

use asya_connect_broker::{Broker, BrokerConfig, SessionId, Target};
use asya_connect_core::{ProcessError, StartError, WorkerExit};
use common::{
    children, ended, fast_timeouts, give, manager, manager_for, open_handles, process_gone, start,
    test_worker,
};

const LIMIT: Duration = Duration::from_secs(10);

/// A connection the broker made, and its server's end.
async fn connection(
    manager: &asya_connect_core::SessionManager,
) -> (asya_connect_broker::BrokeredSocket, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a listener");
    let port = listener.local_addr().expect("its address").port();
    let broker = Broker::new(BrokerConfig::default(), manager.resolver())
        .expect("a valid broker configuration");
    let target = Target::parse("127.0.0.1", port).expect("a valid target");
    let made = broker
        .open(SessionId(1), &target)
        .await
        .expect("it connects");
    let (server, _) = listener.accept().await.expect("the connection");
    (made.into_socket(), server)
}

#[tokio::test]
async fn sessions_leave_no_descriptors_or_processes() {
    let mut timeouts = fast_timeouts();
    // For those that never answer. The others keep the time a loaded machine needs.
    let mut short = timeouts;
    short.handshake = Duration::from_secs(1);
    short.ready = Duration::from_secs(1);
    timeouts.ping_timeout = Duration::from_millis(300);
    let shipped = manager(timeouts);
    let behaviours = [
        "connects-on-ping",
        "unresponsive",
        "no-handshake",
        "silent-after-handshake",
        "garbage-after-ready",
        "claims-full",
        "cannot-lock",
        "abort-before-handshake",
        "abort-before-lock",
        "echoes",
    ];
    let mut folders = Vec::new();
    let mut test = std::collections::HashMap::new();
    for behaviour in behaviours {
        let (folder, program) = test_worker(behaviour);
        // Where nobody listens; only for the one that connects.
        give(&folder, b"127.0.0.1:9");
        folders.push(folder);
        let silent = ["no-handshake", "silent-after-handshake"].contains(&behaviour);
        test.insert(
            behaviour,
            manager_for(program, if silent { short } else { timeouts }),
        );
    }

    // One round first, so that what the runtime allocates once (its blocking pool) is in place.
    let (warm, mut warm_events) = start(&shipped).await;
    warm.close();
    ended(&mut warm_events, LIMIT).await;
    drop((warm, warm_events));

    let before = open_handles();
    if before.is_none() {
        eprintln!("NOT TESTED on this system: whether handles are left open");
    }
    assert_eq!(children(), Vec::<u32>::new());
    let mut pids = Vec::new();

    for _ in 0..3 {
        // Closed.
        let (session, mut events) = start(&shipped).await;
        pids.push(session.pid());
        session.close();
        assert_eq!(ended(&mut events, LIMIT).await.exit, WorkerExit::Ended);

        // Dropped.
        let (session, _events) = start(&shipped).await;
        pids.push(session.pid());
        drop(session);

        // Stopped by its sandbox, or refused.
        let (session, mut events) = start(&test["connects-on-ping"]).await;
        pids.push(session.pid());
        assert_eq!(
            ended(&mut events, LIMIT).await.stopped_by_sandbox(),
            cfg!(target_os = "linux")
        );

        // Killed as unresponsive.
        let (session, mut events) = start(&test["unresponsive"]).await;
        pids.push(session.pid());
        assert_eq!(ended(&mut events, LIMIT).await.exit, WorkerExit::Killed);

        // Killed for breaking the protocol.
        let (session, mut events) = start(&test["garbage-after-ready"]).await;
        pids.push(session.pid());
        assert_eq!(ended(&mut events, LIMIT).await.exit, WorkerExit::Killed);

        // Killed at the handshake deadline, and at the ready deadline.
        let result = test["no-handshake"].start(Vec::new()).await;
        assert!(
            matches!(result, Err(StartError::HandshakeTimeout)),
            "{result:?}"
        );
        let result = test["silent-after-handshake"].start(Vec::new()).await;
        assert!(
            matches!(result, Err(StartError::ReadyTimeout)),
            "{result:?}"
        );

        // Not locked in, and not able to be.
        let result = test["claims-full"].start(Vec::new()).await;
        assert!(
            matches!(
                result,
                Err(StartError::Process(ProcessError::NotConfined(_)))
            ),
            "{result:?}"
        );
        let result = test["cannot-lock"].start(Vec::new()).await;
        assert!(
            matches!(result, Err(StartError::SandboxSetup { .. })),
            "{result:?}"
        );

        // Crashed on the way.
        for behaviour in ["abort-before-handshake", "abort-before-lock"] {
            let result = test[behaviour].start(Vec::new()).await;
            assert!(
                matches!(result, Err(StartError::WorkerEnded { .. })),
                "{result:?}"
            );
        }

        // Ended with a connection open.
        let (session, mut events) = start(&test["echoes"]).await;
        pids.push(session.pid());
        let (socket, server) = connection(&test["echoes"]).await;
        session
            .give_connection(socket)
            .await
            .expect("the session takes it");
        session.close();
        assert_eq!(ended(&mut events, LIMIT).await.exit, WorkerExit::Ended);
        drop(server);

        // A start dropped half-way through the handshake.
        let dropped = tokio::time::timeout(
            Duration::from_millis(100),
            test["no-handshake"].start(Vec::new()),
        )
        .await;
        assert!(dropped.is_err(), "the start should still be waiting");
    }

    // Dropped sessions and starts end in the background: give them their grace period.
    let deadline = tokio::time::Instant::now() + LIMIT;
    while !(children().is_empty() && pids.iter().all(|pid| process_gone(*pid))) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "workers left behind: {:?}",
            children()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // What a session had is closed on another thread.
    while open_handles() != before && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(open_handles(), before);
}
