//! The session lifecycle through the main process's session manager: the shipped
//! `asya-connect-worker` confined as seen from outside, liveness and shutdown; then
//! `asya-connect-test-worker` for each way a running worker can end badly.

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use asya_connect_core::{EndCause, IsolationLevel, StartError, WorkerExit};
use asya_connect_ipc::FatalKind;
use asya_connect_worker::exit_code;
use common::{
    ABORTED, ended, fast_timeouts, give, goes, manager, misbehaving, process_gone, start,
};

const LIMIT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn a_session_worker_is_locked_in_and_ends_when_asked() {
    let manager = manager(fast_timeouts());
    let (session, mut events) = start(&manager).await;
    let pid = session.pid();
    // On Linux this machine and CI have Landlock ABI 4 or newer, or user namespaces; the others have no
    // lesser lock.
    assert_eq!(session.isolation().level(), IsolationLevel::Full);
    assert!(session.isolation().gaps().is_empty());
    session.close();
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Ended);
    assert!(process_gone(pid));
}

#[tokio::test]
async fn a_healthy_worker_answers_its_liveness_checks() {
    // Pings every 50 ms, each answered within 300 ms: a worker that missed one would be ended.
    let mut timeouts = fast_timeouts();
    timeouts.ping_timeout = Duration::from_millis(300);
    let manager = manager(timeouts);
    let (session, mut events) = start(&manager).await;
    let quiet = tokio::time::timeout(Duration::from_secs(1), events.next()).await;
    assert!(quiet.is_err(), "the session ended: {quiet:?}");
    session.close();
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Ended);
}

#[tokio::test]
async fn dropping_a_session_ends_its_worker() {
    let manager = manager(fast_timeouts());
    let (session, _events) = start(&manager).await;
    let pid = session.pid();
    drop(session);
    goes(pid, LIMIT).await;
}

#[tokio::test]
async fn a_session_goes_on_until_the_last_who_has_it_drops_it() {
    let manager = manager(fast_timeouts());
    let (session, mut events) = start(&manager).await;
    let other = session.clone();
    drop(session);
    let quiet = tokio::time::timeout(Duration::from_millis(300), events.next()).await;
    assert!(quiet.is_err(), "the session ended: {quiet:?}");
    drop(other);
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert!(events.next().await.is_none());
}

#[tokio::test]
async fn a_session_nobody_listens_to_ends() {
    let manager = manager(fast_timeouts());
    let (session, events) = start(&manager).await;
    drop(events);
    goes(session.pid(), LIMIT).await;
}

/// The worker connects to a program of this computer. On Linux the sandbox ends it for trying; elsewhere
/// it is refused. Nobody came either way.
#[tokio::test]
async fn a_worker_cannot_connect_anywhere_by_itself() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let address = listener.local_addr().expect("its address");
    let (folder, manager) = misbehaving("connects-on-ping", fast_timeouts());
    give(&folder, address.to_string().as_bytes());
    let (_session, mut events) = start(&manager).await;
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::WorkerEnded), "{end:?}");
    if cfg!(target_os = "linux") {
        assert_eq!(end.exit, WorkerExit::StoppedBySandbox);
        assert!(end.stopped_by_sandbox());
        assert_eq!(
            end.exit.to_string(),
            "the session was stopped by its sandbox"
        );
    } else {
        assert_eq!(end.exit, WorkerExit::Failed { status: 42 });
    }
    listener.set_nonblocking(true).expect("it need not wait");
    let came = listener.accept();
    assert!(
        matches!(&came, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "{came:?}"
    );
}

/// A file of the system, one of the user's, and a new one; both first opened before the lock.
#[tokio::test]
async fn a_worker_opens_no_file() {
    let (folder, manager) = misbehaving("opens-files-on-ping", fast_timeouts());
    let (_session, mut events) = start(&manager).await;
    let end = ended(&mut events, LIMIT).await;
    // 43: one opened; 44: it failed for another reason.
    assert_eq!(end.exit, WorkerExit::Failed { status: 42 });
    assert!(!folder.path().join("made-by-a-worker").exists());
}

#[tokio::test]
async fn a_panic_ends_the_worker_with_a_report_of_where_only() {
    let (_folder, manager) = misbehaving("panic-on-ping", fast_timeouts());
    let (_session, mut events) = start(&manager).await;
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::WorkerFatal), "{end:?}");
    assert_eq!(
        end.exit,
        WorkerExit::Failed {
            status: i32::from(exit_code::PANIC)
        }
    );
    let report = end.fatal.expect("a fatal report");
    assert_eq!(report.kind, FatalKind::Internal);
    assert!(
        report
            .detail
            .replace('\\', "/")
            .starts_with("the worker panicked at src/test_worker/main.rs:"),
        "{}",
        report.detail.as_str()
    );
    // The panic's message never leaves the worker.
    assert!(!report.detail.contains("on purpose"));
}

#[tokio::test]
async fn a_crash_is_not_blamed_on_the_sandbox() {
    let (_folder, manager) = misbehaving("abort-on-ping", fast_timeouts());
    let (_session, mut events) = start(&manager).await;
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::WorkerEnded), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Crashed { code: ABORTED });
    assert!(!end.stopped_by_sandbox());
}

#[tokio::test]
async fn an_unresponsive_worker_is_killed() {
    let mut timeouts = fast_timeouts();
    timeouts.ping_timeout = Duration::from_millis(300);
    let (_folder, manager) = misbehaving("unresponsive", timeouts);
    let (session, mut events) = start(&manager).await;
    let pid = session.pid();
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Unresponsive), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Killed);
    assert!(process_gone(pid));
}

#[tokio::test]
async fn a_worker_that_ignores_shutdown_is_killed_after_the_grace_period() {
    let mut timeouts = fast_timeouts();
    // Long enough that only the close can end it.
    timeouts.ping_interval = Duration::from_secs(60);
    timeouts.shutdown_grace = Duration::from_millis(300);
    let (_folder, manager) = misbehaving("unresponsive", timeouts);
    let (session, mut events) = start(&manager).await;
    let started = tokio::time::Instant::now();
    session.close();
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Killed);
    assert!(started.elapsed() >= Duration::from_millis(300));
}

#[tokio::test]
async fn a_worker_that_never_answers_the_handshake_is_killed_after_the_deadline() {
    let mut timeouts = fast_timeouts();
    timeouts.handshake = Duration::from_millis(300);
    let (_folder, manager) = misbehaving("no-handshake", timeouts);
    let started = tokio::time::Instant::now();
    let result = manager.start(Vec::new()).await;
    assert!(
        matches!(result, Err(StartError::HandshakeTimeout)),
        "{result:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    // That it was also killed and collected is proven in the `no_leaks` test binary, which
    // owns all of its process's children.
}
