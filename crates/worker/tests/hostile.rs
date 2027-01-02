//! The core's start against workers that lie, break the protocol or fail before they are ready
//! (`asya-connect-test-worker`): each ends in its own typed error, and the worker is always killed
//! and collected.

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use asya_connect_broker::SharedFolder;
use asya_connect_core::{
    CheckError, EndCause, IsolationLevel, ProcessError, StartError, Timeouts, WorkerExit,
    check_isolation_of,
};
use asya_connect_ipc::{FatalKind, PROTOCOL_VERSION};
use asya_connect_sandbox::WorkerProgram;
use asya_connect_worker::exit_code;
use common::{
    ABORTED, ended, fast_timeouts, misbehaving, refused_as_reduced, start, test_worker,
    worker_program,
};

const LIMIT: Duration = Duration::from_secs(10);

async fn start_error(behaviour: &str, timeouts: Timeouts) -> StartError {
    let (_folder, manager) = misbehaving(behaviour, timeouts);
    match manager.start(Vec::new()).await {
        Ok(session) => panic!("{behaviour}: the session started: {session:?}"),
        Err(error) => error,
    }
}

#[tokio::test]
async fn a_worker_of_another_version_is_refused() {
    let error = start_error("wrong-version", fast_timeouts()).await;
    assert!(
        matches!(
            error,
            StartError::VersionMismatch { ours, theirs }
                if ours == PROTOCOL_VERSION && theirs == PROTOCOL_VERSION + 1
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_report_of_no_lock_is_refused() {
    let error = start_error("claims-no-lock", fast_timeouts()).await;
    assert!(
        matches!(error, StartError::Process(ProcessError::NoLock)),
        "{error:?}"
    );
}

#[tokio::test]
async fn reduced_isolation_is_refused_unless_allowed() {
    let error = start_error("claims-reduced", fast_timeouts()).await;
    assert!(refused_as_reduced(&error), "{error:?}");
}

/// That it was also ended and collected is proven in the `no_leaks` test binary, which owns all of its
/// process's children.
#[tokio::test]
async fn a_worker_that_claims_the_whole_lock_without_it_is_caught() {
    let error = start_error("claims-full", fast_timeouts()).await;
    assert!(
        matches!(error, StartError::Process(ProcessError::NotConfined(_))),
        "{error:?}"
    );
}

/// The worker's own code finds out and says so: it does not go on without a lock.
#[tokio::test]
async fn a_worker_that_cannot_be_locked_in_gives_up() {
    let error = start_error("cannot-lock", fast_timeouts()).await;
    let StartError::SandboxSetup { report, exit } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(report.kind, FatalKind::SandboxSetup);
    assert!(!report.detail.as_str().is_empty());
    assert_eq!(
        *exit,
        WorkerExit::Failed {
            status: i32::from(exit_code::FATAL)
        }
    );
}

/// The check of the isolation starts what a session starts: it has the same result, and a worker that
/// cannot be locked in, or lies about it, has none.
#[tokio::test]
async fn the_check_says_what_a_session_would_get() {
    let program = |path| WorkerProgram::open(path).expect("the worker program opens");

    let isolation = check_isolation_of(program(worker_program()))
        .await
        .expect("a session would start");
    assert_eq!(isolation.level(), IsolationLevel::Full);

    let (_folder, path) = test_worker("cannot-lock");
    let checked = check_isolation_of(program(path)).await;
    assert!(
        matches!(
            checked,
            Err(CheckError::Start(StartError::SandboxSetup { .. }))
        ),
        "{checked:?}"
    );

    let (_folder, path) = test_worker("claims-full");
    let checked = check_isolation_of(program(path)).await;
    assert!(
        matches!(
            checked,
            Err(CheckError::Start(StartError::Process(
                ProcessError::NotConfined(_)
            )))
        ),
        "{checked:?}"
    );
}

/// A crash at each step of the start ends in an error that says so, and never in a wait.
#[tokio::test]
async fn a_worker_that_crashes_on_the_way_is_reported() {
    for behaviour in ["abort-before-handshake", "abort-before-lock"] {
        let error = start_error(behaviour, fast_timeouts()).await;
        assert!(
            matches!(
                error,
                StartError::WorkerEnded {
                    exit: WorkerExit::Crashed { code: ABORTED }
                }
            ),
            "{behaviour}: {error:?}"
        );
    }
}

/// Just after its report it may be seen to be gone before it was looked at, or after.
#[tokio::test]
async fn a_worker_that_crashes_once_it_is_ready_ends_the_start_or_the_session() {
    let (_folder, manager) = misbehaving("abort-after-ready", fast_timeouts());
    match manager.start(Vec::new()).await {
        Ok(mut session) => {
            let end = ended(&mut session, LIMIT).await;
            assert!(matches!(end.cause, EndCause::WorkerEnded), "{end:?}");
            assert_eq!(end.exit, WorkerExit::Crashed { code: ABORTED });
        }
        Err(StartError::Process(ProcessError::NotConfined(_))) => {}
        Err(other) => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_worker_that_never_reports_ready_times_out() {
    let mut timeouts = fast_timeouts();
    timeouts.ready = Duration::from_millis(300);
    let error = start_error("silent-after-handshake", timeouts).await;
    assert!(matches!(error, StartError::ReadyTimeout), "{error:?}");
}

#[tokio::test]
async fn a_worker_that_exits_before_ready_is_reported_with_its_status() {
    let error = start_error("exit-before-ready", fast_timeouts()).await;
    assert!(
        matches!(
            error,
            StartError::WorkerEnded {
                exit: WorkerExit::Failed { status }
            } if status == i32::from(exit_code::FATAL)
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_sandbox_failure_is_reported_as_one_and_shown_plain() {
    let error = start_error("fatal-sandbox-setup", fast_timeouts()).await;
    let StartError::SandboxSetup { report, exit } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(report.kind, FatalKind::SandboxSetup);
    assert_eq!(
        *exit,
        WorkerExit::Failed {
            status: i32::from(exit_code::FATAL)
        }
    );
    // The worker's text carries an escape sequence and a new line; the error shows neither.
    let text = error.to_string();
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(text.contains("test: no sandbox"), "{text:?}");
}

#[tokio::test]
async fn another_fatal_report_before_ready_is_a_worker_failure() {
    let error = start_error("fatal-internal", fast_timeouts()).await;
    assert!(
        matches!(&error, StartError::WorkerFailed { report, .. } if report.kind == FatalKind::Internal),
        "{error:?}"
    );
}

#[tokio::test]
async fn garbage_after_ready_kills_the_worker() {
    let (_folder, manager) = misbehaving("garbage-after-ready", fast_timeouts());
    let (_session, mut events) = start(&manager).await;
    let end = ended(&mut events, LIMIT).await;
    assert!(
        matches!(end.cause, EndCause::ProtocolViolation(_)),
        "{end:?}"
    );
    assert_eq!(end.exit, WorkerExit::Killed);
}

#[tokio::test]
async fn an_unknown_test_name_never_speaks_on_the_channel() {
    // The test worker under a name that is no behaviour exits with the usage status at once.
    let error = start_error("no-such-behaviour", fast_timeouts()).await;
    assert!(
        matches!(
            error,
            StartError::WorkerEnded {
                exit: WorkerExit::Failed { status }
            } if status == i32::from(exit_code::USAGE)
        ),
        "{error:?}"
    );
}

/// Without a folder there is none to ask for. Where a worker opens files itself, asking at all breaks the
/// protocol; on Windows the answer is no, and the session goes on.
#[tokio::test]
async fn a_worker_that_asks_for_a_file_without_a_folder_gets_none() {
    let (_folder, manager) = misbehaving("asks-for-a-file", fast_timeouts());
    let (_session, mut events) = start(&manager).await;
    let end = ended(&mut events, LIMIT).await;
    if cfg!(windows) {
        // The test worker asked outside of its own books, so it takes the answer for a broken protocol.
        assert!(matches!(end.cause, EndCause::WorkerFatal), "{end:?}");
    } else {
        assert!(
            matches!(end.cause, EndCause::ProtocolViolation(_)),
            "{end:?}"
        );
        assert_eq!(end.exit, WorkerExit::Killed);
    }
}

/// It sends questions for as long as anybody reads them, and reads no answer. On Linux and macOS the
/// first one is one too many. On Windows either as many wait as may, or its answers do.
#[tokio::test]
async fn a_worker_that_floods_folder_requests_is_ended() {
    let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a folder");
    std::fs::write(folder.path().join("file"), "from the test").expect("a file");
    let (_folder, manager) = misbehaving("floods-folder-requests", fast_timeouts());
    let (_session, mut events) = manager
        .start(vec![SharedFolder {
            path: folder.path().to_owned(),
            read_only: true,
        }])
        .await
        .expect("the worker starts");
    let end = ended(&mut events, LIMIT).await;
    let expected = match end.cause {
        EndCause::ProtocolViolation(_) => true,
        EndCause::Unresponsive => cfg!(windows),
        _ => false,
    };
    assert!(expected, "{end:?}");
    assert_eq!(end.exit, WorkerExit::Killed);
}
