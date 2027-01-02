//! Shared helpers of the worker's integration tests: the real `asya-connect-worker` binary, a
//! session manager with short timeouts, and what each system says about processes and open handles.

// Each test binary uses some of these; failing loudly at the line that failed is the point.
#![allow(dead_code, unreachable_pub, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::Duration;

use asya_connect_core::{
    Session, SessionConfig, SessionEnded, SessionEvent, SessionEvents, SessionManager, Timeouts,
};

#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod system;
pub use system::*;

/// The worker the application ships.
pub fn worker_program() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_asya-connect-worker"))
}

/// The test worker under a behaviour's name (`asya-connect-test-worker` reads its behaviour from
/// the name it is started by): in a fresh folder inside the target folder, alive as long as the returned
/// folder. Next to it is the file `given`, which a behaviour may need ([`give`]).
pub fn test_worker(behaviour: &str) -> (tempfile::TempDir, PathBuf) {
    let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a folder for the link");
    let name = format!("{behaviour}{}", std::env::consts::EXE_SUFFIX);
    let path = folder.path().join(name);
    let program = env!("CARGO_BIN_EXE_asya-connect-test-worker");
    if cfg!(windows) {
        // No link: what Windows says a process runs in could be another link's name.
        std::fs::copy(program, &path).expect("a copy of the test worker");
    } else if std::fs::hard_link(program, &path).is_err() {
        // Copied by `cp`, in a process of its own: a copy written here would hold a writable
        // descriptor that a child forked by another test thread inherits until its `exec`, and
        // starting the copy meanwhile fails with "Text file busy" (`ETXTBSY`).
        let status = std::process::Command::new("cp")
            .arg("--")
            .arg(program)
            .arg(&path)
            .status()
            .expect("cp starts");
        assert!(status.success(), "a copy of the test worker: {status}");
    }
    give(&folder, b"made by the test");
    (folder, path)
}

/// Puts `what` where the test worker in `folder` reads it at its start.
pub fn give(folder: &tempfile::TempDir, what: &[u8]) {
    std::fs::write(folder.path().join("given"), what).expect("the file for the test worker");
}

/// A manager for the test worker under `behaviour`; keep the folder while the session runs.
pub fn misbehaving(behaviour: &str, timeouts: Timeouts) -> (tempfile::TempDir, SessionManager) {
    let (folder, program) = test_worker(behaviour);
    (folder, manager_for(program, timeouts))
}

/// Starts a session without folders. Keep both: the session ends with either.
pub async fn start(manager: &SessionManager) -> (Session, SessionEvents) {
    manager.start(Vec::new()).await.expect("the worker starts")
}

/// Waits until `pid` is gone, at most `limit`.
pub async fn goes(pid: u32, limit: Duration) {
    let deadline = tokio::time::Instant::now() + limit;
    while !process_gone(pid) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "worker {pid} still runs"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A manager that starts `program` with `timeouts`.
pub fn manager_for(program: PathBuf, timeouts: Timeouts) -> SessionManager {
    let program =
        asya_connect_sandbox::WorkerProgram::open(&program).expect("the worker program opens");
    SessionManager::new(
        program,
        SessionConfig {
            timeouts,
            ..SessionConfig::default()
        },
    )
    .expect("a valid configuration")
}

/// Timeouts short enough for tests, long enough for a loaded machine.
pub fn fast_timeouts() -> Timeouts {
    Timeouts {
        handshake: Duration::from_secs(10),
        ready: Duration::from_secs(10),
        ping_interval: Duration::from_millis(50),
        ping_timeout: Duration::from_secs(2),
        shutdown_grace: Duration::from_secs(2),
    }
}

/// A manager that starts the shipped worker.
pub fn manager(timeouts: Timeouts) -> SessionManager {
    manager_for(worker_program(), timeouts)
}

/// Waits for the session's end, at most `limit`.
pub async fn ended(events: &mut SessionEvents, limit: Duration) -> SessionEnded {
    match tokio::time::timeout(limit, events.next()).await {
        Ok(Some(SessionEvent::Ended(ended))) => ended,
        Ok(Some(other)) => panic!("unexpected event {other:?}"),
        Ok(None) => panic!("the session's events ended without an end"),
        Err(_) => panic!("the session did not end within {limit:?}"),
    }
}
