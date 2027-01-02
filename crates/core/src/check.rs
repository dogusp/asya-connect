//! The check of this computer's isolation: a session's process is started as for a connection, says how
//! it is locked in, and ends. Nothing is connected, and it gets no folder and no credential.
//!
//! What counts is what such a process achieved and the system confirmed, as for every session
//! ([`SessionManager::start`]); what the system only promises is never given out as its result.

use asya_connect_sandbox::{ProgramError, ReducedIsolation, WorkerProgram};
use tracing::debug;

use crate::error::{ConfigError, LocateError, ProcessError, StartError};
use crate::isolation::{Isolation, IsolationLevel};
use crate::locate::locate_worker;
use crate::session::{SessionConfig, SessionEvent, SessionManager};

/// Why a check has no result: no session's process could be started and locked in.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckError {
    /// The worker's program was not found.
    #[error(transparent)]
    Locate(#[from] LocateError),
    /// The worker's program cannot be trusted or opened.
    #[error("the worker's program cannot be used")]
    Program(#[source] ProgramError),
    /// The program was not looked at to the end: the runtime is shutting down.
    #[error("the check was interrupted")]
    Interrupted(#[source] tokio::task::JoinError),
    /// The timeouts of a session are not valid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The session did not start, and would not with reduced isolation either.
    #[error(transparent)]
    Start(#[from] StartError),
}

/// Finds the worker's program and checks how a session is locked in with it
/// ([`check_isolation_of`]). From any Tokio runtime with time and I/O; it blocks none of its threads.
///
/// # Errors
///
/// [`CheckError`]: no session can start here.
pub async fn check_isolation() -> Result<Isolation, CheckError> {
    let worker = tokio::task::spawn_blocking(|| {
        let path = locate_worker()?;
        WorkerProgram::open(path).map_err(CheckError::Program)
    })
    .await
    .map_err(CheckError::Interrupted)??;
    check_isolation_of(worker).await
}

/// Starts a session's process with `worker`, without a folder, and ends it again. Reduced isolation
/// is not accepted at first, as without the user's permission. If that is why it did not start, a second
/// one is started that may, only to read which walls are missing.
///
/// [`IsolationLevel::Reduced`] so means: no session starts here unless the user allows reduced
/// isolation.
///
/// # Errors
///
/// [`CheckError`]; of two starts it is the first one's, which is what a session would end with.
pub async fn check_isolation_of(worker: WorkerProgram) -> Result<Isolation, CheckError> {
    let refused = match start_and_end(worker.clone(), ReducedIsolation::Refuse).await {
        Err(CheckError::Start(error)) if was_refused(&error) => error,
        other => return other,
    };
    match start_and_end(worker, ReducedIsolation::Allow).await {
        Ok(isolation) if isolation.level() == IsolationLevel::Reduced => Ok(isolation),
        Ok(_) => {
            debug!("the second start of the check had both walls, and the first was refused");
            Err(refused.into())
        }
        Err(error) => {
            debug!("the second start of the check failed too: {error}");
            Err(refused.into())
        }
    }
}

async fn start_and_end(
    worker: WorkerProgram,
    reduced_isolation: ReducedIsolation,
) -> Result<Isolation, CheckError> {
    let config = SessionConfig {
        reduced_isolation,
        ..SessionConfig::default()
    };
    let manager = SessionManager::new(worker, config)?;
    let (session, mut events) = manager.start(Vec::new()).await?;
    let isolation = *session.isolation();
    session.close();
    // Until its process is collected; its grace period bounds the wait.
    while let Some(event) = events.next().await {
        if let SessionEvent::Ended(ended) = event {
            debug!("the process of the check ended: {ended:?}");
            break;
        }
    }
    Ok(isolation)
}

/// Whether a start may have ended only because reduced isolation was not allowed. The worker says of its
/// own refusal no more than that its sandbox could not be set up, which has other reasons too: the
/// second start tells them apart.
fn was_refused(error: &StartError) -> bool {
    matches!(
        error,
        StartError::SandboxSetup { .. }
            | StartError::Process(
                ProcessError::InsufficientIsolation { .. }
                    | ProcessError::ReducedIsolationRefused { .. }
            )
    )
}

#[cfg(test)]
mod tests {
    use asya_connect_ipc::{
        BoundedString, FatalKind, FatalReport, LandlockStatus, NamespaceStatus, SandboxReport,
    };
    use asya_connect_sandbox::Why;

    use super::*;
    use crate::exit::WorkerExit;

    /// Programs of the system's that are no worker. Real ones are checked in `crates/worker/tests`.
    const PROGRAM: &str = if cfg!(windows) {
        r"C:\Windows\System32\whoami.exe"
    } else {
        "/usr/bin/true"
    };

    #[tokio::test]
    async fn a_program_that_is_no_worker_has_no_result() {
        let program = WorkerProgram::open(PROGRAM).unwrap();
        let checked = check_isolation_of(program).await;
        assert!(matches!(checked, Err(CheckError::Start(_))), "{checked:?}");
    }

    #[test]
    fn only_a_refusal_is_followed_by_a_second_start() {
        let report = || FatalReport {
            kind: FatalKind::SandboxSetup,
            detail: BoundedString::truncating("made up"),
        };
        let exit = WorkerExit::Failed { status: 1 };
        let reduced = Isolation::from_report(&SandboxReport::Linux {
            landlock: LandlockStatus::NotEnforced,
            seccomp: true,
            namespaces: NamespaceStatus::NotUsed,
        })
        .unwrap();
        for refused in [
            StartError::SandboxSetup {
                report: report(),
                exit,
            },
            ProcessError::InsufficientIsolation {
                why: Why::FunctionMissing("made_up"),
            }
            .into(),
            ProcessError::ReducedIsolationRefused { isolation: reduced }.into(),
        ] {
            assert!(was_refused(&refused), "{refused:?}");
        }
        for other in [
            StartError::WorkerFailed {
                report: report(),
                exit,
            },
            StartError::WorkerEnded { exit },
            StartError::HandshakeTimeout,
            StartError::ReadyTimeout,
            StartError::VersionMismatch { ours: 2, theirs: 1 },
            ProcessError::NoLock.into(),
        ] {
            assert!(!was_refused(&other), "{other:?}");
        }
    }
}
