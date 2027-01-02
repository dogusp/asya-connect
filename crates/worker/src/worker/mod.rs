//! The worker's life, shared by `asya-connect-worker` and the test-only `asya-connect-test-worker`
//! (each includes this folder with `#[path]`; it is not part of the library the main process
//! links).
//!
//! The flow is written once, for every system. `asya-connect-worker` runs it with hooks that are all
//! empty, so the shipped binary contains no misbehaviour at all; `asya-connect-test-worker` passes hooks
//! that misbehave at the named points, so the tests prove how the main process handles each.
//!
//! What a system does in its own way is in `system` (where the channel is, how a process ends at once)
//! and `helpers` (the roles that only Linux has).

#[cfg_attr(target_os = "linux", path = "helpers/linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "helpers/other.rs")]
mod helpers;
pub(crate) mod panic;
pub(crate) mod report;
pub(crate) mod session;
#[cfg_attr(unix, path = "system/unix.rs")]
#[cfg_attr(windows, path = "system/windows.rs")]
mod system;
pub(crate) mod vault_client;

use std::collections::hash_map::RandomState;
use std::ffi::OsString;
use std::io;
use std::process::ExitCode;

use asya_connect_ipc::{
    AsyncWorkerEndpoint, BorrowedRaw, Channel, FatalKind, FatalReport, MainCommand, SandboxReport,
    WorkerEndpoint,
};
use asya_connect_sandbox::{GrantedFolder, LockRole, Lockdown};
use asya_connect_worker::{Invocation, exit_code, folder};

/// The points where a test worker misbehaves, or does what a protocol will do. Every method does
/// nothing by default.
pub(crate) trait Hooks {
    /// With the channel, before the handshake.
    fn before_handshake(&self, _channel: &Channel) {}
    /// After the handshake, before the lock.
    fn after_handshake(&self, _endpoint: &WorkerEndpoint) {}
    /// The role this process locks itself in with.
    fn lock_role(&self, role: LockRole) -> LockRole {
        role
    }
    /// After `Ready`, before the runtime starts.
    fn after_ready(&self, _endpoint: &WorkerEndpoint) {}
    /// On each liveness check, before the answer.
    fn on_ping(&self) {}
    /// What the session does by itself, beside answering the main process.
    fn work(&self, _folders: &[folder::Folder]) -> impl Future<Output = ()> {
        std::future::pending()
    }
    /// A command for the session's protocol. What it has no use for it gives back.
    fn take(&self, command: MainCommand) -> Option<MainCommand> {
        Some(command)
    }
    /// At the start of the session's loop and after each command that [`take`](Self::take) took.
    fn draw(
        &self,
        _endpoint: &mut AsyncWorkerEndpoint,
    ) -> impl Future<Output = Result<(), asya_connect_ipc::Error>> {
        std::future::ready(Ok(()))
    }
    /// The vault-client helper: after the handshake, before the lock.
    fn vault_after_handshake(&self, _endpoint: &vault_client::Endpoint) {}
    /// The vault-client helper: after `Ready`, before the runtime starts.
    fn vault_after_ready(&self, _endpoint: &vault_client::Endpoint) {}
}

/// The worker's `main`: hygiene first, then the role from the command line, then its life.
pub(crate) fn run(hooks: &impl Hooks) -> ExitCode {
    if let Some(done) = helpers::map_writer() {
        return done;
    }
    // The role is read before anything is held, as it decides which hygiene is possible. Reading the
    // command line holds nothing; one that is not the contract's ends the worker before it touches its
    // channel or speaks on it.
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let start = system::channel_start(&mut args);
    let invocation = Invocation::parse(args);
    if helpers::hygiene(invocation.as_ref().ok().map(|known| known.role)).is_err() {
        return ExitCode::from(exit_code::FATAL);
    }
    panic::install();
    let (Ok(invocation), Some(start)) = (invocation, start) else {
        return ExitCode::from(exit_code::USAGE);
    };
    let Some(role) = invocation.role.lock_role() else {
        return helpers::run(invocation.role);
    };
    let Ok(channel) = Channel::take(start) else {
        // Without a channel there is nobody to report to.
        return ExitCode::from(exit_code::USAGE);
    };
    ExitCode::from(match role {
        LockRole::Session => session_worker(hooks, &invocation, channel),
        LockRole::VaultClient => vault_client::run(hooks, &invocation, channel),
        // Not one of this program's roles.
        LockRole::Import => exit_code::USAGE,
    })
}

/// Why this process is not locked in. It must end.
#[derive(Debug, thiserror::Error)]
pub(crate) enum NotLocked {
    #[error("a folder of the session did not arrive")]
    Folder(#[source] io::Error),
    #[error("the system does not answer what has to be asked before the lock")]
    WarmUp(#[source] io::Error),
    #[error("{0}")]
    Lock(#[from] asya_connect_sandbox::Error),
}

/// Locks this process in, for good, and says what the lock is. After the handshake, on the only thread,
/// before the runtime and before anything a server wrote.
pub(crate) fn lock_in(
    role: LockRole,
    invocation: &Invocation,
    channel: BorrowedRaw<'_>,
    folders: &[GrantedFolder],
) -> Result<SandboxReport, NotLocked> {
    warm_up().map_err(NotLocked::WarmUp)?;
    let facts = asya_connect_sandbox::lock(&Lockdown {
        role,
        channel,
        folders,
        allow_reduced: invocation.allow_reduced_isolation,
        // No session knows its kind yet; SSH brings it in the start line (docs/SSH.md 10.1).
        session: asya_connect_sandbox::SessionKind::default(),
    })?;
    Ok(report::to_ipc(&facts))
}

/// Asks the system what some libraries ask for once and remember, while it still answers: random
/// numbers, and what the processor can do. (`std::thread::available_parallelism` is not remembered by
/// Rust: a session that wants many threads asks here and keeps the answer. None does so far.)
fn warm_up() -> io::Result<()> {
    // The standard library's, for its hash maps.
    let _ = RandomState::new();
    let mut some = [0u8; 16];
    getrandom::fill(&mut some).map_err(|error| io::Error::other(error.to_string()))?;
    // AWS-LC's, which looks at the processor at its first use.
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut some)
        .map_err(|_| io::Error::other("no random numbers from the cryptographic library"))?;
    // Any one question makes the standard library look at all of them.
    #[cfg(target_arch = "aarch64")]
    let _ = std::arch::is_aarch64_feature_detected!("aes");
    system::warm_up()
}

/// A session worker's life: handshake, lock, `Ready`, then the session loop.
fn session_worker(hooks: &impl Hooks, invocation: &Invocation, channel: Channel) -> u8 {
    // Before anything else opens a file. Whether they came is told once there is a channel to do so.
    let granted = folder::receive(&invocation.folders);
    hooks.before_handshake(&channel);
    let endpoint = match WorkerEndpoint::handshake(channel) {
        Ok(endpoint) => endpoint,
        // The main process went away before the handshake ended (it cancelled the start).
        Err(asya_connect_ipc::Error::Closed) => return exit_code::SUCCESS,
        // A version mismatch was already answered with this worker's version; anything else
        // cannot be reported on a channel that never came up.
        Err(_) => return exit_code::FATAL,
    };
    hooks.after_handshake(&endpoint);

    let locked = granted.map_err(NotLocked::Folder).and_then(|granted| {
        let role = hooks.lock_role(LockRole::Session);
        lock_in(role, invocation, endpoint.raw_handle(), &granted).map(|report| (report, granted))
    });
    let (report, granted) = match locked {
        Ok(locked) => locked,
        Err(error) => {
            return report_fatal(&endpoint, FatalKind::SandboxSetup, &error);
        }
    };
    // Only now: the lock leaves nothing open but the channel itself. A panic before this is seen by the
    // exit status alone.
    match endpoint.last_words() {
        Ok(words) => panic::report_with(words, panic::SESSION_FATAL),
        Err(error) => return report_fatal(&endpoint, FatalKind::Internal, &error),
    }
    if let Err(error) = endpoint.ready(report) {
        return session::exit_after_send_error(&error);
    }
    hooks.after_ready(&endpoint);

    let runtime = match runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            return report_fatal(&endpoint, FatalKind::Internal, &error);
        }
    };
    let (folders, requests) = folder::session_folders(&invocation.folders, granted);
    runtime.block_on(session::serve(endpoint, hooks, &folders, requests))
}

/// One thread: a session's work is I/O that one thread serves, and the lock wants the process to have
/// only one before it.
pub(crate) fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Reports a fatal error on the blocking endpoint and returns the exit status to end with.
fn report_fatal(endpoint: &WorkerEndpoint, kind: FatalKind, error: &dyn std::error::Error) -> u8 {
    // Whether the report arrives or not, the worker ends: the main process sees the channel
    // close and the exit status.
    let _ = endpoint.fatal(FatalReport {
        kind,
        detail: report::detail(error),
    });
    exit_code::FATAL
}

#[cfg(test)]
mod tests {
    #[test]
    fn everything_asked_before_the_lock_is_answered() {
        super::warm_up().unwrap();
    }
}
