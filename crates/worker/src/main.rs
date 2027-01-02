//! `asya-connect-worker`: one locked-in process per session (ARCHITECTURE section 2.2), the vault-client
//! helper (ARCHITECTURE section 4.5), and on Linux the broker's resolver helper (section 2.3) and the
//! portal helper (section 6).
//!
//! The main process starts it through `asya_connect_sandbox::WorkerCommand` with the command line
//! of [`asya_connect_worker::Invocation`], no environment, and its channel where
//! `asya_connect_ipc::ChannelStart` says. In order, the worker:
//!
//! 1. on Linux, started by the sandbox with `asya_connect_sandbox::linux::MAP_WRITER_ROLE` as its first
//!    argument, writes the sandbox's ID maps and does nothing else;
//! 2. reads its role and protects itself from other programs of the user and from memory dumps
//!    (`asya_connect_sandbox::hygiene`; the portal helper only from the dumps), then installs its
//!    panic hook (`worker::panic`): from then on a panic ends the process at once, so it can never
//!    hang, and once it is locked in it also reports where it happened (never what it said);
//! 3. a command line that names no role, or no channel, ends it with
//!    [`asya_connect_worker::exit_code::USAGE`] before it speaks on the channel;
//! 4. as the resolver, hands the channel to `asya_connect_broker::run_resolver_helper`, which does
//!    one lookup and returns; as the portal helper, to
//!    `asya_connect_platform::portal::run_portal_helper`, which serves the portal calls until the
//!    main process lets it go;
//! 5. as a session worker or the vault-client helper: does the version handshake; asks the system what
//!    some libraries ask for once; locks itself in with `asya_connect_sandbox::lock` before it reads
//!    anything a server could have written, on its only thread; reports `Ready` with the facts of the
//!    lock, or `Fatal` if it could not lock itself in; then serves on a current-thread Tokio runtime
//!    and exits when the main process asks, or when the channel closes.
//!
//! The runtime is current-thread: the lock needs a single thread, a session's work is I/O
//! that one thread serves, and fewer threads mean less to reason about inside the sandbox. SSH
//! ([`asya_connect_ssh`]) runs on it too, and writes a saved output on the runtime's blocking thread. A
//! session kind with CPU-heavy decoding (RDP codecs, M5) revisits this.
//!
//! This binary contains no test behaviour: the misbehaving workers the tests need are the
//! separate `asya-connect-test-worker` binary.

mod worker;

use std::process::ExitCode;

/// The shipped worker's hooks: none, so every hook is the trait's empty default.
struct NoHooks;

impl worker::Hooks for NoHooks {}

fn main() -> ExitCode {
    worker::run(&NoHooks)
}
