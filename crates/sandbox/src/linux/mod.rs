//! Linux: Landlock, seccomp-bpf and namespaces (ARCHITECTURE 2.2).
//!
//! - **Starting a worker**, in the main process: [`WorkerCommand`] executes a separate program
//!   (never a `fork` of the main process that keeps running its code) with a cleared environment
//!   and only the file descriptors it was given.
//! - **Confining itself**, in the worker: [`confine`] applies, in this order and before the worker
//!   reads anything a server wrote: every file descriptor not on the keep list closed; where the
//!   kernel allows unprivileged user namespaces, new user, mount, IPC, network, UTS and cgroup
//!   namespaces entered by the worker itself, with an empty read-only root into which only the
//!   allowed folders are bound; process hygiene (no core dumps, not dumpable, `no_new_privs`, a
//!   low limit on open descriptors); the drop of every capability; Landlock (no file system
//!   access but the folders the [`Policy`] names, no TCP or UDP, abstract Unix sockets and
//!   signals scoped); and a seccomp-bpf allow-list whose default action kills the process.
//!
//! The crate's own [`lock`](crate::lock) is [`confine`] with the policy of a role (module `lock`).
//! [`probe`] tells the main process what the running kernel offers, for Settings → Security.
//!
//! Requirements on the kernel: Linux 5.11 or newer (`clone3` or `clone` with `CLONE_PIDFD`, waiting on a
//! pidfd, `close_range` with `CLOSE_RANGE_CLOEXEC`); the namespace wall needs Linux 5.12
//! (`mount_setattr`). Full isolation needs Landlock ABI 4 (Linux 6.7) or unprivileged user
//! namespaces; with neither, [`confine`] refuses unless the policy explicitly accepts reduced
//! isolation.

mod confine;
mod error;
#[path = "../unix/folder.rs"]
mod folder;
mod hygiene;
mod inspect;
mod lock;
mod namespaces;
mod policy;
mod probe;
mod program;
mod raw;
mod report;
mod resolver;
mod ruleset;
mod spawn;
mod syscalls;

pub use confine::confine;
pub use error::Error;
pub(crate) use folder::{open_folder, received_folder};
pub(crate) use lock::{hygiene, lock, start, support};
pub use namespaces::{MAP_WRITER_ROLE, run_map_writer};
pub use policy::{DEFAULT_MAX_OPEN_FILES, Policy, SyscallGroup};
pub use probe::probe;
pub use program::WorkerProgram;
pub use report::{
    LandlockReport, NameResolutionReport, NamespaceReport, ResolverFileWall, SandboxReport,
    SeccompReport,
};
pub use spawn::{Worker, WorkerCommand};
