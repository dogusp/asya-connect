//! Why a process could not be confined on Linux.

use std::io;

/// Why [`confine`](crate::linux::confine) did not confine the process.
///
/// Every variant means the process is **not** confined as asked and must not go on to read
/// anything from the network; the worker reports the error to the main process and exits.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The process has more than one thread. Landlock, `unshare` and the capability calls act on
    /// the calling thread only, so confinement must happen before any thread is started.
    #[error("the process has {threads} threads; it must confine itself while it has only one")]
    NotSingleThreaded {
        /// The number of threads found in `/proc/self/status`.
        threads: u64,
    },

    /// The thread count could not be read from `/proc/self/status`.
    #[error("could not read the thread count from /proc/self/status")]
    ThreadCount(#[source] io::Error),

    /// A folder named by the policy is not an open directory.
    #[error("file descriptor {fd} named as an allowed folder is not a directory")]
    NotADirectory {
        /// The file descriptor the policy named.
        fd: i32,
    },

    /// The policy's limit on open descriptors is not above every kept descriptor's number.
    #[error("the limit of {limit} open descriptors does not cover kept descriptor {fd}")]
    FileLimitTooLow {
        /// The limit the policy asked for.
        limit: u64,
        /// The highest kept descriptor.
        fd: i32,
    },

    /// The user's own limit on the memory of every program is lower than what this process may need
    /// in its role. It would end in the middle of its work.
    #[error(
        "programs may take {} MiB of address space here (`ulimit -v`), and this one needs {} MiB; \
         set a higher limit, or none",
        allowed >> 20,
        needed.div_ceil(1 << 20)
    )]
    MemoryLimitTooLow {
        /// The hard limit (`RLIMIT_AS`) in bytes.
        allowed: u64,
        /// The process's size and its role's room, in bytes.
        needed: u64,
    },

    /// The file system or the network is not walled off (by Landlock, or by the namespace wall),
    /// and the policy did not accept reduced isolation.
    #[error(
        "the file system and the network cannot both be walled off: Landlock {landlock} (ABI \
         {min} walls both, ABI 1 the file system), namespaces {namespaces}; reduced isolation was \
         not allowed",
        min = crate::MIN_LANDLOCK_ABI,
        landlock = landlock_abi.map_or_else(|| "not in use".to_owned(), |abi| format!("ABI {abi}")),
        namespaces = describe_namespaces(*namespaces, namespace_failure.as_ref()),
    )]
    InsufficientIsolation {
        /// The Landlock ABI in use, `None` without Landlock.
        landlock_abi: Option<u32>,
        /// Whether the process entered its own namespaces (which wall off the network).
        namespaces: bool,
        /// The namespace step that failed, if one did.
        namespace_failure: Option<crate::NamespaceFailure>,
    },

    /// A name-resolution policy was told to accept reduced isolation; a resolver always walls
    /// off the file system.
    #[error(
        "a name-resolution policy cannot accept reduced isolation: a resolver always walls off \
         the file system"
    )]
    ReducedNameResolution,

    /// A policy that [stays dumpable](crate::linux::Policy::stay_dumpable) must do without namespaces
    /// ([`Policy::without_namespaces`](crate::linux::Policy::without_namespaces)) and cannot be a name
    /// resolver's: the namespace wall relies on the process being non-dumpable.
    #[error("a process that stays dumpable cannot use the namespace wall")]
    DumpableWithNamespaces,

    /// A name resolver's file system cannot be walled off: no Landlock, and the empty root of
    /// its namespaces could not be built.
    #[error(
        "a name resolver's file system cannot be walled off: Landlock is {landlock}, and the \
         namespaces {namespaces}",
        landlock = landlock_abi.map_or_else(|| "not in use".to_owned(), |abi| format!("ABI {abi}")),
        namespaces = describe_namespaces(false, namespace_failure.as_ref()),
    )]
    NoResolverFileWall {
        /// The Landlock ABI in use, `None` without Landlock.
        landlock_abi: Option<u32>,
        /// The namespace step that failed, if one did.
        namespace_failure: Option<crate::NamespaceFailure>,
    },

    /// Another process was already tracing this one when it made itself non-dumpable: it could
    /// read and change the worker's memory whatever the sandbox does.
    #[error("the process is traced by process {tracer}; it will not confine itself under a tracer")]
    Traced {
        /// The tracer's process ID, as `/proc/self/status` names it.
        tracer: u64,
    },

    /// A kept descriptor is a directory but not an allowed folder: it would lead past every
    /// file system wall.
    #[error("kept file descriptor {fd} is a directory; allow it as a folder instead")]
    KeptDirectory {
        /// The descriptor.
        fd: i32,
    },

    /// A step of process hygiene or capability dropping failed.
    #[error("sandbox step failed: {step}")]
    Step {
        /// What was being done.
        step: &'static str,
        /// The error the kernel returned.
        #[source]
        source: io::Error,
    },

    /// Building or applying the Landlock ruleset failed.
    #[error("could not apply the Landlock ruleset")]
    Landlock(#[source] landlock::RulesetError),

    /// The kernel accepted the Landlock ruleset but enforced none of it.
    #[error("the kernel did not enforce the Landlock ruleset")]
    LandlockNotEnforced,

    /// The seccomp filter could not be built (a bug in the allow-list, caught by the tests).
    #[error("could not build the seccomp filter")]
    SeccompBuild(#[source] seccompiler::BackendError),

    /// The kernel refused the seccomp filter.
    #[error("could not install the seccomp filter")]
    SeccompApply(#[source] seccompiler::Error),
}

pub(crate) fn step(step: &'static str) -> impl FnOnce(rustix::io::Errno) -> Error {
    move |errno| Error::Step {
        step,
        source: errno.into(),
    }
}

fn describe_namespaces(created: bool, failure: Option<&crate::NamespaceFailure>) -> String {
    match (created, failure) {
        (false, None) => "not in use".to_owned(),
        (false, Some(failed)) => format!(
            "unavailable ({} failed: {})",
            failed.step,
            std::io::Error::from_raw_os_error(failed.errno)
        ),
        (true, Some(failed)) => format!(
            "entered without an empty root ({} failed: {})",
            failed.step,
            std::io::Error::from_raw_os_error(failed.errno)
        ),
        (true, None) => "entered".to_owned(),
    }
}
