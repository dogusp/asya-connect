//! What this computer can offer a worker, as far as it can be told before one runs.

/// Whether workers can be locked in here. A **forecast** for the settings and for not starting what
/// cannot work; the answer that counts is what [`lock`](crate::lock) achieved in the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// Nothing speaks against a complete lock.
    Full,
    /// A wall will be missing. Only Linux says this, and a worker then starts only if the user
    /// allowed it.
    Reduced(Why),
    /// No worker can be locked in, so none may be started.
    None(Why),
}

/// Why a lock is not complete, or not possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Why {
    /// Linux: what the kernel offers is not enough.
    Kernel(KernelSupport),
    /// macOS: the system no longer has a function that the lock rests on.
    FunctionMissing(&'static str),
    /// Windows: a part of the lock could not be made.
    Refused {
        /// Which part.
        what: &'static str,
        /// The error the system gave.
        code: u32,
    },
}

/// Whether unprivileged user namespaces look available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserNamespaceSupport {
    /// No switch forbids them; [`lock`](crate::lock) will try.
    Available,
    /// Asya Connect runs inside Flatpak, whose own sandbox forbids creating user namespaces.
    InsideFlatpak,
    /// `user.max_user_namespaces` is 0.
    DisabledBySysctl,
    /// `kernel.unprivileged_userns_clone` is 0 (Debian's and older Ubuntu's switch).
    DisabledForUsers,
    /// `kernel.apparmor_restrict_unprivileged_userns` is 1 (Ubuntu 23.10 and later): a namespace
    /// can be created but nothing can be mounted in it, so a worker's root cannot be emptied.
    RestrictedByAppArmor,
}

/// What the running kernel offers the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KernelSupport {
    /// The Landlock ABI, or `None` without Landlock.
    pub landlock_abi: Option<u32>,
    /// Unprivileged user namespaces.
    pub user_namespaces: UserNamespaceSupport,
}

impl KernelSupport {
    /// Whether a worker can be fully isolated: Landlock ABI 4 or user namespaces.
    pub fn full_isolation_possible(&self) -> bool {
        self.landlock_abi
            .is_some_and(|abi| abi >= crate::MIN_LANDLOCK_ABI)
            || self.user_namespaces == UserNamespaceSupport::Available
    }
}

/// Whether a process may run with seccomp and hygiene alone when the kernel offers neither
/// Landlock ABI 4 nor user namespaces (ARCHITECTURE 2.2: the user allows it explicitly, and every
/// session then says so in its header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReducedIsolation {
    /// Refuse to run: [`lock`](crate::lock) is an error.
    #[default]
    Refuse,
    /// Run with what is available and say so in the report.
    Allow,
}
